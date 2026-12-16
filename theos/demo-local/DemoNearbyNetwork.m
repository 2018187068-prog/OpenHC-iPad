#define _DARWIN_C_SOURCE 1
#import "DemoNearbyNetwork.h"
#import <dispatch/dispatch.h>
#include "DemoDarwin.h"
#include "DemoOwnerBoot.h"
#include "DemoHotspotDiscovery.h"
#include "DemoHotspotNetwork.h"
#include "DemoHotspotRecovery.h"
#include "../NearbyReceiverSockets.h"
#include "../Fe35InboundStage.h"
#include "../scan-owner/ScanHotspotMIS.h"
#include "../scan-owner/ScanHotspotNeighbor.h"
#include <ifaddrs.h>
#include <net/if.h>
#include <stdatomic.h>

_Static_assert(ATOMIC_CHAR_LOCK_FREE==2,"completion diagnostics must never wait for discovery");

/* Nearby calls are serialized on the original worker. Publish once to the
 * completion callback without making it wait or reading a partial sample. */
static _Atomic unsigned char radio_failure_sample;
static demo_radio_mode_failure radio_failure;

demo_radio_mode_failure demo_nearby_radio_failure(void) {
    return atomic_load_explicit(&radio_failure_sample,memory_order_acquire)?
        radio_failure:(demo_radio_mode_failure){0};
}

static const char bridge_name[]="bridge100";
typedef struct { unsigned index; uint32_t local,phone; } demo_bridge;

/* Zero on success. Failure returns only a readiness code. */
static unsigned read_bridge(demo_bridge *out) {
    unsigned index=if_nametoindex(bridge_name);
    struct ifaddrs *head=NULL;
    if(!index)return ohc_fe35_inbound_stage_code("WIFI_BRIDGE_INTERFACE_MISSING");
    if(getifaddrs(&head))return ohc_fe35_inbound_stage_code("WIFI_BRIDGE_ADDRESS_NOT_READY");
    bool present=false,up=false;
    unsigned count=0;
    uint32_t local=0,phone=0;
    for(const struct ifaddrs *it=head;it;it=it->ifa_next) {
        if(!it->ifa_name || strcmp(it->ifa_name,bridge_name))continue;
        present=true;
        if(!(it->ifa_flags&IFF_UP))continue;
        up=true;
        if(!it->ifa_addr || it->ifa_addr->sa_family!=AF_INET)continue;
        count++;
        const struct sockaddr *netmask=it->ifa_netmask;
        if(!netmask || netmask->sa_len<=offsetof(struct sockaddr_in,sin_addr) ||
           (netmask->sa_family!=AF_INET && netmask->sa_family!=AF_UNSPEC))continue;
        local=((const struct sockaddr_in *)it->ifa_addr)->sin_addr.s_addr;
        size_t bytes=netmask->sa_len-offsetof(struct sockaddr_in,sin_addr);
        uint32_t mask=0;
        memcpy(&mask,(const char *)netmask+offsetof(struct sockaddr_in,sin_addr),bytes<sizeof(mask)?bytes:sizeof(mask));
        phone=htonl(demo_hotspot_phone_address(ntohl(local),ntohl(mask)));
    }
    freeifaddrs(head);
    if(if_nametoindex(bridge_name)!=index)return ohc_fe35_inbound_stage_code("WIFI_BRIDGE_INTERFACE_CHANGED");
    if(!present)return ohc_fe35_inbound_stage_code("WIFI_BRIDGE_INTERFACE_MISSING");
    if(!up)return ohc_fe35_inbound_stage_code("WIFI_BRIDGE_INTERFACE_DOWN");
    if(!count)return ohc_fe35_inbound_stage_code("WIFI_BRIDGE_IPV4_MISSING");
    if(count!=1)return ohc_fe35_inbound_stage_code("WIFI_BRIDGE_IPV4_MULTIPLE");
    if(!phone)return ohc_fe35_inbound_stage_code("WIFI_BRIDGE_SUBNET_UNUSABLE");
    *out=(demo_bridge){index,local,phone};return 0;
}

static NSString *ipv4(uint32_t address) {
    char text[INET_ADDRSTRLEN];
    return inet_ntop(AF_INET,&address,text,sizeof(text))?[NSString stringWithUTF8String:text]:nil;
}

static bool live_until(int64_t deadline) {
    if(!demo_parent_is(OHC_DEMO_GUARD) || !demo_channel_live(OHC_DEMO_GUARD_FD))return false;
    const int64_t now=demo_now();
    return now>=0 && now<deadline;
}

@interface OHCDemoHotspotDiscovery ()
- (void)finishWaiting;
- (BOOL)refresh;
- (void)recordBridgeStage:(unsigned)stage;
@end

@implementation OHCDemoHotspotDiscovery {
    int64_t _next,_deadline;
    atomic_bool _stopped;
    atomic_uchar _firstProgress,_bridgeObservation;
    dispatch_queue_t _queue;
    dispatch_source_t _timer;
}
- (instancetype)initWithNext:(int64_t)next deadline:(int64_t)deadline {
    if((self=[super init])) {
        _next=next;_deadline=deadline;
        atomic_init(&_stopped,false);
        atomic_init(&_firstProgress,0);
        atomic_init(&_bridgeObservation,DEMO_DISCOVERY_BRIDGE_UNSAMPLED);
        _queue=dispatch_queue_create("org.openhc.demo.hotspot-discovery",DISPATCH_QUEUE_SERIAL);
        _timer=dispatch_source_create(DISPATCH_SOURCE_TYPE_TIMER,0,0,_queue);
        if(!_timer)return nil;
        __weak OHCDemoHotspotDiscovery *weak=self;
        dispatch_source_set_event_handler(_timer,^{[weak waitingTick];});
        dispatch_resume(_timer);
    }
    return self;
}
- (void)startWaiting {dispatch_async(_queue,^{[self waitingTick];});}
- (void)finishWaiting {dispatch_source_cancel(_timer);}
- (void)stop {
    /* Stop/exit never waits for an in-flight MobileWiFi call. Guard reaps
     * this process before recovering the platform. */
    atomic_store(&_stopped,true);
    [self finishWaiting];
}
- (uint8_t)firstDiscoveryProgress {return atomic_load_explicit(&_firstProgress,memory_order_relaxed);}
- (uint8_t)bridgeObservation {return atomic_load_explicit(&_bridgeObservation,memory_order_relaxed);}
- (void)recordBridgeStage:(unsigned)stage {
    atomic_store_explicit(&_bridgeObservation,
        stage?stage+DEMO_DISCOVERY_BRIDGE_STAGE_OFFSET:DEMO_DISCOVERY_BRIDGE_READY,memory_order_relaxed);
}
- (BOOL)refreshOnQueue:(unsigned)source {
    if(atomic_load(&_stopped))return NO;
    const int64_t now=demo_now();
    if(now<0 || now>=_deadline)return NO;
    if(now<_next)return YES;
    /* Only this serial queue advances the first due observation. Completion
     * samples it without waiting for a possibly blocked platform call. */
    const bool first=![self firstDiscoveryProgress];
    if(first)atomic_store_explicit(&_firstProgress,demo_discovery_progress(source,DEMO_DISCOVERY_DUE),memory_order_relaxed);
    /* Initialization itself can block. Recheck custody before the effect. */
    if(!live_until(_deadline))return NO;
    const bool available=demo_hotspot_discovery_available();
    if(first)atomic_store_explicit(&_firstProgress,demo_discovery_progress(source,
        available?DEMO_DISCOVERY_AVAILABLE:DEMO_DISCOVERY_UNAVAILABLE),memory_order_relaxed);
    if(!demo_hotspot_discovery_due(demo_now(),_deadline,&_next))return NO;
    if(!available || !live_until(_deadline) || atomic_load(&_stopped))return NO;
    if(first)atomic_store_explicit(&_firstProgress,demo_discovery_progress(source,DEMO_DISCOVERY_ENTERED),memory_order_relaxed);
    const bool returned=demo_hotspot_discovery(true);
    if(first)atomic_store_explicit(&_firstProgress,demo_discovery_progress(source,
        returned?DEMO_DISCOVERY_RETURNED_TRUE:DEMO_DISCOVERY_RETURNED_FALSE),memory_order_relaxed);
    return returned;
}
- (void)waitingTick {
    if(dispatch_source_testcancel(_timer) || !live_until(_deadline))return;
    (void)[self refreshOnQueue:DEMO_DISCOVERY_WAITING];
    const int64_t now=demo_now();
    if(!dispatch_source_testcancel(_timer) && now>=0 && now<_deadline && _next<_deadline)
        dispatch_source_set_timer(_timer,dispatch_time(DISPATCH_TIME_NOW,(_next>now?_next-now:0)*NSEC_PER_MSEC),
            DISPATCH_TIME_FOREVER,0);
}
- (BOOL)refresh {
    __block BOOL ok;
    /* The authenticated worker uses the same queue and due slot. Any
     * in-flight waiting tick finishes before this poll, not on main. */
    dispatch_sync(_queue,^{ok=[self refreshOnQueue:DEMO_DISCOVERY_AUTH_POLL];});
    return ok;
}
@end

@interface OHCDemoNearbyNetwork : NSObject <OHCNearbyNetwork>
- (instancetype)initWithBinding:(const ohc_native_binding *)binding mis:(ohc_hotspot_platform)mis
    name:(NSString *)name passphrase:(NSString *)passphrase;
- (BOOL)startAfterArm:(BOOL)borrowed discovery:(OHCDemoHotspotDiscovery *)discovery;
@end

/* Owned by the serialized original Nearby worker. Guard alone owns platform
 * teardown: it closes the private channel, reaps this Owner, then recovers. */
@implementation OHCDemoNearbyNetwork {
    int64_t _generation,_deadline;
    OHCDemoHotspotDiscovery *_discovery;
    ohc_hotspot_platform _mis;
    ohc_hotspot_lifecycle _life;
    NSString *_name,*_passphrase;
    OHCBWifiNetworkConfig *_info;
    demo_bridge _bridge;
    ohc_hotspot_radio _radio;
    uint8_t _station[6];
    int _listener;
    BOOL _closed,_closeCertain,_bound;
    unsigned _readinessStage;
}
- (instancetype)initWithBinding:(const ohc_native_binding *)binding mis:(ohc_hotspot_platform)mis
    name:(NSString *)name passphrase:(NSString *)passphrase {
    if((self=[super init])) {
        _generation=(int64_t)binding->launch.generation;_deadline=binding->launch.deadline;
        _mis=mis;_name=name;_passphrase=passphrase;_listener=-1;
        _readinessStage=ohc_fe35_inbound_stage_code("WIFI_NETWORK_READINESS_UNKNOWN");
    }
    return self;
}
- (BOOL)startAfterArm:(BOOL)borrowed discovery:(OHCDemoHotspotDiscovery *)discovery {
    if(borrowed!=(discovery==nil) || !live_until(_deadline) ||
       !demo_hotspot_adopt(&_life,_generation,_deadline,&_mis,borrowed) || !live_until(_deadline))return NO;
    _discovery=discovery; /* The Observer made the first request. */
    [_discovery finishWaiting];
    return YES;
}
- (OHCBWifiNetworkConfig *)poll {
    int64_t now=demo_now();
    if(_closed || now<0 || now>=_deadline)return nil;
    if(_discovery && ![_discovery refresh]) {
        _readinessStage=ohc_fe35_inbound_stage_code("WIFI_DISCOVERY_CALL_FAILED");
        return nil;
    }
    if(_info) {
        _readinessStage=ohc_fe35_inbound_stage_code("WIFI_NETWORK_READY_NEGOTIATION");
        return _info;
    }
    if(!_name || !_passphrase)return nil; /* A failed construction consumed these inputs. */
    const unsigned bridge_stage=read_bridge(&_bridge);
    [_discovery recordBridgeStage:bridge_stage];
    if(bridge_stage) {
        _readinessStage=bridge_stage;
        return nil;
    }
    ohc_hotspot_radio_result radio_result;
    demo_radio_mode_failure failure;
    /* startAfterArm accepts a discovery object only for this session's own AP. */
    const bool sampled=_discovery ? demo_owned_radio_read(&_radio,&radio_result,&failure) :
        ohc_hotspot_radio_read_diagnostic(&_radio,&radio_result,&failure);
    if((radio_result==OHC_HOTSPOT_RADIO_MODE_QUERY_FAILED || radio_result==OHC_HOTSPOT_RADIO_CHANNEL_QUERY_FAILED ||
        (_discovery && failure.channel_query)) && failure.sample &&
       !atomic_load_explicit(&radio_failure_sample,memory_order_relaxed)) {
        radio_failure=failure;
        atomic_store_explicit(&radio_failure_sample,failure.sample,memory_order_release);
    }
    if(!sampled) {
        static const char *const radio_stages[]={
            "WIFI_NETWORK_READY_NEGOTIATION", "WIFI_RADIO_INTERFACE_MISSING", "WIFI_RADIO_OPEN_FAILED",
            "WIFI_RADIO_MODE_QUERY_FAILED", "WIFI_RADIO_MODE_INVALID", "WIFI_RADIO_BSSID_QUERY_FAILED",
            "WIFI_RADIO_BSSID_INVALID", "WIFI_RADIO_CHANNEL_QUERY_FAILED", "WIFI_RADIO_CHANNEL_INVALID",
            "WIFI_RADIO_BAND_UNSUPPORTED", "WIFI_RADIO_INTERFACE_CHANGED",
            "WIFI_RADIO_SAMPLE_INCONSISTENT", "WIFI_RADIO_CLOSE_FAILED"
        };
        _readinessStage=radio_result>=OHC_HOTSPOT_RADIO_INTERFACE_MISSING &&
            radio_result<=OHC_HOTSPOT_RADIO_CLOSE_FAILED ?
            ohc_fe35_inbound_stage_code(radio_stages[radio_result]) :
            ohc_fe35_inbound_stage_code("WIFI_RADIO_PARAMETERS_UNAVAILABLE");
        return nil;
    }
    if(!ohc_hotspot_ready(&_life,&_mis)) {
        _readinessStage=ohc_fe35_inbound_stage_code("WIFI_HOTSPOT_STATE_NOT_READY");
        return nil;
    }
    if(!live_until(_deadline))return nil;
    NSString *car=ipv4(_bridge.local),*phone=ipv4(_bridge.phone);
    if(!car || !phone) {
        _readinessStage=ohc_fe35_inbound_stage_code("WIFI_BRIDGE_ADDRESS_NOT_READY");
        return nil;
    }
    const uint8_t *b=_radio.bssid;
    NSString *bssid=_radio.bssid_unavailable ? @"" : [NSString stringWithFormat:@"%02x:%02x:%02x:%02x:%02x:%02x",
        (unsigned)b[0],(unsigned)b[1],(unsigned)b[2],(unsigned)b[3],(unsigned)b[4],(unsigned)b[5]];
    /* LocalHotspotRules at 8132399 uses ASSUMED_DEFAULT with no channel or band. */
    const int32_t assumed_default_mhz=2437;
    const int32_t frequency_hint_mhz=_radio.channel_unavailable?assumed_default_mhz:(int32_t)_radio.frequency_mhz;
    _readinessStage=ohc_fe35_inbound_stage_code("WIFI_NETWORK_CONFIG_FAILED");
    _info=[[OHCBWifiNetworkConfig alloc] initWithMode:OHCBWifiMode.hotspot phoneIp:phone ssid:_name
        bssid:bssid passphrase:_passphrase frequencyMhz:frequency_hint_mhz carIp:car];
    if(_info)_readinessStage=ohc_fe35_inbound_stage_code("WIFI_NETWORK_READY_NEGOTIATION");
    _name=nil;_passphrase=nil;
    return _info;
}
- (unsigned)demoReadinessStage { return _readinessStage; }
- (int)openListener {
    demo_bridge current;
    ohc_hotspot_radio radio;
    const bool allow_unavailable=_discovery && (_radio.bssid_unavailable || _radio.channel_unavailable);
    if(_closed || !_info || _listener>=0 || !live_until(_deadline) || !ohc_hotspot_ready(&_life,&_mis) ||
       read_bridge(&current) || current.index!=_bridge.index || current.local!=_bridge.local ||
       current.phone!=_bridge.phone ||
       !(allow_unavailable ? demo_owned_radio_read(&radio,NULL,NULL) : ohc_hotspot_radio_read(&radio)) ||
       radio.interface_index!=_radio.interface_index || radio.bssid_unavailable!=_radio.bssid_unavailable ||
       radio.channel_unavailable!=_radio.channel_unavailable || radio.frequency_mhz!=_radio.frequency_mhz ||
       memcmp(radio.bssid,_radio.bssid,sizeof(radio.bssid)) ||
       !live_until(_deadline))return -1;
    int fd=socket(AF_INET,SOCK_STREAM,0);
    if(fd<0)return -1;
    struct sockaddr_in local={.sin_len=sizeof(local),.sin_family=AF_INET,.sin_addr={.s_addr=_bridge.local}};
    if(!_bridge.index || !ohc_receiver_prepare(fd) || !ohc_nearby_scope_socket(fd,_bridge.index) ||
       bind(fd,(struct sockaddr *)&local,sizeof(local)) || listen(fd,1)) {
        close(fd);return -1;
    }
    _listener=fd;return fd;
}
- (NSString *)acceptedPeerIPv4 {
    /* Only an expected source filter until the FE36 claim and actual socket
     * are attested together. No neighbor or lease is fabricated here. */
    return _listener>=0?_info.phoneIp:@"";
}
- (BOOL)currentGeneration:(int64_t)generation deadline:(int64_t)deadline {
    const int64_t now=demo_now();
    return !_closed && _listener>=0 && _bridge.index && if_nametoindex(bridge_name)==_bridge.index &&
        generation==_generation && deadline==_deadline && now>=0 && now<_deadline &&
        demo_channel_live(OHC_DEMO_GUARD_FD);
}
- (BOOL)bindReportedStationMAC:(NSString *)mac generation:(int64_t)generation deadline:(int64_t)deadline {
    if(_bound || ![self currentGeneration:generation deadline:deadline] ||
       !ohc_hotspot_parse_mac(mac.UTF8String,_station))return NO;
    _bound=YES;return YES;
}
- (BOOL)permitsPeer:(int)fd generation:(int64_t)generation deadline:(int64_t)deadline {
    if(!_bound || ![self currentGeneration:generation deadline:deadline])return NO;
    if(fd>=0) {
        struct sockaddr_in local={0},peer={0};socklen_t size=sizeof(local);
        if(!ohc_nearby_socket_on_interface(fd,_bridge.index) || getsockname(fd,(struct sockaddr *)&local,&size) ||
           size!=sizeof(local) || local.sin_family!=AF_INET || local.sin_addr.s_addr!=_bridge.local)return NO;
        size=sizeof(peer);
        if(getpeername(fd,(struct sockaddr *)&peer,&size) || size!=sizeof(peer) || peer.sin_family!=AF_INET ||
           peer.sin_addr.s_addr!=_bridge.phone)return NO;
    }
    return ohc_hotspot_neighbor_matches(_bridge.index,_bridge.phone,_station) &&
        ohc_hotspot_radio_has_station(&_radio,_station) && [self currentGeneration:generation deadline:deadline];
}
- (BOOL)permitsNearbySocket:(int)fd generation:(int64_t)generation deadline:(int64_t)deadline {
    return fd>=0 && [self permitsPeer:fd generation:generation deadline:deadline];
}
- (BOOL)permitsSpeakerSocket:(int)fd generation:(int64_t)generation deadline:(int64_t)deadline
    ticket:(int32_t)ticket dataSessionId:(NSString *)session listener:(int64_t)listener accepted:(int64_t)accepted {
    /* Ticket, session and incarnations are checked by Nearby transport. */
    (void)ticket;(void)session;(void)listener;
    return (accepted?fd>=0:fd==-1) && [self permitsPeer:fd generation:generation deadline:deadline];
}
- (BOOL)close {
    if(_closed)return _closeCertain;
    _closed=YES;[_discovery stop];_name=nil;_passphrase=nil;_info=nil;
    _closeCertain=_listener<0 || close(_listener)==0;
    _listener=-1;return _closeCertain;
}
- (void)dealloc {if(_listener>=0)close(_listener);}
@end

id<OHCNearbyNetwork> demo_nearby_start(const ohc_native_binding *binding,const demo_network_input *input,
    OHCDemoHotspotDiscovery *discovery,uint8_t *denial) {
    *denial=DEMO_NETWORK_DENIED_INVALID;
    if(!demo_hotspot_credentials_valid(input))return nil;
    NSString *name=[[NSString alloc] initWithBytes:input->name length:input->name_len encoding:NSUTF8StringEncoding];
    NSString *passphrase=[[NSString alloc] initWithBytes:input->passphrase length:input->passphrase_len encoding:NSASCIIStringEncoding];
    if(!name || !passphrase)return nil;
    *denial=DEMO_NETWORK_DENIED_PLATFORM;
    ohc_hotspot_platform mis;
    if(!live_until(binding->launch.deadline) || !ohc_hotspot_mis_platform(&mis) || !demo_hotspot_discovery_available())return nil;
    bool borrowed;
    int error=demo_owner_hotspot_arm(OHC_DEMO_GUARD_FD,binding->launch.generation,binding->launch.deadline,&borrowed);
    if(error) {
        if(error==EBUSY || error==EAGAIN)*denial=DEMO_NETWORK_DENIED_BASELINE;
        return nil;
    }
    OHCDemoNearbyNetwork *network=[[OHCDemoNearbyNetwork alloc] initWithBinding:binding mis:mis name:name passphrase:passphrase];
    if(![network startAfterArm:borrowed discovery:discovery])return nil;
    *denial=0;
    return network;
}
