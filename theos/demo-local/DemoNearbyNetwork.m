#define _DARWIN_C_SOURCE 1
#import "DemoNearbyNetwork.h"
#include "DemoDarwin.h"
#include "DemoOwnerBoot.h"
#include "DemoHotspotDiscovery.h"
#include "DemoHotspotNetwork.h"
#include "DemoHotspotRecovery.h"
#include "../NearbyReceiverSockets.h"
#include "../Fe35InboundStage.h"
#include "../scan-owner/ScanHotspotMIS.h"
#include "../scan-owner/ScanHotspotNeighbor.h"
#include "../scan-owner/ScanHotspotRadio.h"
#include <ifaddrs.h>
#include <net/if.h>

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

typedef struct { ohc_hotspot_platform mis; int64_t deadline; } demo_start_platform;
static int64_t start_now(void *ctx) {(void)ctx;return demo_now();}
static ohc_hotspot_facts start_sample(void *ctx) {
    demo_start_platform *p=ctx;
    return p->mis.sample(p->mis.context);
}
static bool request_armed_on(void *ctx,ohc_hotspot_state wanted) {
    demo_start_platform *p=ctx;
    return wanted==OHC_HOTSPOT_ON && live_until(p->deadline) && p->mis.request(p->mis.context,wanted);
}

@interface OHCDemoNearbyNetwork : NSObject <OHCNearbyNetwork>
- (instancetype)initWithBinding:(const ohc_native_binding *)binding mis:(ohc_hotspot_platform)mis
    name:(NSString *)name passphrase:(NSString *)passphrase;
- (BOOL)startAfterArm:(BOOL)borrowed;
@end

/* Owned by the serialized original Nearby worker. Guard alone owns platform
 * teardown: it closes the private channel, reaps this Owner, then recovers. */
@implementation OHCDemoNearbyNetwork {
    int64_t _generation,_deadline,_nextDiscovery;
    ohc_hotspot_platform _mis;
    ohc_hotspot_lifecycle _life;
    NSString *_name,*_passphrase;
    OHCBWifiNetworkConfig *_info;
    demo_bridge _bridge;
    ohc_hotspot_radio _radio;
    uint8_t _station[6];
    int _listener;
    BOOL _closed,_closeCertain,_bound,_discoveryRequested,_borrowed;
    bool _firstDiscovery;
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
- (BOOL)startAfterArm:(BOOL)borrowed {
    _borrowed=borrowed;
    if(_borrowed) {
        return live_until(_deadline) && demo_hotspot_borrow(&_life,_generation,_deadline,&_mis) && live_until(_deadline);
    }
    demo_start_platform context={_mis,_deadline};
    const ohc_hotspot_platform guarded={start_now,start_sample,request_armed_on,&context};
    if(!ohc_hotspot_start(&_life,_generation,_deadline,&guarded))return NO;
    _nextDiscovery=demo_now()+800; /* Showcase allows MIS to start before discovery. */
    _firstDiscovery=true;
    _readinessStage=ohc_fe35_inbound_stage_code("WIFI_DISCOVERY_INITIAL_WAIT");
    return YES;
}
- (OHCBWifiNetworkConfig *)poll {
    int64_t now=demo_now();
    if(_closed || now<0 || now>=_deadline)return nil;
    if(demo_hotspot_discovery_due(_borrowed,now,_deadline,&_nextDiscovery,&_firstDiscovery)) {
        if(!live_until(_deadline))return nil;
        if(!demo_hotspot_discovery(true)) {
            _readinessStage=ohc_fe35_inbound_stage_code("WIFI_DISCOVERY_CALL_FAILED");
            return nil;
        }
        _discoveryRequested=YES;
    }
    if(_info) {
        _readinessStage=ohc_fe35_inbound_stage_code("WIFI_NETWORK_READY_NEGOTIATION");
        return _info;
    }
    if(!_borrowed && !_discoveryRequested)return nil;
    if(!_name || !_passphrase)return nil; /* A failed construction consumed these inputs. */
    const unsigned bridge_stage=read_bridge(&_bridge);
    if(bridge_stage) {
        _readinessStage=bridge_stage;
        return nil;
    }
    ohc_hotspot_radio_result radio_result;
    if(!ohc_hotspot_radio_read_diagnostic(&_radio,&radio_result)) {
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
    NSString *bssid=[NSString stringWithFormat:@"%02x:%02x:%02x:%02x:%02x:%02x",
        (unsigned)b[0],(unsigned)b[1],(unsigned)b[2],(unsigned)b[3],(unsigned)b[4],(unsigned)b[5]];
    _readinessStage=ohc_fe35_inbound_stage_code("WIFI_NETWORK_CONFIG_FAILED");
    _info=[[OHCBWifiNetworkConfig alloc] initWithMode:OHCBWifiMode.hotspot phoneIp:phone ssid:_name
        bssid:bssid passphrase:_passphrase frequencyMhz:(int32_t)_radio.frequency_mhz carIp:car];
    if(_info)_readinessStage=ohc_fe35_inbound_stage_code("WIFI_NETWORK_READY_NEGOTIATION");
    _name=nil;_passphrase=nil;
    return _info;
}
- (unsigned)demoReadinessStage { return _readinessStage; }
- (int)openListener {
    demo_bridge current;
    ohc_hotspot_radio radio;
    if(_closed || !_info || _listener>=0 || !live_until(_deadline) || !ohc_hotspot_ready(&_life,&_mis) ||
       read_bridge(&current) || current.index!=_bridge.index || current.local!=_bridge.local ||
       current.phone!=_bridge.phone || !ohc_hotspot_radio_read(&radio) || radio.interface_index!=_radio.interface_index ||
       radio.frequency_mhz!=_radio.frequency_mhz || memcmp(radio.bssid,_radio.bssid,sizeof(radio.bssid)) ||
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
    _closed=YES;_name=nil;_passphrase=nil;_info=nil;
    _closeCertain=_listener<0 || close(_listener)==0;
    _listener=-1;return _closeCertain;
}
- (void)dealloc {if(_listener>=0)close(_listener);}
@end

id<OHCNearbyNetwork> demo_nearby_start(const ohc_native_binding *binding,const demo_network_input *input,uint8_t *denial) {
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
    if(![network startAfterArm:borrowed])return nil;
    *denial=0;
    return network;
}
