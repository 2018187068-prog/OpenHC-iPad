#import "OHCAppleSpeakerSink.h"
#import <Foundation/Foundation.h>
#import <OpenHCBridge/OpenHCBridge.h>
#import <CoreFoundation/CoreFoundation.h>
#include "fe35-control-bridge.h"
#include "Fe35BridgeBounds.h"
#ifdef OHC_DEMO_LOCAL_OWNER
#include "Fe35InboundStage.h"
#endif
#include <string.h>
#include <stdlib.h>
#import "Fe36AuthTransport.h"
#import "NearbyWifiTransport.h"
#include "NearbyWifiListener.h"
#include "NearbyReceiverSockets.h"
#include <arpa/inet.h>
#include <math.h>
#include <sys/socket.h>
#include <fcntl.h>
#if defined(OHC_OWNER_REQUIRE_PRIVATE_RELEASE) || defined(OHC_DEMO_LOCAL_OWNER)
#include <ifaddrs.h>
#include <net/if.h>
#endif
#ifdef OHC_OWNER_REQUIRE_PRIVATE_RELEASE
#include "scan-owner/ScanHotspotRadio.h"
#include "scan-owner/ScanHotspotNeighbor.h"
#endif
#if defined(OHC_OWNER_REQUIRE_PRIVATE_RELEASE) || defined(OHC_DEMO_LOCAL_OWNER)
#include "scan-owner/ScanLeaseChannel.h"
#endif

#if defined(OHC_OWNER_REQUIRE_PRIVATE_RELEASE) || defined(OHC_DEMO_LOCAL_OWNER)
static unsigned original_hotspot_interface(uint32_t address) {
    static const char name[]="bridge100";
    const unsigned before=if_nametoindex(name);
    struct ifaddrs *interfaces=NULL;
    if(!before || getifaddrs(&interfaces))return 0;
    bool owns_address=false;
    for(const struct ifaddrs *entry=interfaces;entry;entry=entry->ifa_next) {
        if(entry->ifa_name && !strcmp(entry->ifa_name,name) && entry->ifa_addr &&
           entry->ifa_addr->sa_family==AF_INET && (entry->ifa_flags&IFF_UP) &&
           ((const struct sockaddr_in *)entry->ifa_addr)->sin_addr.s_addr==address) {
            owns_address=true;
            break;
        }
    }
    freeifaddrs(interfaces);
    return owns_address && before==if_nametoindex(name)?before:0;
}
#endif

static OHCBKotlinByteArray *kotlinBytes(const uint8_t *bytes, size_t size) {
    if (size > INT32_MAX) return nil;
    OHCBKotlinByteArray *result = [OHCBKotlinByteArray arrayWithSize:(int32_t)size];
    for (size_t i = 0; i < size; ++i) {
        [result setIndex:(int32_t)i value:(int8_t)bytes[i]];
    }
    return result;
}

static void wipeKotlinBytes(OHCBKotlinByteArray *bytes) {
    for (int32_t i = 0; i < bytes.size; ++i) [bytes setIndex:i value:0];
}

static fe35_bridge_batch retainEvents(NSArray<OHCBFe35ControlBridgeEvent *> *events) {
    if (events.count > FE35_BRIDGE_MAX_EVENTS) return NULL;
    return (fe35_bridge_batch)CFBridgingRetain(events);
}

fe35_bridge_handle fe35_bridge_create(const fe35_bridge_input *input) {
    if (!fe35_bridge_input_shape_valid(input)) return NULL;
    @autoreleasepool {
        OHCBKotlinByteArray *root = nil;
        OHCBKotlinByteArray *a = nil;
        OHCBKotlinByteArray *b = nil;
        @try {
            NSString *device = [NSString stringWithUTF8String:input->device_id];
            if (!device) return NULL;
            root = kotlinBytes(input->root_key, input->root_key_size);
            a = kotlinBytes(input->const_a, input->const_a_size);
            b = kotlinBytes(input->const_b, input->const_b_size);
            if (!root || !a || !b) return NULL;
            OHCBFe35ControlBridge *bridge = [[OHCBFe35ControlBridge alloc]
                initWithDeviceIdText:device rootKey:root constA:a constB:b];
            return bridge ? (fe35_bridge_handle)CFBridgingRetain(bridge) : NULL;
        } @catch (__unused NSException *exception) {
            return NULL;
        } @finally {
            // Every copied key buffer is cleared before the autorelease pool drains.
            // The bridge has already copied them into its cipher.
            // Locals remain nil if allocation failed before initialization.
            wipeKotlinBytes(root);
            wipeKotlinBytes(a);
            wipeKotlinBytes(b);
        }
    }
}

fe35_bridge_batch fe35_bridge_start(fe35_bridge_handle handle, int64_t now_ms) {
    @autoreleasepool {
        @try { return retainEvents([(__bridge OHCBFe35ControlBridge *)handle startNowMillis:now_ms]); }
        @catch (__unused NSException *exception) { return NULL; }
    }
}

fe35_bridge_batch fe35_bridge_feed(fe35_bridge_handle handle, const uint8_t *data, size_t size) {
    if (!handle || (!data && size) || size > 65536) return NULL;
    @autoreleasepool {
        @try {
            OHCBKotlinByteArray *bytes = kotlinBytes(data, size);
            return bytes ? retainEvents([(__bridge OHCBFe35ControlBridge *)handle feedData:bytes]) : NULL;
        } @catch (__unused NSException *exception) { return NULL; }
    }
}

fe35_bridge_batch fe35_bridge_listener_ready(fe35_bridge_handle handle, int channel) {
    @autoreleasepool {
        @try { return retainEvents([(__bridge OHCBFe35ControlBridge *)handle listenerReadyChannel:channel]); }
        @catch (__unused NSException *exception) { return NULL; }
    }
}

fe35_bridge_batch fe35_bridge_tick(fe35_bridge_handle handle, int64_t now_ms) {
    @autoreleasepool {
        @try { return retainEvents([(__bridge OHCBFe35ControlBridge *)handle tickNowMillis:now_ms]); }
        @catch (__unused NSException *exception) { return NULL; }
    }
}

size_t fe35_bridge_event_count(fe35_bridge_batch batch) {
    return batch ? ((__bridge NSArray *)batch).count : 0;
}

int fe35_bridge_copy_event(fe35_bridge_batch batch, size_t index, fe35_bridge_event *out) {
    if (!batch || !out) return -1;
    NSArray<OHCBFe35ControlBridgeEvent *> *events = (__bridge NSArray *)batch;
    if (index >= events.count) return -1;
    OHCBFe35ControlBridgeEvent *source = events[index];
    memset(out, 0, sizeof(*out));
    const char *kind = source.kind.UTF8String;
    if (!kind || strlen(kind) >= sizeof(out->kind)) return -1;
    strcpy(out->kind, kind);
    out->channel = source.channel;
#ifdef OHC_DEMO_LOCAL_OWNER
    if (!strcmp(kind, "SEND_FRAME") && source.preAuthWifiBusyReply)
        out->channel = OHC_FE35_SEND_PREAUTH_WIFI_BUSY;
#endif
    OHCBKotlinByteArray *uuid = source.serviceUuid;
    if (uuid) {
        if (!fe35_bridge_checked_length(uuid.size, sizeof(out->uuid), &out->uuid_size)) return -1;
        for (int32_t i = 0; i < uuid.size; ++i) out->uuid[i] = (uint8_t)[uuid getIndex:i];
    }
    OHCBKotlinByteArray *frame = source.frame;
    if (frame) {
        if (!fe35_bridge_checked_length(frame.size, sizeof(out->frame), &out->frame_size)) return -1;
        for (int32_t i = 0; i < frame.size; ++i) out->frame[i] = (uint8_t)[frame getIndex:i];
    }
    return 0;
}

void fe35_bridge_release_batch(fe35_bridge_batch batch) {
    if (batch) CFBridgingRelease(batch);
}

void fe35_bridge_close(fe35_bridge_handle handle) {
    if (!handle) return;
    @autoreleasepool {
        OHCBFe35ControlBridge *bridge = CFBridgingRelease(handle);
        @try { [bridge close]; }
        @catch (__unused NSException *exception) { }
    }
}

int fe35_scan_notify(void *context, int64_t generation, const char *kind,
                     int channel, int64_t now_ms) {
    fe35_scan_binding *binding = context;
    if (!binding || !binding->session || !binding->sink || !kind) return -1;
    @autoreleasepool {
        @try {
            OHCBScanReceiverSession *session = (__bridge OHCBScanReceiverSession *)binding->session;
            if (session.generation != generation) return 1;
            NSArray<OHCBScanReceiverEvent *> *events = [session
                onTransportEventGeneration:generation kind:[NSString stringWithUTF8String:kind]
                channel:channel nowMillis:now_ms];
            int close = 0;
            for (OHCBScanReceiverEvent *event in events) {
                if ([event.kind isEqualToString:@"CLOSE_CONTROL_TRANSPORT"]) close = 1;
            }
            binding->sink(binding->sink_context, (__bridge void *)events);
            return close || [session.state isEqualToString:@"STOPPED"] ||
                [session.state isEqualToString:@"FAILED"];
        } @catch (__unused NSException *exception) { return -1; }
    }
}

@interface OHCFe36AuthTransport () {
    NSLock *_lock;
    OHCBFe36AuthSessionBridge *_auth;
    int64_t _generation;
    BOOL _handed, _cancelled, _candidate, _delivered;
    BOOL (^_commit)(OHCFe36AuthTransport *, int64_t, int64_t);
}
- (int)step:(enum fe36_io_event)event incarnation:(int64_t)incarnation
    bytes:(const uint8_t *)bytes size:(size_t)size now:(int64_t)now
    send:(fe36_io_send)send context:(void *)context;
@end

@interface OHCSpeakerPlaybackAdapter : NSObject <OHCBNearbySpeakerPlaybackPermission, OHCBNearbySpeakerPcmConsumer>
@property(nonatomic, weak) OHCNearbyWifiTransport *transport;
@end

@interface OHCNearbyWifiTransport () {
    NSRecursiveLock *_stateLock;
    NSLock *_networkLock;
    id<OHCNearbyNetwork> _network;
    BOOL (^_accept)(OHCNearbyWifiTransport *,int,int64_t);
    int64_t _generation, _deadline;
    BOOL _cancelled, _keyStored, _keyTaken, _ready, _begun, _requireOriginalAssociation;
    OHCBWifiNetworkConfig *_networkConfig;
#ifdef OHC_OWNER_REQUIRE_PRIVATE_RELEASE
    ohc_hotspot_radio _originalRadio;
    uint8_t _originalStation[6];
    uint32_t _hotspotLocal, _hotspotPeer;
#endif
    uint8_t _key[16];
    OHCBNearbyTcpControlBridge *_tcpControl;
    OHCBScanReceiverConfig *_receiverConfig;
    NSString *_receiverDeviceId;
    BOOL _tcpStarted;
    ohc_receiver_sockets _receiverSockets;
    BOOL _receiverConfigured, _receiverInitialized;
    void (^_closeMediaSink)(void);
    BOOL _mediaCleanupFailed;
    BOOL _touchAllowed, _touchPending, _touchFailed;
    void (^_touchCompletion)(BOOL drained);
    int32_t _touchAction;
    int64_t _touchNow;
    double _touchX, _touchY;
    id<OHCNearbySpeakerSetupProvider> _speakerProvider;
    OHCSpeakerPlaybackAdapter *_speakerPlayback;
    OHCAppleSpeakerSink *_speakerSink;
    ohc_receiver_sockets *_speakerSockets;
    NSString *_speakerSessionId, *_speakerProposedSession;
    int32_t _speakerPort, _speakerProposedTicket;
    int64_t _speakerAccepted;
    int32_t _speakerTicket;
    int64_t _speakerListener;
    BOOL _speakerSetupTaken, _speakerCleanupFailed;
#ifdef OPENHC_SCAN_UI_TEST
    BOOL _testSpeakerBlockWrites;
    size_t _testSpeakerWriteLimit;
#endif
    uint8_t _speakerWire[512];
    size_t _speakerOffset, _speakerSize;
}
- (fe35_bridge_batch)step:(enum fe35_wifi_io)event bridge:(fe35_bridge_handle)bridge
    now:(int64_t)now descriptor:(int)fd listener:(int *)listener peer:(uint32_t *)peer;
- (fe35_bridge_batch)tcpStep:(int)fd bytes:(const uint8_t *)bytes size:(size_t)size now:(int64_t)now;
- (void)retireTouch;
- (BOOL)retireSpeaker;
- (BOOL)writeSpeakerSetup:(int64_t)now;
- (BOOL)permitsSpeakerAdvertisementGeneration:(int64_t)generation connection:(int64_t)connection deadlineMillis:(int64_t)deadline;
- (BOOL)permitsSpeakerGeneration:(int64_t)generation connection:(int64_t)connection deadline:(int64_t)deadline
    ticket:(int32_t)ticket session:(NSString *)session port:(int32_t)port listener:(int64_t)listener accepted:(int64_t)accepted;
- (BOOL)consumeSpeakerGeneration:(int64_t)generation ticket:(int32_t)ticket lane:(int64_t)lane navigation:(BOOL)navigation
    data:(OHCBKotlinByteArray *)data offset:(int32_t)offset length:(int32_t)length;
- (NSArray<OHCBFe35ControlBridgeEvent *> *)driveSpeaker:(int64_t)now;
- (NSArray<OHCBFe35ControlBridgeEvent *> *)receiverEvents:(NSArray<OHCBFe35ControlBridgeEvent *> *)events now:(int64_t)now;
- (NSArray<OHCBFe35ControlBridgeEvent *> *)driveReceiver:(int)fd now:(int64_t)now;
#ifdef OHC_DEMO_LOCAL_OWNER
- (unsigned)demoReadinessStage;
#endif
@end
@implementation OHCSpeakerPlaybackAdapter
- (BOOL)permitsSpeakerAdvertisementGeneration:(int64_t)generation connection:(int64_t)connection deadlineMillis:(int64_t)deadline {
    return [self.transport permitsSpeakerAdvertisementGeneration:generation connection:connection deadlineMillis:deadline];
}
- (BOOL)permitsSpeakerPlaybackGeneration:(int64_t)generation connection:(int64_t)connection deadlineMillis:(int64_t)deadline
    ticket:(int32_t)ticket dataSessionId:(NSString *)session port:(int32_t)port listener:(int64_t)listener accepted:(int64_t)accepted {
    return [self.transport permitsSpeakerGeneration:generation connection:connection deadline:deadline ticket:ticket
        session:session port:port listener:listener accepted:accepted];
}
- (BOOL)acceptGeneration:(int64_t)generation ticket:(int32_t)ticket lane:(int64_t)lane navigation:(BOOL)navigation
    data:(OHCBKotlinByteArray *)data offset:(int32_t)offset length:(int32_t)length {
    return [self.transport consumeSpeakerGeneration:generation ticket:ticket lane:lane navigation:navigation
        data:data offset:offset length:length];
}
@end

static void wipeSessionKey(uint8_t *bytes) {
    volatile uint8_t *p=bytes;for(size_t i=0;i<16;i++)p[i]=0;
}
static BOOL receiverTerminal(NSArray<OHCBFe35ControlBridgeEvent *> *events) {
    for(OHCBFe35ControlBridgeEvent *event in events)
        if([event.kind isEqualToString:@"TCP_REJECTED"] ||
           [event.kind isEqualToString:@"TCP_DISCONNECT"] ||
           [event.kind isEqualToString:@"TCP_CLOSED"] ||
           [event.kind isEqualToString:@"DMSDP_CAPABILITY_REQUIRED"] ||
           [event.kind isEqualToString:@"DMSDP_CONFIG_REQUIRED"] ||
           [event.kind isEqualToString:@"DMSDP_HISIGHT_REQUIRED"]) return YES;
    return NO;
}
static fe35_bridge_batch wifiStep(void *p,enum fe35_wifi_io e,fe35_bridge_handle b,int64_t n,
                                  int fd,int *listener,uint32_t *peer) {
    return [(__bridge OHCNearbyWifiTransport *)p step:e bridge:b now:n descriptor:fd listener:listener peer:peer];
}
static bool wifiCancel(void *p) { return [(__bridge OHCNearbyWifiTransport *)p cancel]; }
static fe35_bridge_batch wifiTcpStep(void *p,int fd,const uint8_t *bytes,size_t size,int64_t now) {
    return [(__bridge OHCNearbyWifiTransport *)p tcpStep:fd bytes:bytes size:size now:now];
}
#ifdef OHC_DEMO_LOCAL_OWNER
unsigned demo_owner_wifi_readiness_stage(void *context) {
    if(!context)return 0;
    return [(__bridge OHCNearbyWifiTransport *)context demoReadinessStage];
}
#endif
@implementation OHCNearbyWifiTransport
#ifdef OHC_DEMO_LOCAL_OWNER
- (unsigned)demoReadinessStage {
    [_networkLock lock];
    unsigned stage=0;
    @try {
        if([_network respondsToSelector:@selector(demoReadinessStage)])
            stage=[_network demoReadinessStage];
    } @finally { [_networkLock unlock]; }
    return stage;
}
#endif
#ifdef OPENHC_SCAN_UI_TEST
- (NSDictionary<NSString *, id> *)testSocketState {
    [_stateLock lock];
    NSMutableArray *endpoints=[NSMutableArray array];
    for(int i=0;i<5;i++) [endpoints addObject:@{
        @"listener":@(_receiverSockets.listener[i]), @"fd":@(_receiverSockets.connection[i]),
        @"opened":@(_receiverSockets.opened[i]), @"connecting":@(_receiverSockets.connecting[i]),
        @"connected":@(_receiverSockets.connected[i]),
        @"pending":@(_receiverSockets.count[i]-_receiverSockets.at[i])}];
    NSDictionary *out=@{@"endpoints":endpoints, @"cancelled":@(_cancelled),
        @"closed":@(_receiverSockets.closed), @"mediaCleanupFailed":@(_mediaCleanupFailed),
        @"speakerOffset":@(_speakerOffset), @"speakerSize":@(_speakerSize),
        @"speakerPort":@(_speakerPort), @"speakerAccepted":@(_speakerAccepted),
        @"speakerFD":@(_speakerSockets?_speakerSockets->connection[0]:-1),
        @"speakerListenerFD":@(_speakerSockets?_speakerSockets->listener[0]:-1)};
    [_stateLock unlock];return out;
}
- (void)testSetSpeakerWriteBlocked:(BOOL)blocked maximumBytes:(NSUInteger)maximumBytes {
    [_stateLock lock];_testSpeakerBlockWrites=blocked;_testSpeakerWriteLimit=(size_t)maximumBytes;[_stateLock unlock];
}
#endif
- (instancetype)initWithNetwork:(id<OHCNearbyNetwork>)network
    accept:(BOOL (^)(OHCNearbyWifiTransport *,int,int64_t))accept {
    if(!network || !accept) return nil;
    if((self=[super init])) {
        _network=network; _accept=[accept copy]; _stateLock=[NSRecursiveLock new]; _networkLock=[NSLock new];
        ohc_receiver_init(&_receiverSockets);_receiverInitialized=YES;
    } return self;
}
- (BOOL)requireOriginalNetworkAssociation {
    [_stateLock lock];
    @try {
        if(_generation || _cancelled || _requireOriginalAssociation ||
           ![_network respondsToSelector:@selector(bindReportedStationMAC:generation:deadline:)] ||
           ![_network respondsToSelector:@selector(permitsNearbySocket:generation:deadline:)])return NO;
        _requireOriginalAssociation=YES;
        return YES;
    } @finally { [_stateLock unlock]; }
}
#ifdef OHC_OWNER_REQUIRE_PRIVATE_RELEASE
/* Borrow the socket and correlate its actual endpoints with the admitted AP
 * station. The transport lock pins the binding while the kernel is queried. */
- (BOOL)matchesOriginalHotspotSocket:(int)fd {
    if(!_requireOriginalAssociation)return YES;
    const unsigned index=_receiverSockets.interface_index;
    if(!index || !_hotspotLocal || !_hotspotPeer || if_nametoindex("bridge100")!=index)return NO;
    if(fd>=0) {
        struct sockaddr_in local={0},peer={0};socklen_t size=sizeof(local);
        if(!ohc_nearby_socket_on_interface(fd,index) || getsockname(fd,(struct sockaddr *)&local,&size) ||
           size!=sizeof(local) || local.sin_family!=AF_INET || local.sin_addr.s_addr!=_hotspotLocal)return NO;
        size=sizeof(peer);
        if(getpeername(fd,(struct sockaddr *)&peer,&size) || size!=sizeof(peer) ||
           peer.sin_family!=AF_INET || peer.sin_addr.s_addr!=_hotspotPeer)return NO;
    }
    return ohc_hotspot_neighbor_matches(index,_hotspotPeer,_originalStation) &&
        if_nametoindex("bridge100")==index;
}
#endif
- (BOOL)permitsOriginalSocket:(int)fd now:(int64_t)now {
    [_stateLock lock];
    @try {
        if(!_requireOriginalAssociation)return YES;
#ifdef OHC_DEMO_LOCAL_OWNER
        if(!_receiverSockets.interface_index)return NO;
#endif
        if(_cancelled || _generation<=0 || fd<0 || now<0 || now>=_deadline ||
           !ohc_nearby_socket_on_interface(fd,_receiverSockets.interface_index) ||
           ![_network permitsNearbySocket:fd generation:_generation deadline:_deadline])return NO;
#ifdef OHC_OWNER_REQUIRE_PRIVATE_RELEASE
        if(![self matchesOriginalHotspotSocket:fd])return NO;
#endif
#if defined(OHC_OWNER_REQUIRE_PRIVATE_RELEASE) || defined(OHC_DEMO_LOCAL_OWNER)
        const int64_t checked=ohc_lease_now();
        return checked>=now && checked<_deadline;
#else
        return YES;
#endif
    } @catch(__unused NSException *e) { return NO; }
    @finally { [_stateLock unlock]; }
}
- (BOOL)handoffGeneration:(int64_t)g deadline:(int64_t)d {
    [_stateLock lock];
    BOOL valid=!_cancelled && !_generation && g>0 && d>0;
    if(valid) { _generation=g; _deadline=d; }
    [_stateLock unlock]; return valid;
}
- (BOOL)storeKey:(const uint8_t [16])key {
    [_stateLock lock]; BOOL valid=key && !_cancelled && !_keyStored && _generation>0;
    if(valid) { memcpy(_key,key,16); _keyStored=YES; }
    [_stateLock unlock]; return valid;
}
- (BOOL)deliverTo:(OHCWifiBoundary)sink owner:(uint64_t)owner descriptor:(int)fd {
    uint8_t copy[16]={0};
    [_stateLock lock]; BOOL valid=!_cancelled && !_tcpControl && _keyStored && !_keyTaken && sink && fd>=0;
    if(valid) { memcpy(copy,_key,16);wipeSessionKey(_key);_keyTaken=YES; }
    [_stateLock unlock];
    BOOL accepted=NO;
    @try { if(valid) accepted=sink(owner,_generation,1,fd,copy); }
    @finally { wipeSessionKey(copy); }
    return accepted;
}
- (BOOL)enableLiveControl:(const fe35_bridge_input *)input receiverConfig:(OHCBScanReceiverConfig *)config {
    if(!fe35_bridge_input_shape_valid(input) || !config || _tcpControl || _generation) return NO;
    OHCBKotlinByteArray *root=kotlinBytes(input->root_key,input->root_key_size);
    OHCBKotlinByteArray *a=kotlinBytes(input->const_a,input->const_a_size),*b=kotlinBytes(input->const_b,input->const_b_size);
    @try {
        _tcpControl=[[OHCBNearbyTcpControlBridge alloc] initWithDeviceIdText:[NSString stringWithUTF8String:input->device_id]
            rootKey:root constA:a constB:b];
    } @catch(__unused NSException *e) { return NO; }
    @finally { wipeKotlinBytes(root);wipeKotlinBytes(a);wipeKotlinBytes(b); }
    _receiverConfig=config;_receiverDeviceId=[NSString stringWithUTF8String:input->device_id];
    return _tcpControl!=nil;
}
- (BOOL)enableHiSight:(OHCBHiSightConfig *)config consumer:(id<OHCBHiSightVideoConsumer>)consumer
    closeSink:(void (^)(void))closeSink {
    if(!config || !consumer || !closeSink || !_tcpControl || _generation || _tcpStarted || _cancelled || _closeMediaSink)return NO;
    @try {
        if(![_tcpControl configureHiSightConfig:config consumer:consumer])return NO;
        _closeMediaSink=[closeSink copy];_touchAllowed=config.touchInput;return YES;
    } @catch(__unused NSException *e) {return NO;}
}
- (BOOL)enableSpeakerSetup:(id<OHCNearbySpeakerSetupProvider>)provider {
    [_stateLock lock];
    @try {
        if(!provider || !_tcpControl || _speakerProvider || _speakerPlayback || _generation || _tcpStarted || _cancelled)return NO;
        if(![_tcpControl configureSpeakerSetupPermission:provider])return NO;
        _speakerProvider=provider;return YES;
    } @finally { [_stateLock unlock]; }
}
- (BOOL)enableSpeakerPlayback:(OHCAppleSpeakerSink *)sink {
    [_stateLock lock];
    @try {
        if(!sink || sink.closed || ![_network respondsToSelector:@selector(permitsSpeakerSocket:generation:deadline:ticket:dataSessionId:listener:accepted:)] ||
           !_tcpControl || _speakerProvider || _speakerPlayback || _generation || _tcpStarted || _cancelled)return NO;
        OHCSpeakerPlaybackAdapter *adapter=[OHCSpeakerPlaybackAdapter new];adapter.transport=self;
        if(![_tcpControl configureSpeakerPlaybackPermission:adapter consumer:adapter])return NO;
        _speakerPlayback=adapter;_speakerSink=sink;return YES;
    } @finally { [_stateLock unlock]; }
}
- (BOOL)permitsSpeakerAdvertisementGeneration:(int64_t)g connection:(int64_t)c deadlineMillis:(int64_t)d {
#ifdef OHC_OWNER_REQUIRE_PRIVATE_RELEASE
    if(![self matchesOriginalHotspotSocket:-1])return NO;
#endif
    return !_cancelled && _speakerPlayback && !_speakerSink.closed && g==_generation && c==1 && d==_deadline &&
        [_network permitsSpeakerSocket:-1 generation:g deadline:d ticket:0 dataSessionId:@"" listener:0 accepted:0];
}
/* These callbacks run inside an already-authorized serialized receiver turn.
 * Incarnations are derived from the monotonically increasing ticket, never FD numbers. */
- (BOOL)permitsSpeakerGeneration:(int64_t)g connection:(int64_t)c deadline:(int64_t)d
    ticket:(int32_t)t session:(NSString *)session port:(int32_t)port listener:(int64_t)listener accepted:(int64_t)accepted {
    if(_cancelled || !_speakerPlayback || g!=_generation || c!=1 || d!=_deadline || t<=0 || !session.length)return NO;
    if(!port && !listener && !accepted) {
        if(![_network permitsSpeakerSocket:-1 generation:g deadline:d ticket:t dataSessionId:session listener:0 accepted:0])return NO;
        _speakerProposedSession=[session copy];_speakerProposedTicket=t;return YES;
    }
    if(t!=_speakerTicket || ![_speakerSessionId isEqualToString:session] || !_speakerSockets ||
       port!=_speakerPort || listener!=_speakerListener || listener!=(int64_t)t*2 ||
       _speakerSockets->listener[0]<0 || _speakerSockets->closed)return NO;
    int fd=-1;
    if(accepted) {
        fd=_speakerSockets->connection[0];
        if(accepted!=_speakerAccepted || accepted!=(int64_t)t*2+1 || fd<0 || !_speakerSockets->connected[0])return NO;
    }
#ifdef OHC_OWNER_REQUIRE_PRIVATE_RELEASE
    if(![self matchesOriginalHotspotSocket:fd])return NO;
#endif
    return [_network permitsSpeakerSocket:fd generation:g deadline:d ticket:t dataSessionId:session
        listener:listener accepted:accepted];
}
- (BOOL)consumeSpeakerGeneration:(int64_t)g ticket:(int32_t)t lane:(int64_t)lane navigation:(BOOL)navigation
    data:(OHCBKotlinByteArray *)data offset:(int32_t)offset length:(int32_t)length {
    if(_cancelled || g!=_generation || t!=_speakerTicket || !_speakerAccepted || !data ||
       offset<0 || length<=0 || length>OHC_AUDIO_BYTES || offset>data.size-length)return NO;
    uint8_t bytes[OHC_AUDIO_BYTES];
    @try {
        for(int32_t i=0;i<length;i++)bytes[i]=(uint8_t)[data getIndex:offset+i];
        OHCAudioResult result=[_speakerSink offerGeneration:(uint64_t)g ticket:(uint64_t)t lane:lane
            route:navigation?OHC_AUDIO_NAVIGATION:OHC_AUDIO_MEDIA encoding:OHC_AUDIO_PCM16_LE
            rate:48000 channels:2 bytes:bytes length:(size_t)length];
        return result!=OHC_AUDIO_REJECTED;
    } @finally { memset(bytes,0,sizeof(bytes)); }
}
- (NSArray<OHCBFe35ControlBridgeEvent *> *)driveSpeaker:(int64_t)now {
    if(!_speakerPlayback || !_speakerTicket || !_speakerSockets)return @[];
    if(![self permitsSpeakerGeneration:_generation connection:1 deadline:_deadline ticket:_speakerTicket
            session:_speakerSessionId port:_speakerPort listener:_speakerListener accepted:_speakerAccepted] || ![_speakerSink pump])
        return [_tcpControl cancelSpeakerSetupGeneration:_generation connection:1 ticket:_speakerTicket nowMillis:now];
    if(!_speakerAccepted) {
        if(![_tcpControl speakerPlaybackReadyGeneration:_generation connection:1 ticket:_speakerTicket nowMillis:now])return @[];
        int result=ohc_receiver_accept(_speakerSockets,1);
        if(result<0)return [_tcpControl cancelSpeakerSetupGeneration:_generation connection:1 ticket:_speakerTicket nowMillis:now];
        if(!result)return @[];
        _speakerAccepted=(int64_t)_speakerTicket*2+1;
        return [_tcpControl speakerPlaybackAcceptedGeneration:_generation connection:1 ticket:_speakerTicket
            listener:_speakerListener accepted:_speakerAccepted nowMillis:now];
    }
    uint8_t bytes[8192];ssize_t n=recv(_speakerSockets->connection[0],bytes,sizeof(bytes),0);
    if(n<0 && (errno==EAGAIN || errno==EWOULDBLOCK || errno==EINTR))return @[];
    if(n<0)return [_tcpControl cancelSpeakerSetupGeneration:_generation connection:1 ticket:_speakerTicket nowMillis:now];
    if(!n)return [_tcpControl speakerPlaybackEofGeneration:_generation connection:1 ticket:_speakerTicket accepted:_speakerAccepted nowMillis:now];
    OHCBKotlinByteArray *data=kotlinBytes(bytes,(size_t)n);
    @try { return [_tcpControl speakerPlaybackDataGeneration:_generation connection:1 ticket:_speakerTicket
        accepted:_speakerAccepted data:data nowMillis:now]; }
    @finally { wipeKotlinBytes(data);memset(bytes,0,sizeof(bytes)); }
}
/* While locked. A partially sent frame owns the endpoint: close it before
 * any later ordinary bytes can turn its prefix into a corrupt DMSDP frame. */
- (BOOL)retireSpeaker {
    BOOL cleanFraming=_speakerOffset==0;
    if(!cleanFraming) {
        ohc_receiver_close_fd(&_receiverSockets,&_receiverSockets.connection[1]);
    }
    if(_speakerPlayback) {
        @try { [_speakerSink endGeneration:(uint64_t)_generation ticket:(uint64_t)_speakerTicket]; }
        @catch(__unused NSException *e) { _speakerCleanupFailed=YES; }
        if(_speakerSockets) {
            if(!ohc_receiver_close(_speakerSockets))_speakerCleanupFailed=YES;
            free(_speakerSockets);_speakerSockets=NULL;
        }
        _speakerAccepted=0;_speakerPort=0;_speakerSessionId=nil;
    }
    _speakerTicket=0;_speakerSetupTaken=NO;_speakerOffset=_speakerSize=0;
    memset(_speakerWire,0,sizeof(_speakerWire));
    int64_t handle=_speakerListener;_speakerListener=0;
    if(handle>0 && !_speakerPlayback) {
        @try { if(![_speakerProvider releaseSpeakerListener:handle])_speakerCleanupFailed=YES; }
        @catch(__unused NSException *e) { _speakerCleanupFailed=YES; }
    }
    return cleanFraming && !_speakerCleanupFailed;
}
/* Only endpoint 2's already admitted serial turn may take or advance SETUP.
 * Ordinary output already queued drains before taking SETUP; later ordinary
 * output waits behind the in-flight frame. No send restarts at offset zero. */
- (BOOL)writeSpeakerSetup:(int64_t)now {
    if(!_speakerTicket)return YES;
    int32_t ticket=_speakerTicket;
    if(_speakerSetupTaken && !_speakerSize) return ohc_receiver_flush(&_receiverSockets,2);
    if(!_speakerSetupTaken) {
        if(_receiverSockets.at[1]!=_receiverSockets.count[1]) {
            if(!ohc_receiver_flush(&_receiverSockets,2))return NO;
            if(_receiverSockets.at[1]!=_receiverSockets.count[1])return YES;
        }
        int32_t port=0;int64_t listener=0;
        BOOL claimed=NO;
        if(_speakerPlayback) {
            _speakerSockets=calloc(1,sizeof(*_speakerSockets));
            if(_speakerSockets) {
                ohc_receiver_init(_speakerSockets);
                _speakerSockets->local=_receiverSockets.local;_speakerSockets->peer=_receiverSockets.peer;
                _speakerSockets->interface_index=_receiverSockets.interface_index;
                port=ohc_receiver_listen(_speakerSockets,1);
                if(port>0) { _speakerPort=port;listener=(int64_t)ticket*2;claimed=YES; }
            }
        } else claimed=[_speakerProvider claimSpeakerListenerGeneration:_generation connection:1 deadline:_deadline
                ticket:ticket port:&port handle:&listener];
        if(!claimed) {
            return [self receiverEvents:[_tcpControl cancelSpeakerSetupGeneration:_generation connection:1
                ticket:ticket nowMillis:now] now:now]!=nil && !_speakerTicket;
        }
        _speakerListener=listener;
        NSArray *ready=[self receiverEvents:[_tcpControl speakerSetupListenerGeneration:_generation connection:1
            ticket:ticket port:port listener:listener nowMillis:now] now:now];
        if(!ready)return NO;
        if(!_speakerTicket)return YES;
        NSArray<OHCBFe35ControlBridgeEvent *> *events=[_tcpControl consumeSpeakerSetupGeneration:_generation
            connection:1 ticket:ticket nowMillis:now];
        OHCBFe35ControlBridgeEvent *setup=events.firstObject;
        if(![setup.kind isEqualToString:@"SPEAKER_SETUP"])
            return [self receiverEvents:events now:now]!=nil && !_speakerTicket;
        OHCBKotlinByteArray *frame=setup.frame;
        @try {
            if(events.count!=1 || setup.channel!=2 ||
               setup.byteCount!=ticket || frame.size<=0 || (size_t)frame.size>sizeof(_speakerWire))return NO;
            for(int32_t i=0;i<frame.size;i++)_speakerWire[i]=(uint8_t)[frame getIndex:i];
            _speakerSize=(size_t)frame.size;_speakerSetupTaken=YES;
        } @finally { wipeKotlinBytes(frame); }
    }
    if(!_speakerSize) {
        // Completed ticket no longer owns the control writer; keep ordinary
        // DMSDP responses live while the common lifecycle awaits its reply.
        return ohc_receiver_flush(&_receiverSockets,2);
    }
    NSArray<OHCBFe35ControlBridgeEvent *> *permit=[_tcpControl reportSpeakerSetupWriteGeneration:_generation
        connection:1 ticket:ticket complete:NO nowMillis:now];
    if(permit.count!=1 || ![permit.firstObject.kind isEqualToString:@"SPEAKER_WRITE_ALLOWED"] ||
       permit.firstObject.byteCount!=ticket) {
        return [self receiverEvents:permit now:now]!=nil && !_speakerTicket;
    }
    size_t amount=MIN(_speakerSize,(size_t)128);
#ifdef OPENHC_SCAN_UI_TEST
    if(_testSpeakerBlockWrites)return YES; // deterministic simulated EAGAIN, test target only
    if(_testSpeakerWriteLimit && amount>_testSpeakerWriteLimit)amount=_testSpeakerWriteLimit;
#endif
    ssize_t n=send(_receiverSockets.connection[1],_speakerWire+_speakerOffset,amount,0);
    if(n<0 && (errno==EINTR || errno==EAGAIN || errno==EWOULDBLOCK))return YES;
    if(n<=0)return NO;
    memset(_speakerWire+_speakerOffset,0,(size_t)n);
    _speakerOffset+=(size_t)n;_speakerSize-=(size_t)n;
    if(_speakerSize)return YES;
    _speakerOffset=0;
    NSArray *completed=[_tcpControl reportSpeakerSetupWriteGeneration:_generation connection:1
        ticket:ticket complete:YES nowMillis:now];
    return completed && (!completed.count || ([self receiverEvents:completed now:now]!=nil && !_speakerTicket));
}
/* Requires _stateLock. Readiness is scoped to the original HiSight socket. */
- (BOOL)touchReadyLockedForGeneration:(int64_t)generation deadline:(int64_t)deadline now:(int64_t)now {
    return !_cancelled && _touchAllowed && _tcpStarted && _keyTaken &&
        _receiverSockets.connected[4] && _receiverSockets.connection[4]>=0 &&
        generation==_generation && deadline==_deadline && now>=0 && now<_deadline &&
        [_tcpControl touchReadyGeneration:generation connection:1 nowMillis:now];
}
- (BOOL)touchReadyForGeneration:(int64_t)generation deadline:(int64_t)deadline now:(int64_t)now {
    [_stateLock lock];
    @try {return [self touchReadyLockedForGeneration:generation deadline:deadline now:now];}
    @catch(__unused NSException *exception) {return NO;}
    @finally {[_stateLock unlock];}
}
- (BOOL)stageTouchGeneration:(int64_t)generation deadline:(int64_t)deadline
    action:(int32_t)action x:(double)x y:(double)y now:(int64_t)now {
    return [self stageTouchGeneration:generation deadline:deadline action:action x:x y:y now:now completion:nil];
}
- (BOOL)stageTouchGeneration:(int64_t)generation deadline:(int64_t)deadline
    action:(int32_t)action x:(double)x y:(double)y now:(int64_t)now
    completion:(void (^)(BOOL))completion {
    if(action<0 || action>2 || !isfinite(x) || !isfinite(y) || x<0 || x>1 || y<0 || y>1)return NO;
    [_stateLock lock];
    @try {
        if(![self touchReadyLockedForGeneration:generation deadline:deadline now:now])return NO;
        if(_touchPending) {
            /* Abort on the serial turn; submission never calls a sink or
             * owner close callback under this lock. */
            _touchFailed=YES;[self retireTouch];return NO;
        }
        _touchPending=YES;_touchAction=action;_touchNow=now;_touchX=x;_touchY=y;
        _touchCompletion=[completion copy];return YES;
    } @catch(__unused NSException *e) { _touchFailed=YES;[self retireTouch];return NO; }
    @finally { [_stateLock unlock]; }
}
/* Called with _stateLock held. Never retain an unsent touch suffix. */
- (void)settleTouch:(BOOL)drained {
    void (^completion)(BOOL)=_touchCompletion;
    _touchCompletion=nil;
    // Never run consumer code under the transport state lock.
    if(completion)dispatch_async(dispatch_get_global_queue(QOS_CLASS_USER_INITIATED,0),^{completion(drained);});
}
- (void)retireTouch {
    [self settleTouch:NO];
    _touchAllowed=_touchPending=NO;
    if(_receiverSockets.at[4]!=_receiverSockets.count[4])
        memset(_receiverSockets.pending[4],0,_receiverSockets.count[4]);
    _receiverSockets.at[4]=_receiverSockets.count[4]=0;
}
/* Called only on the authorized endpoint-5 turn with _stateLock held and
 * after checking for readable input/EOF. Queue exactly one packet; a short or
 * blocked write is fatal rather than leaving a gesture suffix for another turn. */
- (BOOL)writeStagedTouch:(int64_t)now {
    // The worker samples now before the owner check. A submission can land
    // during that check and must wait for the next authorized turn.
    if(!_touchPending || now<_touchNow)return YES;
    _touchPending=NO;
    if(now>=_deadline || !_touchAllowed ||
       _receiverSockets.count[4]!=_receiverSockets.at[4])return NO;
    NSArray<OHCBFe35ControlBridgeEvent *> *events=[_tcpControl touchGeneration:_generation connection:1
        action:_touchAction x:_touchX y:_touchY nowMillis:now];
    if(events.count!=1 || ![events[0].kind isEqualToString:@"HISIGHT_WRITE"] || events[0].channel!=5)return NO;
    BOOL drained=[self receiverEvents:events now:now] && ohc_receiver_flush_once_complete(&_receiverSockets,5);
    [self settleTouch:drained];
    return drained;
}
- (fe35_wifi_transport)binding {
    return (fe35_wifi_transport){(__bridge void *)self,wifiStep,wifiCancel,_tcpControl?wifiTcpStep:NULL};
}
- (fe35_bridge_batch)tcpStep:(int)fd bytes:(const uint8_t *)bytes size:(size_t)size now:(int64_t)now {
    @autoreleasepool {
    BOOL eof=!bytes && size==SIZE_MAX;
    if(!_tcpControl || fd<0 || (!eof && (size>65536 || (!bytes && size))) ||
       ![self permitsOriginalSocket:fd now:now] || !_accept(self,fd,now)) {
        [_stateLock lock];[self retireTouch];[_stateLock unlock];return NULL;
    }
    NSMutableArray<OHCBFe35ControlBridgeEvent *> *result=[NSMutableArray array];
    BOOL drive=NO;
    [_stateLock lock];
    @try {
        if(_cancelled || _touchFailed || !_keyStored || now<0 || now>=_deadline) return NULL;
        NSArray<OHCBFe35ControlBridgeEvent *> *events=nil;
        if(!_tcpStarted) {
            if(bytes || size || _keyTaken) return NULL;
            struct sockaddr_in local={0},peer={0};socklen_t length=sizeof(local);
            if(getsockname(fd,(struct sockaddr *)&local,&length) || length!=sizeof(local) || local.sin_family!=AF_INET) return NULL;
            length=sizeof(peer);
            if(getpeername(fd,(struct sockaddr *)&peer,&length) || length!=sizeof(peer) || peer.sin_family!=AF_INET) return NULL;
            _receiverSockets.local=local.sin_addr.s_addr;_receiverSockets.peer=peer.sin_addr.s_addr;_receiverConfigured=YES;
            char localText[INET_ADDRSTRLEN],peerText[INET_ADDRSTRLEN];
            if(!inet_ntop(AF_INET,&local.sin_addr,localText,sizeof(localText)) ||
               !inet_ntop(AF_INET,&peer.sin_addr,peerText,sizeof(peerText)))return NULL;
            OHCBNearbyReceiverDeviceConfig *config=[[OHCBNearbyReceiverDeviceConfig alloc]
                initWithHost:_receiverConfig.host deviceId:_receiverDeviceId
                bluetoothMac:_receiverConfig.bluetoothAddress localIp:[NSString stringWithUTF8String:localText]
                phoneIp:[NSString stringWithUTF8String:peerText] display:nil];
            if(![_tcpControl configureReceiverConfig:config])return NULL;
            OHCBKotlinByteArray *key=kotlinBytes(_key,16);
            _keyTaken=YES;wipeSessionKey(_key);
            @try { events=[_tcpControl startGeneration:_generation connection:1 deadlineMillis:_deadline nowMillis:now sessionKey:key]; }
            @finally { wipeKotlinBytes(key); }
            _tcpStarted=YES;
        } else if(eof) {
            events=[_tcpControl controlClosedGeneration:_generation connection:1 nowMillis:now];
            // A verified Nearby bootstrap detach leaves the DMSDP/HiSight
            // session active even if endpoint 5 has already opened.
            if(events.count!=1 || ![events[0].kind isEqualToString:@"TCP_CONTROL_DETACHED"])
                [self retireTouch];
        } else if(size) {
            OHCBKotlinByteArray *data=kotlinBytes(bytes,size);
            @try { events=[_tcpControl feedGeneration:_generation connection:1 data:data nowMillis:now]; }
            @finally { wipeKotlinBytes(data); }
        } else events=[_tcpControl tickGeneration:_generation connection:1 nowMillis:now];
        NSArray *processed=[self receiverEvents:events now:now];
        if(!processed) return NULL;[result addObjectsFromArray:processed];
        if(receiverTerminal(processed))return retainEvents(result);
        drive=YES;
    } @catch(__unused NSException *e) { return NULL; }
    @finally { if(!drive){[self retireTouch];[self retireSpeaker];}[_stateLock unlock]; }
    NSArray *more=[self driveReceiver:fd now:now];
    if(!more || receiverTerminal(more)) {
        [_stateLock lock];[self retireTouch];[self retireSpeaker];[_stateLock unlock];
        if(!more)return NULL;
    }
    [result addObjectsFromArray:more];return retainEvents(result);
    }
}
/* Called with _stateLock, after original-owner admission. No callback obtains
 * another owner lease; listener readiness is based on actual bound sockets. */
- (NSArray<OHCBFe35ControlBridgeEvent *> *)receiverEvents:(NSArray<OHCBFe35ControlBridgeEvent *> *)events now:(int64_t)now {
    if(!events || !_receiverConfigured || _cancelled) return nil;
    NSMutableArray *todo=[events mutableCopy],*out=[NSMutableArray array];
    BOOL terminal=receiverTerminal(events);
    for(NSUInteger at=0;at<todo.count;at++) {
        if(todo.count>FE35_BRIDGE_MAX_EVENTS) return nil;
        OHCBFe35ControlBridgeEvent *event=todo[at];
        if([event.kind isEqualToString:@"DMSDP_LISTEN"]) {
            int port=ohc_receiver_listen(&_receiverSockets,event.channel);if(port<=0)return nil;
            [todo addObjectsFromArray:[_tcpControl listenerReadyGeneration:_generation connection:1
                endpoint:event.channel port:port nowMillis:now]];
        } else if([event.kind isEqualToString:@"SPEAKER_LISTEN"]) {
            if(terminal)continue;
            if(event.byteCount<=0 || _speakerTicket)return nil;
            if(!_speakerProvider && !_speakerPlayback) {
                [todo addObjectsFromArray:[_tcpControl cancelSpeakerSetupGeneration:_generation connection:1
                    ticket:event.byteCount nowMillis:now]];
                continue; // Optional audio stays denied without a verified provider.
            }
            if(_speakerPlayback) {
                if(_speakerProposedTicket!=event.byteCount || !_speakerProposedSession)return nil;
                _speakerSessionId=_speakerProposedSession;
                _speakerProposedSession=nil;_speakerProposedTicket=0;
            }
            _speakerTicket=event.byteCount;
        } else if([event.kind isEqualToString:@"SPEAKER_CLOSE"] || [event.kind isEqualToString:@"SPEAKER_REJECT"]) {
            if(event.byteCount==_speakerTicket && ![self retireSpeaker])return nil;
        } else if([event.kind isEqualToString:@"SPEAKER_SETUP_READY"]) {
            if(!_speakerListener || event.byteCount!=_speakerTicket)return nil;
        } else if([event.kind isEqualToString:@"SPEAKER_ACCEPTED"]) {
            if(!_speakerPlayback || event.byteCount!=_speakerTicket)return nil;
            if(![_speakerSink beginGeneration:(uint64_t)_generation ticket:(uint64_t)_speakerTicket])
                [todo addObjectsFromArray:[_tcpControl cancelSpeakerSetupGeneration:_generation connection:1
                    ticket:_speakerTicket nowMillis:now]];
        } else if([event.kind hasPrefix:@"SPEAKER_"]) {
            return nil;
        } else if([event.kind isEqualToString:@"HISIGHT_CONNECT"]) {
            if(terminal)continue; // A later terminal event revokes deferred connects in this batch.
            if(!_closeMediaSink || !ohc_receiver_connect(&_receiverSockets,event.channel,event.byteCount))return nil;
        } else if([event.kind isEqualToString:@"DMSDP_WRITE"] || [event.kind isEqualToString:@"HISIGHT_WRITE"]) {
            OHCBKotlinByteArray *data=event.frame;
            if(!data || data.size<=0 || data.size>65538) return nil;
            NSMutableData *copy=[NSMutableData dataWithLength:(NSUInteger)data.size];uint8_t *p=copy.mutableBytes;
            for(int32_t i=0;i<data.size;i++)p[i]=(uint8_t)[data getIndex:i];
            BOOL ok=ohc_receiver_queue(&_receiverSockets,event.channel,p,copy.length);
            memset(p,0,copy.length);wipeKotlinBytes(data);if(!ok)return nil;
        } else if(![@[@"DMSDP_ENCRYPTED",@"DMSDP_PEER_DEVICE_INFO",@"DMSDP_PEER_SERVICE_INFO",
                      @"DMSDP_SERVICE_STATUS",@"DMSDP_SERVICES_EMPTY",@"DMSDP_SERVICES_SENT",@"DMSDP_DISCONNECT_NOTIFIED",
                      @"DMSDP_TIME_SYNC_ACKED",@"HISIGHT_NEGOTIATED",@"HISIGHT_PLAY_ACCEPTED"] containsObject:event.kind]) {
            if(( [event.kind isEqualToString:@"TCP_DISCONNECT"] || [event.kind isEqualToString:@"TCP_REJECTED"] ) && _closeMediaSink) {
                // Best-effort reference TEARDOWN, one nonblocking authorized turn.
                // Pending output must not be certified drained or silently discarded.
                if(_receiverSockets.at[2]!=_receiverSockets.count[2] &&
                   ![self permitsOriginalSocket:_receiverSockets.connection[2] now:now])return nil;
                if(!ohc_receiver_flush(&_receiverSockets,3) || _receiverSockets.at[2]!=_receiverSockets.count[2])return nil;
            }
            [out addObject:event];if(receiverTerminal(@[event]))return out;
        }
    }
    return out;
}
- (NSArray<OHCBFe35ControlBridgeEvent *> *)driveReceiver:(int)fd now:(int64_t)now {
    NSMutableArray *out=[NSMutableArray array];
    for(int endpoint=1;endpoint<=5;endpoint++) {
        // No synchronous owner callback while holding the state lock: revocation
        // on that executor takes the same lock. Each bounded I/O turn revalidates.
        if(!_accept(self,fd,now))return nil;
        [_stateLock lock];
        @try {
            if(_cancelled || _touchFailed || now>=_deadline)return nil;
            int accepted=endpoint<=2?ohc_receiver_accept(&_receiverSockets,endpoint):ohc_receiver_finish_connect(&_receiverSockets,endpoint);
            if(accepted<0)return nil;
            int i=endpoint-1,socketFD=_receiverSockets.connection[i];
            // The connected flag also prevents reaccept after a clean FIN.
            // Revalidate only live descriptors before releasing events or doing I/O.
            if(socketFD>=0 && _receiverSockets.connected[i] &&
               ![self permitsOriginalSocket:socketFD now:now])return nil;
            if(accepted) {
                NSArray *events=[self receiverEvents:[_tcpControl endpointConnectedGeneration:_generation connection:1
                    endpoint:endpoint nowMillis:now] now:now];
                if(!events)return nil;[out addObjectsFromArray:events];
                if(receiverTerminal(events))return out;
            }
            // Preserve ordinary endpoint-2 response ordering before claiming SETUP,
            // but never advance its private frame until inbound control is drained.
            if(endpoint==2) {
                if(!_speakerSetupTaken && !ohc_receiver_flush(&_receiverSockets,2))return nil;
            } else if(endpoint!=5 && !ohc_receiver_flush(&_receiverSockets,endpoint))return nil;
            if(socketFD<0 || !_receiverSockets.connected[i])continue;
            uint8_t bytes[4096];ssize_t n=recv(socketFD,bytes,sizeof(bytes),0);
            if(n<0 && (errno==EAGAIN || errno==EWOULDBLOCK || errno==EINTR)) {
                if(errno!=EINTR && endpoint==2 && _speakerTicket && ![self writeSpeakerSetup:now])return nil;
                if(endpoint==5 && errno!=EINTR && ![self writeStagedTouch:now]) {
                    _touchFailed=YES;[self retireTouch];return nil;
                }
                continue;
            }
            if(n<0)return nil;
            NSArray *events=nil;
            if(!n) {
                if(endpoint==2 && ![self retireSpeaker])return nil;
                // All queued output must settle before allowing session EOF.
                if(_receiverSockets.count[i]!=_receiverSockets.at[i])return nil;
                if(!ohc_receiver_close_fd(&_receiverSockets,&_receiverSockets.connection[i]))return nil;
                events=[_tcpControl endpointClosedGeneration:_generation connection:1 endpoint:endpoint nowMillis:now];
                // Common returns no event for a clean DMSDP setup FIN, or
                // a HiSight control FIN after PLAY while video is still live.
                // Neither socket is the endpoint that owns the touch gesture.
                BOOL detached=(endpoint==1 || endpoint==3) && events && events.count==0;
                if(!detached)[self retireTouch];
            } else {
                OHCBKotlinByteArray *data=kotlinBytes(bytes,(size_t)n);
                @try { events=[_tcpControl endpointDataGeneration:_generation connection:1 endpoint:endpoint data:data nowMillis:now]; }
                @finally { wipeKotlinBytes(data);memset(bytes,0,sizeof(bytes)); }
            }
            events=[self receiverEvents:events now:now];if(!events)return nil;[out addObjectsFromArray:events];
            if(receiverTerminal(events))return out;
        } @catch(__unused NSException *e) { return nil; }
        @finally { [_stateLock unlock]; }
    }
    if(_speakerPlayback) {
        if(!_accept(self,fd,now))return nil;
        [_stateLock lock];
        @try {
            if(_cancelled || now>=_deadline)return nil;
            NSArray *events=[self receiverEvents:[self driveSpeaker:now] now:now];
            if(!events)return nil;[out addObjectsFromArray:events];
        } @catch(__unused NSException *e) { return nil; }
        @finally { [_stateLock unlock]; }
    }
    return out;
}
- (fe35_bridge_batch)step:(enum fe35_wifi_io)event bridge:(fe35_bridge_handle)bridge
    now:(int64_t)now descriptor:(int)fd listener:(int *)listener peer:(uint32_t *)peer {
    @autoreleasepool {
        [_stateLock lock];
        BOOL valid=!_cancelled && _keyStored && _generation>0 && now>=0 && now<_deadline;
        if(event==FE35_WIFI_BEGIN) { valid=valid && !_begun; if(valid) _begun=YES; }
        else valid=valid && _begun;
        [_stateLock unlock];
        if(!valid) return NULL;
        OHCBFe35ControlBridge *b=(__bridge OHCBFe35ControlBridge *)bridge;
        @try {
            if(event==FE35_WIFI_BEGIN) {
#ifdef OHC_DEMO_LOCAL_OWNER
                if(!_requireOriginalAssociation)return NULL;
#endif
#if defined(OHC_OWNER_REQUIRE_PRIVATE_RELEASE) || defined(OHC_DEMO_LOCAL_OWNER)
                [_networkLock lock];
                BOOL admitted=NO,hasBoundary=NO;
                @try {
                    hasBoundary=[_network respondsToSelector:@selector(beginAuthenticatedGeneration:deadline:)];
                    admitted=hasBoundary && [_network beginAuthenticatedGeneration:_generation deadline:_deadline];
                } @finally { [_networkLock unlock]; }
                if(!admitted)return NULL;
                const int64_t checked=hasBoundary?ohc_lease_now():now;
                if(checked<now || checked>=_deadline)return NULL;
                now=checked;
#endif
                return retainEvents([b authenticatedGeneration:_generation connection:1 deadlineMillis:_deadline nowMillis:now]);
            }
            if(event==FE35_WIFI_ACCEPT) {
                if(_requireOriginalAssociation) {
                    NSString *mac=[b wifiStationMacGeneration:_generation connection:1 nowMillis:now];
                    if(!mac)return NULL;
#ifdef OHC_OWNER_REQUIRE_PRIVATE_RELEASE
                    uint8_t station[6];
                    if(!ohc_hotspot_parse_mac(mac.UTF8String,station) ||
                       !ohc_hotspot_radio_has_station(&_originalRadio,station))return NULL;
                    const int64_t checked=ohc_lease_now();
                    if(checked<now || checked>=_deadline)return NULL;
#endif
                    [_networkLock lock];
                    @try {
                        if(![_network bindReportedStationMAC:mac generation:_generation deadline:_deadline])return NULL;
                    } @finally { [_networkLock unlock]; }
#ifdef OHC_OWNER_REQUIRE_PRIVATE_RELEASE
                    [_stateLock lock];
                    const BOOL pinned=!_cancelled && !memcmp(_originalStation,(const uint8_t[6]){0},6);
                    if(pinned)memcpy(_originalStation,station,6);
                    [_stateLock unlock];
                    if(!pinned)return NULL;
#endif
                }
                if(![self permitsOriginalSocket:fd now:now])return NULL;
                NSArray<OHCBFe35ControlBridgeEvent *> *events=[b tcpAcceptedGeneration:_generation connection:1 nowMillis:now];
                if(events.count!=1 || ![events[0].kind isEqualToString:@"TCP_CONTROL_ACCEPTED"] ||
                    !_accept(self,fd,now)) return NULL;
                return retainEvents(events);
            }
            if(event==FE35_WIFI_LISTEN) {
                if(!_ready || !_networkConfig) return NULL;
                [_networkLock lock];int socketFD=-1;NSString *peerAddress=nil;
                @try { socketFD=[_network openListener];peerAddress=[_network acceptedPeerIPv4]; }
                @finally { [_networkLock unlock]; }
                struct in_addr expected={0},car={0};uint16_t port=0;
                if(inet_pton(AF_INET,_networkConfig.carIp.UTF8String,&car)!=1 ||
                    !peerAddress || inet_pton(AF_INET,peerAddress.UTF8String,&expected)!=1) return NULL;
#if defined(OHC_OWNER_REQUIRE_PRIVATE_RELEASE) || defined(OHC_DEMO_LOCAL_OWNER)
                if(_requireOriginalAssociation) {
                    const unsigned interface=original_hotspot_interface(car.s_addr);
                    if(!interface || !ohc_nearby_socket_on_interface(socketFD,interface))return NULL;
                    [_stateLock lock];
                    const BOOL pinned=!_cancelled && !_receiverSockets.interface_index;
                    if(pinned) {
                        _receiverSockets.interface_index=interface;
#ifdef OHC_OWNER_REQUIRE_PRIVATE_RELEASE
                        _hotspotLocal=car.s_addr;
                        _hotspotPeer=expected.s_addr;
#endif
                    }
                    [_stateLock unlock];
                    if(!pinned)return NULL;
                }
#endif
                if(!ohc_nearby_prepare_listener(socketFD,car.s_addr,&port))return NULL;
                *listener=socketFD;*peer=expected.s_addr;
                return retainEvents([b wifiListeningGeneration:_generation connection:1 port:port nowMillis:now]);
            }
            if(event!=FE35_WIFI_NETWORK) return NULL;
#ifndef OHC_DEMO_LOCAL_OWNER
            if(_ready) return retainEvents(@[]);
#endif
            [_networkLock lock];
            OHCBWifiNetworkConfig *info=nil;
            @try { info=[_network poll]; }
            @finally { [_networkLock unlock]; }
#ifdef OHC_DEMO_LOCAL_OWNER
            /* Keep Showcase-style discovery active until the phone joins,
             * without reporting NETWORK_READY a second time. */
            if(_ready)return info?retainEvents(@[]):NULL;
#endif
            if(!info) return retainEvents(@[]);
#ifdef OHC_OWNER_REQUIRE_PRIVATE_RELEASE
            if(_requireOriginalAssociation) {
                ohc_hotspot_radio live;
                uint8_t bssid[6];
                if(info.mode!=OHCBWifiMode.hotspot || !ohc_hotspot_parse_mac(info.bssid.UTF8String,bssid) ||
                   !ohc_hotspot_radio_read(&live) || live.frequency_mhz!=(unsigned)info.frequencyMhz ||
                   memcmp(live.bssid,bssid,sizeof(bssid)))return NULL;
                const int64_t checked=ohc_lease_now();
                if(checked<now || checked>=_deadline)return NULL;
                _originalRadio=live;
            }
#endif
            _networkConfig=info;_ready=YES;
            return retainEvents([b networkReadyGeneration:_generation connection:1 info:info nowMillis:now]);
        } @catch(__unused NSException *e) { return NULL; }
    }
}
- (BOOL)cancel {
    [self revoke];_networkConfig=nil;
    [_stateLock lock];BOOL socketsClosed=ohc_receiver_close(&_receiverSockets) && !_mediaCleanupFailed && !_speakerCleanupFailed;[_stateLock unlock];
    [_networkLock lock]; BOOL closed=NO;
    @try { closed=[_network close]; } @catch(__unused NSException *e) { closed=NO; }
    @finally { [_networkLock unlock]; } return closed && socketsClosed;
}
- (void)revoke {
    [_stateLock lock];
    @try {
        _cancelled=YES;[self retireTouch];[self retireSpeaker];wipeSessionKey(_key);
        _speakerProposedSession=nil;_speakerProposedTicket=0;
        @try { [_speakerSink close]; } @catch(__unused NSException *e) { _speakerCleanupFailed=YES; }
        @try { [_tcpControl close]; } @catch(__unused NSException *e) { _mediaCleanupFailed=YES; }
        if(_closeMediaSink) {
            void (^close)(void)=_closeMediaSink;_closeMediaSink=nil;
            @try { close(); } @catch(__unused NSException *e) { _mediaCleanupFailed=YES; }
        }
    }
    @finally { [_stateLock unlock]; }
}
- (void)dealloc {
    wipeSessionKey(_key);
    [self retireSpeaker];
    @try { [_speakerSink close]; } @catch(__unused NSException *e) { }
    if(_receiverInitialized)ohc_receiver_close(&_receiverSockets);
    @try { [_tcpControl close]; } @catch(__unused NSException *e) { }
    @try { if(_closeMediaSink)_closeMediaSink(); } @catch(__unused NSException *e) { }
}
@end
static int authStep(void *p, enum fe36_io_event event, int64_t incarnation,
                    const uint8_t *bytes, size_t size, int64_t now, fe36_io_send send, void *context) {
    return [(__bridge OHCFe36AuthTransport *)p step:event incarnation:incarnation
        bytes:bytes size:size now:now send:send context:context];
}
static int authCommit(void *p,int64_t incarnation,int64_t now) {
    OHCFe36AuthTransport *a=(__bridge OHCFe36AuthTransport *)p;
    return [a commitIncarnation:incarnation now:now] ? 0 : -1;
}
static void authCancel(void *p) { [(__bridge OHCFe36AuthTransport *)p cancel]; }
@implementation OHCFe36AuthTransport
- (instancetype)initWithConfig:(OHCBFe36AuthConfig *)config trust:(id<OHCBTrustStore>)trust
    commit:(BOOL (^)(OHCFe36AuthTransport *,int64_t,int64_t))commit {
    if(!config || !trust || !commit) return nil;
    if((self=[super init])) {
        _lock=[NSLock new]; _commit=[commit copy];
        _auth=[[OHCBFe36AuthSessionBridge alloc] initWithConfig:config trust:trust];
        if(!_auth) return nil;
    } return self;
}
- (BOOL)handoff:(OHCBScanReceiverEvent *)event now:(int64_t)now deadline:(int64_t)deadline {
    [_lock lock];
    @try {
        if(_handed || _cancelled) return NO;
        _handed=YES; _generation=event.generation;
        NSArray *actions=[_auth handoffEvent:event nowMillis:now deadlineMillis:deadline];
        return actions.count==1 && [((OHCBFe36AuthAction *)actions[0]).kind isEqualToString:@"OPEN_AUTH_CONNECTION"];
    } @catch(__unused NSException *e) { _cancelled=YES; return NO; }
    @finally { [_lock unlock]; }
}
- (fe36_auth_transport)binding { return (fe36_auth_transport){(__bridge void *)self,authStep,authCommit,authCancel}; }
- (BOOL)commitIncarnation:(int64_t)incarnation now:(int64_t)now { return _commit && _commit(self,incarnation,now); }
- (int)step:(enum fe36_io_event)event incarnation:(int64_t)incarnation
    bytes:(const uint8_t *)bytes size:(size_t)size now:(int64_t)now
    send:(fe36_io_send)send context:(void *)context {
    @autoreleasepool {
        NSArray<OHCBFe36AuthAction *> *actions=nil;
        [_lock lock];
        @try {
            if(!_handed || _cancelled || _candidate || !send) return -1;
            if(event==FE36_IO_CONNECTED) actions=[_auth connectedGeneration:_generation connection:incarnation nowMillis:now];
            else if(event==FE36_IO_TICK) actions=[_auth tickGeneration:_generation nowMillis:now];
            else if(event==FE36_IO_DATA && bytes && size && size<=4096) {
                OHCBKotlinByteArray *copy=kotlinBytes(bytes,size);
                @try { actions=[_auth receiveGeneration:_generation connection:incarnation bytes:copy nowMillis:now]; }
                @finally { wipeKotlinBytes(copy); }
            } else return -1;
        } @catch(__unused NSException *e) { return -1; }
        @finally { [_lock unlock]; }
        if(actions.count>32) { [self cancel]; return -1; }
        BOOL verified=NO;
        for(OHCBFe36AuthAction *action in actions) {
            if([action.kind isEqualToString:@"SEND"]) {
                OHCBKotlinByteArray *data=action.bytes;
                if(!data || data.size<=0 || data.size>65536) { wipeKotlinBytes(data); [self cancel]; return -1; }
                uint8_t copy[4096]; int failed=0;
                for(int32_t at=0;at<data.size && !failed;) {
                    size_t part=MIN(sizeof(copy),(size_t)(data.size-at));
                    for(size_t j=0;j<part;j++) copy[j]=(uint8_t)[data getIndex:at+(int32_t)j];
                    failed=send(context,copy,part); memset(copy,0,sizeof(copy)); at+=(int32_t)part;
                }
                wipeKotlinBytes(data);
                if(failed) { [self cancel]; return -1; }
            } else if([action.kind isEqualToString:@"AUTHENTICATED"]) verified=YES;
            else { [self cancel]; return -1; }
        }
        [_lock lock];
        int result=_cancelled ? -1 : (verified ? 1 : 0);
        if(result==1) _candidate=YES;
        [_lock unlock]; return result;
    }
}
- (BOOL)deliver:(int64_t)incarnation now:(int64_t)now sink:(OHCFe36KeySink)sink {
    uint8_t key[16]={0}; BOOL valid=NO;
    [_lock lock];
    @try {
        if(!_candidate || _cancelled || _delivered || !sink) return NO;
        OHCBKotlinByteArray *data=[_auth takeSessionKeyGeneration:_generation connection:incarnation nowMillis:now];
        if(data.size==16) { for(int32_t i=0;i<16;i++) key[i]=(uint8_t)[data getIndex:i]; valid=YES; _delivered=YES; }
        wipeKotlinBytes(data);
    } @catch(__unused NSException *e) { valid=NO; }
    @finally { [_lock unlock]; }
    @try { if(valid) sink(_generation,incarnation,key); }
    @finally { memset(key,0,sizeof(key)); }
    return valid;
}
- (void)cancel {
    [_lock lock];
    @try { if(!_cancelled) { _cancelled=YES; [_auth stopGeneration:_generation]; } }
    @finally { [_lock unlock]; }
}
@end
