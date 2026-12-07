#import "ScanDeviceNearbyNetwork.h"
#include "ScanHotspotMIS.h"
#include "ScanLeaseChannel.h"
#include <syslog.h>

/* Owned by the original worker. OHCNearbyWifiTransport serializes every call
 * with its network lock; no capability is passed back to the UI. */
@interface OHCDeferredDeviceNearbyNetwork : NSObject <OHCNearbyNetwork>
- (instancetype)initWithBinding:(const ohc_native_binding *)original;
@end

@implementation OHCDeferredDeviceNearbyNetwork {
    ohc_native_binding _original;
    id<OHCNearbyNetwork> _platform;
    BOOL _attempted, _ready, _closed, _closeCertain, _providerUncertain;
}
- (instancetype)initWithBinding:(const ohc_native_binding *)original {
    if((self=[super init]))_original=*original;
    return self;
}
- (BOOL)current {
    const int64_t now=ohc_lease_now();
    return !_closed && now>=0 && now<_original.launch.deadline;
}
- (BOOL)beginAuthenticatedGeneration:(int64_t)generation deadline:(int64_t)deadline {
    if(_attempted || _closed || generation!=(int64_t)_original.launch.generation ||
       deadline!=_original.launch.deadline || ![self current])return NO;
    _attempted=YES; /* No retry or reselection under the same Start. */
    if(!ohc_hotspot_mis_baseline_off() || ![self current]) {
        syslog(LOG_NOTICE,"OPENHC_NEARBY_AFTER_FE36_HOTSPOT_BASELINE_DENIED");
        return NO;
    }
    /* An exception cannot prove an eventual provider had no side effects. */
    _providerUncertain=YES;
    _platform=ohc_device_nearby_network_platform(&_original);
    _providerUncertain=NO;
    if(!ohc_device_nearby_network_interface(_platform)) {
        syslog(LOG_NOTICE,"OPENHC_NEARBY_AFTER_FE36_PLATFORM_DENIED");
        return NO;
    }
    _ready=[self current];
    return _ready;
}
- (OHCBWifiNetworkConfig *)poll { return _ready && [self current]?[_platform poll]:nil; }
- (int)openListener { return _ready && [self current]?[_platform openListener]:-1; }
- (NSString *)acceptedPeerIPv4 { return _ready && [self current]?[_platform acceptedPeerIPv4]:@""; }
- (BOOL)close {
    if(_closed)return _closeCertain;
    _closed=YES;_ready=NO;
    _closeCertain=!_providerUncertain && (!_platform || [_platform close]);
    _platform=nil;
    return _closeCertain;
}
- (BOOL)bindReportedStationMAC:(NSString *)mac generation:(int64_t)generation deadline:(int64_t)deadline {
    return _ready && generation==(int64_t)_original.launch.generation && deadline==_original.launch.deadline &&
        [self current] && [_platform bindReportedStationMAC:mac generation:generation deadline:deadline];
}
- (BOOL)permitsNearbySocket:(int)fd generation:(int64_t)generation deadline:(int64_t)deadline {
    return _ready && generation==(int64_t)_original.launch.generation && deadline==_original.launch.deadline &&
        [self current] && [_platform permitsNearbySocket:fd generation:generation deadline:deadline];
}
- (BOOL)permitsSpeakerSocket:(int)fd generation:(int64_t)generation deadline:(int64_t)deadline
    ticket:(int32_t)ticket dataSessionId:(NSString *)session listener:(int64_t)listener accepted:(int64_t)accepted {
    return _ready && generation==(int64_t)_original.launch.generation && deadline==_original.launch.deadline &&
        [self current] && [_platform permitsSpeakerSocket:fd generation:generation deadline:deadline
        ticket:ticket dataSessionId:session listener:listener accepted:accepted];
}
@end

id<OHCNearbyNetwork> ohc_device_nearby_network(const ohc_native_binding *binding) {
    const int64_t now=ohc_lease_now();
    if(!binding || now<0 || !binding->launch.generation || binding->launch.generation>INT64_MAX ||
       binding->launch.generation!=binding->video.generation ||
       binding->launch.deadline!=binding->video.deadline || now>=binding->launch.deadline ||
       binding->launch.deadline-now>OHC_LEASE_MAX_MS)return nil;
    return [[OHCDeferredDeviceNearbyNetwork alloc] initWithBinding:binding];
}
