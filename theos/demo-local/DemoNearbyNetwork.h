#pragma once
#import "../scan-owner/ScanDeviceNearbyNetwork.h"
#include "DemoNetworkInput.h"
#include "../scan-owner/ScanHotspotRadio.h"

/* First mode or channel query failure in this one-session Owner process. */
demo_radio_mode_failure demo_nearby_radio_failure(void);

/* An authorized Demo-only discovery schedule, with no network credentials.
 * While waiting for FE36 it is driven by a private timer; once the factory
 * adopts it, only the existing Nearby polls drive it until the join boundary. */
@interface OHCDemoHotspotDiscovery : NSObject
- (instancetype)initWithNext:(int64_t)next deadline:(int64_t)deadline;
- (void)startWaiting;
- (void)stop;
- (uint8_t)firstDiscoveryProgress;
- (uint8_t)bridgeObservation;
@end

/* The deferred factory calls this only for the original authenticated FE36
 * binding. Returns a non-secret denial on failure; never logs credentials. */
id<OHCNearbyNetwork> demo_nearby_start(const ohc_native_binding *,const demo_network_input *,
    OHCDemoHotspotDiscovery *,uint8_t *denial);
