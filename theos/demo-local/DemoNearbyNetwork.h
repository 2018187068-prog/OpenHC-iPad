#pragma once
#import "../scan-owner/ScanDeviceNearbyNetwork.h"
#include "DemoNetworkInput.h"

/* The deferred factory calls this only for the original authenticated FE36
 * binding. Returns a non-secret denial on failure; never logs credentials. */
id<OHCNearbyNetwork> demo_nearby_start(const ohc_native_binding *,const demo_network_input *,uint8_t *denial);
