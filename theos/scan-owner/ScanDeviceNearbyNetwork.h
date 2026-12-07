#pragma once
#import "../NearbyWifiTransport.h"
#include "ScanNativeRecoveryCandidate.h"

/* Sealed platform factory: construction must not start a hotspot, mutate a
 * service, or claim a peer. Return nil without independently available
 * target capabilities; the actual network will be scoped to this binding. */
id<OHCNearbyNetwork> _Nullable ohc_device_nearby_network(const ohc_native_binding * _Nonnull);

/* Interface-only validation. Does not poll, open, or close the provider. */
bool ohc_device_nearby_network_interface(id<OHCNearbyNetwork> _Nullable);
