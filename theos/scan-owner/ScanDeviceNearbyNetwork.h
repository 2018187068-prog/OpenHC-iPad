#pragma once
#import "../NearbyWifiTransport.h"
#include "ScanNativeRecoveryCandidate.h"

/* Original Owner's deferred network entry. Construction is inert and only
 * pins the original binding; it does not claim that a hotspot is available. */
id<OHCNearbyNetwork> _Nullable ohc_device_nearby_network(const ohc_native_binding * _Nonnull);

/* Platform provider called only at the authenticated Nearby boundary, after
 * independently checking the OFF/down baseline. Construction is inert: an
 * eventual implementation must have independent cleanup before its first
 * effect and may never return a pre-existing or foreign AP. */
id<OHCNearbyNetwork> _Nullable ohc_device_nearby_network_platform(const ohc_native_binding * _Nonnull);

/* Interface-only validation. Does not poll, open, or close the provider. */
bool ohc_device_nearby_network_interface(id<OHCNearbyNetwork> _Nullable);
