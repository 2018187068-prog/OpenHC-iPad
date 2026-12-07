#import "ScanDeviceNearbyNetwork.h"

/* No signed, independently recoverable hotspot provider is linked yet.
 * This denial occurs after FE36, before any AP effect or credentials. */
id<OHCNearbyNetwork> ohc_device_nearby_network_platform(const ohc_native_binding *binding) {
    (void)binding;
    return nil;
}
