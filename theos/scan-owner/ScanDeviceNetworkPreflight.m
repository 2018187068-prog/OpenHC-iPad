#import "ScanDeviceNearbyNetwork.h"
#include "ScanOwnerConfigurationGate.h"

bool ohc_device_guard_network_preflight(const ohc_native_binding *binding) {
    @autoreleasepool {
        @try {return ohc_device_nearby_network_interface(ohc_device_nearby_network(binding));}
        @catch(__unused NSException *exception) {return false;}
    }
}
