#import "ScanDeviceNearbyNetwork.h"
#include "ScanOwnerConfigurationGate.h"
#include "ScanHotspotMIS.h"
#include <syslog.h>

bool ohc_device_guard_network_preflight(const ohc_native_binding *binding) {
    @autoreleasepool {
        @try {
            if(!ohc_hotspot_mis_baseline_off()) {
                syslog(LOG_ERR,"OPENHC_START_GUARD_HOTSPOT_OFF_BASELINE_DENIED");
                return false;
            }
            return ohc_device_nearby_network_interface(ohc_device_nearby_network(binding));
        }
        @catch(__unused NSException *exception) {return false;}
    }
}
