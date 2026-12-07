/* Exercise the production deferred entry without any effect or device data. */
#import "../theos/scan-owner/ScanDeviceNearbyNetwork.h"
#include "../theos/scan-owner/ScanHotspotMIS.h"
#include "../theos/scan-owner/ScanLeaseChannel.h"
#include <assert.h>
#include <stdio.h>

static unsigned samples, acquisitions;
static int64_t clock_ms=100;
static bool hotspot_off=true;
int64_t ohc_lease_now(void) { return clock_ms; }
bool ohc_hotspot_mis_baseline_off(void) { samples++; return hotspot_off; }
id<OHCNearbyNetwork> ohc_device_nearby_network_platform(const ohc_native_binding *binding) {
    assert(binding->launch.generation==7 && binding->launch.deadline==200);
    acquisitions++;return nil;
}
bool ohc_device_nearby_network_interface(id<OHCNearbyNetwork> network) { return network!=nil; }

int main(void) {
    @autoreleasepool {
        const ohc_native_binding pin={.launch={.generation=7,.deadline=200},.video={.generation=7,.deadline=200}};
        id<OHCNearbyNetwork> preScan=ohc_device_nearby_network(&pin);
        assert(preScan && !samples && !acquisitions && ![preScan poll] && [preScan openListener]==-1);
        assert([preScan close] && [preScan close] && !samples && !acquisitions);
        assert(![preScan beginAuthenticatedGeneration:7 deadline:200]);
        id<OHCNearbyNetwork> network=ohc_device_nearby_network(&pin);
        assert(![network beginAuthenticatedGeneration:8 deadline:200]);
        assert(![network beginAuthenticatedGeneration:7 deadline:201]);
        assert(!samples && !acquisitions);
        assert(![network beginAuthenticatedGeneration:7 deadline:200]);
        assert(![network beginAuthenticatedGeneration:7 deadline:200]);
        assert(samples==1 && acquisitions==1 && ![network poll] && [network openListener]==-1 && [network close]);
        id<OHCNearbyNetwork> busy=ohc_device_nearby_network(&pin);
        hotspot_off=false;
        assert(![busy beginAuthenticatedGeneration:7 deadline:200] && samples==2 && acquisitions==1 && [busy close]);
        id<OHCNearbyNetwork> expired=ohc_device_nearby_network(&pin);
        clock_ms=200;
        assert(![expired beginAuthenticatedGeneration:7 deadline:200] && samples==2 && acquisitions==1);
        assert(!ohc_device_nearby_network(&pin));
    }
    puts("DEFERRED_DEVICE_NEARBY_OK;PRE_SCAN_INERT;ORIGINAL_BINDING;POST_FE36_FAIL_CLOSED;NO_RADIO");
    return 0;
}
