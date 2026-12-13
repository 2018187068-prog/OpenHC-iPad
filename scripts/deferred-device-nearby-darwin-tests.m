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

#ifdef OHC_DEMO_LOCAL_OWNER
#include "../theos/Fe35InboundStage.h"

@interface OHCReadinessFixture : NSObject <OHCNearbyNetwork>
@property(nonatomic) unsigned stage;
@end
@implementation OHCReadinessFixture
- (OHCBWifiNetworkConfig *)poll { return nil; }
- (int)openListener { return -1; }
- (NSString *)acceptedPeerIPv4 { return @""; }
- (BOOL)close { return YES; }
- (unsigned)demoReadinessStage { return self.stage; }
@end

static void test_demo_readiness(const ohc_native_binding *pin) {
    OHCReadinessFixture *provider=[OHCReadinessFixture new];
    provider.stage=ohc_fe35_inbound_stage_code("WIFI_BRIDGE_ADDRESS_NOT_READY");
    __block unsigned factoryCalls=0;
    id<OHCNearbyNetwork> network=ohc_device_nearby_network_with_factory(pin,
        ^id<OHCNearbyNetwork>(const ohc_native_binding *binding) {
            assert(binding->launch.generation==7 && binding->launch.deadline==200);
            factoryCalls++;
            return provider;
        });
    assert(network && [network respondsToSelector:@selector(demoReadinessStage)]);
    assert([network demoReadinessStage]==0 && factoryCalls==0);
    assert([network beginAuthenticatedGeneration:7 deadline:200] && factoryCalls==1);
    assert(provider.stage && [network demoReadinessStage]==provider.stage);
    provider.stage=ohc_fe35_inbound_stage_code("WIFI_NETWORK_READY_NEGOTIATION");
    assert(provider.stage && [network demoReadinessStage]==provider.stage && factoryCalls==1);
    assert([network close] && [network demoReadinessStage]==0);
}
#endif

int main(void) {
    @autoreleasepool {
        const ohc_native_binding pin={.launch={.generation=7,.deadline=200},.video={.generation=7,.deadline=200}};
#ifdef OHC_DEMO_LOCAL_OWNER
        test_demo_readiness(&pin);
        puts("DEFERRED_DEMO_READINESS_FORWARDING_OK");
#endif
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
