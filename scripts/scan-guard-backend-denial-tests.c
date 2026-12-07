#include "../theos/scan-owner/ScanOnDemandGuard.h"
#include <assert.h>
#include <stdio.h>

int main(void) {
    ohc_native_binding binding={0};
    ohc_recovery_journal journal={0};
    ohc_observer_channel channel={0};
    assert(!ohc_on_demand_guard_bind_recovery(NULL,&binding,&channel));
    assert(!ohc_on_demand_guard_recovery_ready(NULL,&binding));
    assert(!ohc_on_demand_guard_quiesce(NULL));
    for(int i=-1;i<=OHC_N_EFFECT_COUNT;i++)
        assert(!ohc_on_demand_guard_effect(NULL,&journal,(ohc_native_effect)i));
    puts("GUARD_UNBOUND_RECOVERY_DENIAL_OK;NO_DEVICE_EFFECTS");
    return 0;
}
