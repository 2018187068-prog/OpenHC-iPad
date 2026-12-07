#include "../theos/scan-owner/ScanOnDemandGuard.h"
#include <assert.h>
#include <stdio.h>

/* The legacy executor is outside this test. An unexpected call must fail. */
bool ohc_native_fixed_apply(ohc_native_authority *a,ohc_native_effect e) {
    (void)a;(void)e;assert(0);return false;
}
ohc_native_child ohc_native_fixed_original_state(ohc_native_authority *a) {
    (void)a;assert(0);return OHC_N_CHILD_UNKNOWN;
}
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
