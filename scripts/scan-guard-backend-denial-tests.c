#include "../theos/scan-owner/ScanOnDemandGuard.h"
#include <assert.h>
#include <stdio.h>

/* Deliberately inert counter: no system calls, configuration or device access. */
static unsigned dispatches;
bool ohc_native_fixed_on_demand_apple_effect(ohc_native_authority *a,
    const ohc_recovery_journal *j,ohc_native_effect effect) {
    (void)a;(void)j;(void)effect;
    dispatches++;
    return false;
}
int main(void) {
    ohc_native_binding binding={0};
    ohc_recovery_journal journal={0};
    assert(!ohc_on_demand_guard_recovery_ready(NULL,&binding));
    assert(!ohc_on_demand_guard_quiesce(NULL));
    for(int i=-1;i<=OHC_N_EFFECT_COUNT;i++) {
        const unsigned before=dispatches;
        const bool apple=i==OHC_N_UNLOAD_DAEMON || i==OHC_N_UNLOAD_TOOL ||
            i==OHC_N_LOAD_DAEMON || i==OHC_N_LOAD_TOOL;
        assert(!ohc_on_demand_guard_effect(NULL,&journal,(ohc_native_effect)i));
        assert(dispatches==before+(apple?1u:0u));
    }
    /* Only the four already-existing Apple operations can reach that link.
     * ARM, FINALIZE and private stack effects must never reach it. */
    assert(dispatches==4);
    puts("GUARD_RECOVERY_UNAVAILABLE_DISPATCH_DENIAL_OK;NO_DEVICE_EFFECTS");
    return 0;
}
