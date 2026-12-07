#include "ScanOnDemandGuard.h"

#ifdef OHC_GUARD_EXEC_CUSTODY
bool ohc_native_fixed_on_demand_apple_effect(ohc_native_authority *,const ohc_recovery_journal *,
    ohc_native_effect);
#endif

/* The partial Apple effect link is not a private-stack recovery backend. */
bool ohc_on_demand_guard_recovery_ready(ohc_native_authority *a,const ohc_native_binding *binding) {
    (void)a;(void)binding;return false;
}

/* ARM, FINALIZE and private-stack effects require the device provider. */
bool ohc_on_demand_guard_effect(ohc_native_authority *a,ohc_recovery_journal *journal,ohc_native_effect effect) {
#ifdef OHC_GUARD_EXEC_CUSTODY
    /* Explicitly keep the partial Apple link out of every unimplemented
     * operation, including ARM and FINALIZE. A future change to the Apple
     * executor cannot accidentally give this unavailable backend authority. */
    switch(effect) {
        case OHC_N_UNLOAD_DAEMON:case OHC_N_UNLOAD_TOOL:
        case OHC_N_LOAD_DAEMON:case OHC_N_LOAD_TOOL:
            return ohc_native_fixed_on_demand_apple_effect(a,journal,effect);
        default:return false;
    }
#else
    (void)a;(void)journal;(void)effect;return false;
#endif
}

bool ohc_on_demand_guard_quiesce(ohc_native_authority *a) {(void)a;return false;}
