#include "ScanOnDemandGuard.h"

/* Candidate link has no sealed platform effect implementation. Never fall
 * back to the existing fixed (shared BTstack) backend. */
bool ohc_on_demand_guard_effect(ohc_native_authority *a,ohc_recovery_journal *journal,ohc_native_effect effect) {
    (void)a;(void)journal;(void)effect;return false;
}

bool ohc_on_demand_guard_quiesce(ohc_native_authority *a) {(void)a;return false;}
