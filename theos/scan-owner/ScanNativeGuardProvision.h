#ifndef OHC_SCAN_GUARD_PROVISION_H
#define OHC_SCAN_GUARD_PROVISION_H
#include "ScanNativeRecoveryCandidate.h"
#include <stdint.h>
/* Reserved direct-exec ABI; no values may come from argv/environment/UI. */
#define OHC_GUARD_OBSERVER_FD 6
#define OHC_GUARD_LEASE_FD 7
#define OHC_GUARD_PINS_FD 8
#ifdef OHC_ON_DEMAND_FOREGROUND_EXEC_FIXTURE
/* The no-radio test has its synthetic journal at fd 12. */
#define OHC_GUARD_FOREGROUND_FD 14
#else
#define OHC_GUARD_FOREGROUND_FD 12
#endif
#define OHC_GUARD_PROVISION_VERSION 1u
typedef struct {
    uint32_t version, size;
    uint64_t attempt;
    ohc_native_binding binding;
    uint8_t guard_incarnation[16];
} ohc_guard_provision_pins;

bool ohc_guard_provision_pins_valid(const ohc_guard_provision_pins *,int64_t now);
/* Sealed Guard-only link operation. The provider must independently identify
 * the original transaction and authenticate BOTH inherited endpoints, and
 * verify exact binding, attempt, incarnation and live deadline. It may not
 * derive trusted pins from this request, descriptor metadata or UID alone.
 * No caller-supplied path, PID, configuration or journal is accepted here. */
ohc_native_authority *ohc_native_authority_provision_guard(const ohc_guard_provision_pins *,
    int original_lease,int independent_observer);
/* Pin this Guard executor to its fresh attached journal and stage local Owner custody before ARM. START
 * can only take the original, matching locally held Owner bundle; launcher
 * process-local state does not carry across exec. */
bool ohc_native_fixed_pin_guard(ohc_native_authority *,const ohc_guard_provision_pins *);
#endif
