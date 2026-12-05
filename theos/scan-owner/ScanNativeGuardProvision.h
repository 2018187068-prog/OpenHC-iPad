#ifndef OHC_SCAN_GUARD_PROVISION_H
#define OHC_SCAN_GUARD_PROVISION_H
#include "ScanNativeRecoveryCandidate.h"
#include <stdint.h>
/* Reserved direct-exec ABI; no values may come from argv/environment/UI. */
#define OHC_GUARD_OBSERVER_FD 6
#define OHC_GUARD_LEASE_FD 7
#define OHC_GUARD_PINS_FD 8
#define OHC_GUARD_PROVISION_VERSION 1u
typedef struct {
    uint32_t version, size;
    uint64_t attempt;
    ohc_native_binding binding;
    uint8_t guard_incarnation[16];
} ohc_guard_provision_pins;

bool ohc_guard_provision_pins_valid(const ohc_guard_provision_pins *,int64_t now);
#endif
