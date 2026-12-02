#ifndef OHC_SCAN_RECOVERY_SERVICE_LOOKUP_H
#define OHC_SCAN_RECOVERY_SERVICE_LOOKUP_H

#include "ScanNativeRecoveryCandidate.h"
#include <stddef.h>
#include <string.h>

typedef enum {
    OHC_SERVICE_SCOPE_UNKNOWN = 0,
    OHC_SERVICE_SCOPE_SYSTEM,
    OHC_SERVICE_SCOPE_OTHER
} ohc_service_lookup_scope;

typedef enum {
    OHC_SERVICE_LOOKUP_FAILED = 0,
    OHC_SERVICE_LOOKUP_AMBIGUOUS,
    OHC_SERVICE_LOOKUP_REGISTERED,
    OHC_SERVICE_LOOKUP_AUTHORITATIVE_NOT_FOUND
} ohc_service_lookup_status;

typedef struct {
    ohc_service_lookup_scope scope;
    ohc_service_lookup_status status;
    const char *label;
    size_t label_size;
} ohc_service_lookup;

/* Borrowed evidence for one sample. The independent collector must establish
 * the resolved bootstrap domain and exact lookup label, including for not-found.
 * REGISTERED and AUTHORITATIVE_NOT_FOUND require definitive same-scope results.
 * This conversion uses only the registration state reported by that collector. */
static inline ohc_native_presence ohc_recovery_btserver_le_observed(const ohc_service_lookup *lookup) {
    static const char label[] = "com.apple.BTServer.le";
    if (!lookup || lookup->scope != OHC_SERVICE_SCOPE_SYSTEM ||
        !lookup->label || lookup->label_size != sizeof(label) - 1 ||
        memcmp(lookup->label, label, sizeof(label) - 1) != 0) {
        return OHC_N_UNKNOWN;
    }
    switch (lookup->status) {
        case OHC_SERVICE_LOOKUP_REGISTERED:
            return OHC_N_PRESENT;
        case OHC_SERVICE_LOOKUP_AUTHORITATIVE_NOT_FOUND:
            return OHC_N_ABSENT;
        default:
            return OHC_N_UNKNOWN;
    }
}

#endif
