#pragma once
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

/* Device Start image policy, not a Start grant. A pin identifies a role's
 * image only when compared with an independently obtained kernel audit token.
 * An actual grant also requires the original process incarnation and custody. */
typedef enum {
    OHC_START_UI, OHC_START_ISSUER, OHC_START_LAUNCHER, OHC_START_GUARD,
    OHC_START_OWNER, OHC_START_OBSERVER, OHC_START_BTDAEMON, OHC_START_ROLE_COUNT
} ohc_start_image_role;
enum { OHC_START_CDHASH_SIZE=20,
    OHC_START_POLICY_BODY_SIZE=16+OHC_START_ROLE_COUNT*OHC_START_CDHASH_SIZE,
    OHC_START_POLICY_MAX_SIZE=OHC_START_POLICY_BODY_SIZE+72 };
typedef struct {
    uint64_t epoch;
    uint8_t hash[OHC_START_ROLE_COUNT][OHC_START_CDHASH_SIZE];
} ohc_start_trust_policy;

/* P-256/SHA-256 detached signature over OHCST001, big-endian deployment
 * epoch and the ordered, distinct nonzero CDHashes above. The verification
 * key and exact epoch are compiled into the role executables, not provided
 * by the peer, IPC, or manifest. On denial out is zero, never stale. */
bool ohc_start_trust_policy_verify(const uint8_t *,size_t,ohc_start_trust_policy *out);
/* No caller-selected path or fallback to diagnostic policy. */
bool ohc_start_trust_policy_load(ohc_start_trust_policy *out);
