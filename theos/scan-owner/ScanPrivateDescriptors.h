#ifndef OHC_SCAN_PRIVATE_DESCRIPTORS_H
#define OHC_SCAN_PRIVATE_DESCRIPTORS_H
#include "ScanNativeRecoveryCandidate.h"
/* Internal launcher plumbing. Only the sealed issuer can supply an authority;
 * a connected descriptor or binding alone never constructs one. Pair order is
 * OWNER_CONTROL<->FOREGROUND_CONTROL, OWNER_MEDIA<->FOREGROUND_MEDIA, and
 * OWNER_LEASE<->GUARD_LEASE. Owner spawn transfers only its two roles to child
 * fd3/fd4. Foreground and lease endpoints remain in this provisioner custodian
 * until separately issued or deterministically closed by destroy(). No pair
 * transfers config/keys or grants. */
typedef struct ohc_private_descriptors ohc_private_descriptors;
typedef enum { OHC_P_OWNER_CONTROL, OHC_P_FOREGROUND_CONTROL,
    OHC_P_OWNER_MEDIA, OHC_P_FOREGROUND_MEDIA,
    OHC_P_OWNER_LEASE, OHC_P_GUARD_LEASE, OHC_P_ROLE_COUNT } ohc_private_role;
ohc_private_descriptors *ohc_private_descriptors_create(ohc_native_authority *,int64_t now);
/* Exactly-once ownership transfer, with fresh same-authority/binding/deadline
 * checks. Callers close transferred fds; destroy closes all untaken endpoints. */
int ohc_private_descriptors_take(ohc_private_descriptors *,ohc_native_authority *,ohc_private_role,int64_t now);
/* Atomically publish the fixed owner roles as a pair. Each non-NULL output is
 * first set to -1; NULL or aliased outputs fail without consuming a role.
 * A failed second take closes the already-transferred control endpoint. */
bool ohc_private_descriptors_take_owner_pair(ohc_private_descriptors *,
    ohc_native_authority *,int64_t now,int *owner_control,int *owner_media);
void ohc_private_descriptors_revoke(ohc_private_descriptors *);
void ohc_private_descriptors_destroy(ohc_private_descriptors *);
/* Structural check ONLY; safe to use in exec file actions after authorization. */
bool ohc_private_connected_stream(int fd);
#endif
