#ifndef OHC_SCAN_PRIVATE_DESCRIPTORS_H
#define OHC_SCAN_PRIVATE_DESCRIPTORS_H
#include "ScanNativeRecoveryCandidate.h"
/* Internal launcher plumbing. Only the sealed issuer can supply an authority;
 * a connected descriptor or binding alone never constructs one. These pairs
 * do not change owner/lease admission or transfer sensitive config/keys. */
typedef struct ohc_private_descriptors ohc_private_descriptors;
typedef enum { OHC_P_OWNER_CONTROL, OHC_P_FOREGROUND_CONTROL,
    OHC_P_OWNER_MEDIA, OHC_P_FOREGROUND_MEDIA,
    OHC_P_OWNER_LEASE, OHC_P_GUARD_LEASE, OHC_P_ROLE_COUNT } ohc_private_role;
ohc_private_descriptors *ohc_private_descriptors_create(ohc_native_authority *,int64_t now);
/* Exactly-once ownership transfer, with fresh same-authority/binding/deadline
 * checks. Callers close transferred fds; destroy closes all untaken endpoints. */
int ohc_private_descriptors_take(ohc_private_descriptors *,ohc_native_authority *,ohc_private_role,int64_t now);
void ohc_private_descriptors_revoke(ohc_private_descriptors *);
void ohc_private_descriptors_destroy(ohc_private_descriptors *);
/* Structural check ONLY; safe to use in exec file actions after authorization. */
bool ohc_private_connected_stream(int fd);
#endif
