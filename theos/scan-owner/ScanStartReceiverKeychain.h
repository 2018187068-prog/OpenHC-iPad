#ifndef OHC_SCAN_START_RECEIVER_KEYCHAIN_H
#define OHC_SCAN_START_RECEIVER_KEYCHAIN_H
#include "../mach-receipt-candidate/StartTrustPolicy.h"

/* Check the installed protected item against the digest from the verified
 * deployment policy. Only report a match. No bytes or Keychain attributes
 * leave this call. Provisioning and profile validation remain separate. */
bool ohc_start_receiver_keychain_matches(const ohc_start_trust_policy *);
#include "ScanConfigRecordFD.h"

/* Guard checks the parsed identity against its own controller before Start effects.
 * Returns the original v1 bytes on success, empty storage on failure.
 * The caller owns the output and must wipe it after use. */
bool ohc_start_guard_receiver_identity_preflight(const ohc_start_trust_policy *,int64_t deadline,
    ohc_config_record *record);
/* Read-only material checks before ARM. Network availability is a separate gate. */
bool ohc_start_guard_media_matches(const ohc_start_trust_policy *);
bool ohc_start_guard_protected_trust_available(void);
/* Root-only administrative import from a private regular file on stdin. */
bool ohc_start_guard_admin_receiver_identity(bool rollback);
#endif
