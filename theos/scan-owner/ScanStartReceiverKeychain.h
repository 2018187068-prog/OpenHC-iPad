#ifndef OHC_SCAN_START_RECEIVER_KEYCHAIN_H
#define OHC_SCAN_START_RECEIVER_KEYCHAIN_H
#include "../mach-receipt-candidate/StartTrustPolicy.h"

/* Check the installed protected item against the digest from the verified
 * deployment policy. Only report a match. No bytes or Keychain attributes
 * leave this call. Provisioning and profile validation remain separate. */
bool ohc_start_receiver_keychain_matches(const ohc_start_trust_policy *);
#endif
