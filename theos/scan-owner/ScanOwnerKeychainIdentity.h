#import <Foundation/Foundation.h>
#include <stdint.h>
#ifdef OHC_START_GUARD_RECEIVER_PREFLIGHT
#include "../mach-receipt-candidate/StartTrustPolicy.h"
#endif

NS_ASSUME_NONNULL_BEGIN
/* The sealed provider supplies the entitled access group and independently
 * pinned SHA-256 of the exact identity asset bytes. The Keychain item is never
 * selected by an IPC request. The consumer borrows bytes synchronously and
 * must not retain them. No file, interactive authentication, or fallback. */
BOOL ohc_owner_with_keychain_identity(NSString *accessGroup,const uint8_t *expectedDigest,
    BOOL (^consume)(const uint8_t *bytes,NSUInteger length));
#ifdef OHC_START_GUARD_RECEIVER_PREFLIGHT
/* Installed, verified policy and target validation are mandatory. Add only. */
bool ohc_start_receiver_keychain_import(const ohc_start_trust_policy *,NSData *,
    BOOL (^validate)(const uint8_t *,NSUInteger));
bool ohc_start_receiver_keychain_rollback(const ohc_start_trust_policy *);
#endif
NS_ASSUME_NONNULL_END
