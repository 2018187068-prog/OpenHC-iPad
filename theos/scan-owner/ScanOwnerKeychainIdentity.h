#import <Foundation/Foundation.h>
#include <stdint.h>

NS_ASSUME_NONNULL_BEGIN
/* The sealed provider supplies the entitled access group and independently
 * pinned SHA-256 of the exact identity asset bytes. The Keychain item is never
 * selected by an IPC request. The consumer borrows bytes synchronously and
 * must not retain them. No file, interactive authentication, or fallback. */
BOOL ohc_owner_with_keychain_identity(NSString *accessGroup,const uint8_t expectedDigest[32],
    BOOL (^consume)(const uint8_t *bytes,NSUInteger length));
NS_ASSUME_NONNULL_END
