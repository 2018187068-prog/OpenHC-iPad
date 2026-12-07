#import <OpenHCBridge/OpenHCBridge.h>

NS_ASSUME_NONNULL_BEGIN

/* Caller authenticates the persistent lock directory and fixed Owner access group.
 * The same directory and access group must be used by every Owner for this record.
 * Retains a close-on-exec duplicate of the directory on success. */
id<OHCBTrustStore> _Nullable ohc_owner_open_protected_trust(int directory, NSString *accessGroup);

/* Fixed deployment root/group shared by the actual Guard and Owner. */
id<OHCBTrustStore> _Nullable ohc_owner_open_device_trust(void);

NS_ASSUME_NONNULL_END
