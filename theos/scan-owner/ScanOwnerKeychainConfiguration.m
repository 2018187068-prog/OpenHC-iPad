#import "ScanOwnerConfiguration.h"
#import "ScanOwnerKeychainIdentity.h"
#include "ScanLeaseChannel.h"

OHCScanOwnerConfiguration *ohc_owner_configuration_from_keychain(
        ohc_native_binding original,NSString *accessGroup,const uint8_t expectedDigest[32],
        int64_t lifetimeMillis,id<OHCBTrustStore> trust,id<OHCNearbyNetwork> network,
        OHCBHiSightConfig *profile,NSData *profileCommitment) {
    const int64_t before=ohc_lease_now();
    if(before<0 || original.launch.deadline<=before ||
       original.launch.deadline-before>OHC_LEASE_MAX_MS || lifetimeMillis<=0 ||
       lifetimeMillis>original.launch.deadline-before)return nil;
    __block OHCScanOwnerConfiguration *snapshot=nil;
    const BOOL loaded=ohc_owner_with_keychain_identity(accessGroup,expectedDigest,
        ^BOOL(const uint8_t *bytes,NSUInteger length) {
            snapshot=ohc_owner_configuration_from_local_controller(original,bytes,length,lifetimeMillis,
                trust,network,profile,profileCommitment);
            return snapshot!=nil;
        });
    const int64_t after=ohc_lease_now();
    return loaded && after>=before && after<original.launch.deadline?snapshot:nil;
}
