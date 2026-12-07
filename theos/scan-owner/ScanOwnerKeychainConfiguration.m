#import "ScanOwnerConfiguration.h"
#import "ScanOwnerKeychainIdentity.h"
#include "ScanLeaseChannel.h"
#ifdef OHC_OWNER_REQUIRE_PRIVATE_RELEASE
#include "../mach-receipt-candidate/StartTrustPolicy.h"
#include "ScanPrivateStackPeerIdentity.h"
#include <string.h>
#endif

OHCScanOwnerConfiguration *ohc_owner_configuration_from_keychain(
        ohc_native_binding original,NSString *accessGroup,const uint8_t *expectedDigest,
        int64_t lifetimeMillis,id<OHCBTrustStore> trust,id<OHCNearbyNetwork> network,
        OHCBHiSightConfig *profile,NSData *profileCommitment) {
    const int64_t before=ohc_lease_now();
    /* Receiver configuration carries a maximum budget. Guard and Owner both
     * load the same policy after some of the original deadline has passed. */
    if(before<0 || original.launch.deadline<=before || lifetimeMillis<=0 ||
       lifetimeMillis>OHC_LEASE_MAX_MS || original.launch.deadline-before>lifetimeMillis)return nil;
#ifdef OHC_OWNER_REQUIRE_PRIVATE_RELEASE
    /* Read the policy independently in the Owner process. The digest retained
     * by the issuer for this session must agree with the installed policy. */
    ohc_start_trust_policy policy;
    ohc_private_stack_peer_identity owner;
    if(!expectedDigest || !ohc_start_trust_policy_load(&policy) ||
       !ohc_start_trust_policy_has_receiver_config(&policy) ||
       policy.epoch!=original.launch.policy_epoch || !policy.has_media_parameters ||
       memcmp(policy.media_peer,original.video.peer,sizeof(policy.media_peer)) ||
       memcmp(policy.media_profile,original.video.profile,sizeof(policy.media_profile)) ||
       memcmp(expectedDigest,policy.receiver_config_digest,sizeof(policy.receiver_config_digest)) ||
       !ohc_private_stack_identity_self(&owner) ||
       memcmp(owner.code_hash,policy.hash[OHC_START_OWNER],sizeof(owner.code_hash)))return nil;
    expectedDigest=policy.receiver_config_digest;
    const ohc_start_media_parameters signedMedia=policy.media;
    @try {
        profile=[[OHCBHiSightConfig alloc] initWithScreenWidth:signedMedia.screen_width
            screenHeight:signedMedia.screen_height videoWidth:signedMedia.video_width
            videoHeight:signedMedia.video_height fps:signedMedia.fps dpi:signedMedia.dpi
            gop:signedMedia.gop?[OHCBInt numberWithInt:signedMedia.gop]:nil
            bitrate:signedMedia.bitrate?[OHCBInt numberWithInt:signedMedia.bitrate]:nil
            touchInput:YES keyInput:NO mediaKeyInput:NO textInput:NO deviceType:signedMedia.device_type];
        profileCommitment=[NSData dataWithBytes:policy.media_profile length:sizeof(policy.media_profile)];
    } @catch(__unused NSException *exception) {return nil;}
#ifdef OHC_START_KEYCHAIN_ACCESS_GROUP
    if (![accessGroup isEqualToString:@OHC_START_KEYCHAIN_ACCESS_GROUP]) return nil;
#endif
#endif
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
