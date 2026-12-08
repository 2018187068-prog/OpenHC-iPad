#import "ScanOwnerConfiguration.h"
#include "ScanLocalControllerIdentity.h"
#include <string.h>
#if defined(OHC_START_GUARD_RECEIVER_PREFLIGHT)
#import "ScanOwnerKeychainIdentity.h"
#include "ScanStartReceiverKeychain.h"
#include "ScanLeaseChannel.h"
#include "ScanPrivateStackPeerIdentity.h"
#include <CommonCrypto/CommonDigest.h>
#include <errno.h>
#include <sys/stat.h>
#include <unistd.h>
#ifndef OHC_START_KEYCHAIN_ACCESS_GROUP
#define OHC_START_KEYCHAIN_ACCESS_GROUP ""
#endif
#ifndef OHC_START_RECEIVER_TARGET_SHA256
#define OHC_START_RECEIVER_TARGET_SHA256 ""
#endif
#endif

#import "ScanOwnerSignedMedia.h"

#if defined(OHC_OWNER_REQUIRE_PRIVATE_RELEASE) || defined(OHC_START_GUARD_RECEIVER_PREFLIGHT)
OHCBHiSightConfig *ohc_owner_signed_media_profile(const ohc_start_media_parameters *media) {
    @try {
        return [[OHCBHiSightConfig alloc] initWithScreenWidth:media->screen_width
            screenHeight:media->screen_height videoWidth:media->video_width
            videoHeight:media->video_height fps:media->fps dpi:media->dpi
            gop:media->gop?[OHCBInt numberWithInt:media->gop]:nil
            bitrate:media->bitrate?[OHCBInt numberWithInt:media->bitrate]:nil
            touchInput:YES keyInput:NO mediaKeyInput:NO textInput:NO deviceType:media->device_type];
    } @catch(__unused NSException *exception) {return nil;}
}
#endif

bool ohc_owner_media_profile_matches(OHCBHiSightConfig *profile,const uint8_t *expected) {
    if(!profile || !expected)return false;
    @try {
        OHCBKotlinByteArray *computed=[OHCBOwnerMediaProfile.shared commitmentProfile:profile];
        if(computed.size!=32)return false;
        unsigned different=0;
        for(int32_t i=0;i<computed.size;i++)different|=(uint8_t)[computed getIndex:i]^expected[i];
        return different==0;
    } @catch(__unused NSException *exception) {return false;}
}

/* Transfer the parser's exact v1 record to caller-owned storage. */
static OHCBOwnerReceiverIdentity *parse_identity(const uint8_t *asset,size_t assetSize,
        NSString *localAddress,int64_t lifetimeMillis,ohc_config_record *record) {
    if(!asset || !assetSize || assetSize>65536 || !localAddress || lifetimeMillis<=0 ||
       lifetimeMillis>OHC_LEASE_MAX_MS)return nil;
    OHCBKotlinByteArray *encoded=nil,*bridge=nil;
    OHCBOwnerReceiverIdentity *identity=nil;
    @try {
        encoded=[OHCBKotlinByteArray arrayWithSize:(int32_t)assetSize];
        for(int32_t i=0;i<encoded.size;i++)[encoded setIndex:i value:(int8_t)asset[i]];
        identity=[OHCBOwnerReceiverIdentity.companion parseAsset:encoded
            localAddress:localAddress lifetimeMillis:lifetimeMillis];
        bridge=[identity takeBridgeRecord];
        if(bridge.size<=0 || (size_t)bridge.size>sizeof(record->bytes))return nil;
        record->size=(size_t)bridge.size;
        for(int32_t i=0;i<bridge.size;i++)record->bytes[i]=(uint8_t)[bridge getIndex:i];
        return identity;
    } @catch(__unused NSException *exception) {return nil;}
    @finally {
        for(int32_t i=0;i<encoded.size;i++)[encoded setIndex:i value:0];
        for(int32_t i=0;i<bridge.size;i++)[bridge setIndex:i value:0];
        [identity discardBridgeRecord];
    }
}

static NSString *local_controller_address(bool require_target_pin) {
    uint8_t address[6];
    if(!ohc_owner_read_local_bd_addr(address))return nil;
    if(require_target_pin) {
#ifdef OHC_START_GUARD_RECEIVER_PREFLIGHT
        static const char expected[65]=OHC_START_RECEIVER_TARGET_SHA256;
        const char hex[]="0123456789abcdef";
        uint8_t digest[CC_SHA256_DIGEST_LENGTH]={0};
        unsigned difference=1;
        if(strlen(expected)==2*sizeof(digest) && CC_SHA256(address,sizeof(address),digest)) {
            difference=0;
            for(size_t i=0;i<sizeof(digest);i++) {
                difference|=(unsigned)(hex[digest[i]>>4]^expected[2*i]);
                difference|=(unsigned)(hex[digest[i]&15]^expected[2*i+1]);
            }
        }
        fe35_bridge_input_wipe(digest,sizeof(digest));
        if(difference) {fe35_bridge_input_wipe(address,sizeof(address));return nil;}
#else
        fe35_bridge_input_wipe(address,sizeof(address));
        return nil;
#endif
    }
    NSString *text=[NSString stringWithFormat:@"%02X:%02X:%02X:%02X:%02X:%02X",
        (unsigned)address[0],(unsigned)address[1],(unsigned)address[2],
        (unsigned)address[3],(unsigned)address[4],(unsigned)address[5]];
    fe35_bridge_input_wipe(address,sizeof(address));
    return text;
}

#if defined(OHC_START_GUARD_RECEIVER_PREFLIGHT)
static BOOL validate_receiver(const uint8_t *asset,NSUInteger size,ohc_config_record *record,
        NSString *address) {
    fe35_bridge_input input={0};
    @try {
        OHCBOwnerReceiverIdentity *identity=parse_identity(asset,size,
            address,OHC_LEASE_MAX_MS,record);
        return identity.receiver && identity.authentication &&
            fe35_bridge_input_decode(record->bytes,record->size,&input) &&
            fe35_bridge_input_shape_valid(&input) &&
            [identity.authentication.selfAuthId isEqualToString:[NSString stringWithUTF8String:input.device_id]];
    } @finally {fe35_bridge_input_wipe(&input,sizeof(input));}
}

bool ohc_start_guard_admin_receiver_identity(bool rollback) {
    if(getuid()!=0 || geteuid()!=0 || ![@OHC_START_KEYCHAIN_ACCESS_GROUP length] ||
       sizeof(OHC_START_RECEIVER_TARGET_SHA256)!=65)return false;
    ohc_start_trust_policy policy;
    ohc_private_stack_peer_identity self;
    if(!ohc_start_trust_policy_load(&policy) || !ohc_start_trust_policy_has_receiver_config(&policy) ||
       !ohc_private_stack_identity_self(&self) ||
       memcmp(self.code_hash,policy.hash[OHC_START_GUARD],sizeof(self.code_hash)) ||
       !ohc_start_guard_media_matches(&policy))return false;
    @autoreleasepool {
        NSString *address=local_controller_address(true);
        if(!address)return false;
        if(rollback)return ohc_start_receiver_keychain_rollback(&policy);
        struct stat info;
        if(fstat(STDIN_FILENO,&info) || !S_ISREG(info.st_mode) || info.st_uid!=0 ||
           (info.st_mode&07777)!=0600 || info.st_nlink!=1 || info.st_size<=0 || info.st_size>65536 ||
           lseek(STDIN_FILENO,0,SEEK_CUR)!=0)return false;
        NSMutableData *asset=[NSMutableData dataWithLength:(NSUInteger)info.st_size];
        uint8_t *bytes=asset.mutableBytes;
        if(!bytes)return false;
        ohc_config_record record={0};
        ohc_config_record *scratch=&record;
        @try {
            NSUInteger offset=0;
            while(offset<asset.length) {
                ssize_t n=read(STDIN_FILENO,bytes+offset,asset.length-offset);
                if(n<0 && errno==EINTR)continue;
                if(n<=0)return false;
                offset+=(NSUInteger)n;
            }
            uint8_t trailing=0;
            const ssize_t remainder=read(STDIN_FILENO,&trailing,1);
            fe35_bridge_input_wipe(&trailing,1);
            if(remainder!=0)return false;
            return ohc_start_receiver_keychain_import(&policy,asset,^BOOL(const uint8_t *value,NSUInteger size) {
                return validate_receiver(value,size,scratch,address);
            });
        } @catch(__unused NSException *exception) {return false;}
        @finally {
            fe35_bridge_input_wipe(bytes,asset.length);
            fe35_bridge_input_wipe(&record,sizeof(record));
        }
    }
}

bool ohc_start_guard_media_matches(const ohc_start_trust_policy *policy) {
    if(!policy || !policy->has_media_parameters)return false;
    @autoreleasepool {
        OHCBHiSightConfig *profile=ohc_owner_signed_media_profile(&policy->media);
        return profile.videoWidth==policy->video_width && profile.videoHeight==policy->video_height &&
            ohc_owner_media_profile_matches(profile,policy->media_profile);
    }
}

bool ohc_start_guard_receiver_identity_preflight(const ohc_start_trust_policy *policy,int64_t deadline,
        ohc_config_record *record) {
    if(!record)return false;
    fe35_bridge_input_wipe(record,sizeof(*record));
    const int64_t before=ohc_lease_now();
    if(!ohc_start_trust_policy_has_receiver_config(policy) || before<0 || deadline<=before ||
       deadline-before>OHC_LEASE_MAX_MS)return false;
    bool ready=false;
    @autoreleasepool {
        @try {
            const BOOL loaded=ohc_owner_with_keychain_identity(@OHC_START_KEYCHAIN_ACCESS_GROUP,
                policy->receiver_config_digest, ^BOOL(const uint8_t *asset,NSUInteger size) {
                    return validate_receiver(asset,size,record,local_controller_address(false));
                });
            const int64_t after=ohc_lease_now();
            ready=loaded && after>=before && after<deadline;
        } @catch(__unused NSException *exception) {
            ready=false;
        } @finally {
            if(!ready)fe35_bridge_input_wipe(record,sizeof(*record));
        }
    }
    return ready;
}
#endif

OHCScanOwnerConfiguration *ohc_owner_configuration_from_identity_asset(
        ohc_native_binding original,const uint8_t *asset,size_t assetSize,NSString *localAddress,
        int64_t lifetimeMillis,id<OHCBTrustStore> trust,id<OHCNearbyNetwork> network,
        OHCBHiSightConfig *profile,NSData *profileCommitment) {
    if(!trust || !network || !profile || profileCommitment.length!=sizeof(original.video.profile) ||
       memcmp(profileCommitment.bytes,original.video.profile,sizeof(original.video.profile)))return nil;
    ohc_config_record record={0};
    @try {
        if(!ohc_owner_media_profile_matches(profile,original.video.profile))return nil;
        OHCBOwnerReceiverIdentity *identity=parse_identity(asset,assetSize,localAddress,lifetimeMillis,&record);
        if(!identity)return nil;
        return ohc_owner_configuration_from_bridge_record(original,identity.receiver,record.bytes,record.size,
            identity.authentication,trust,network,profile,profileCommitment);
    } @catch(__unused NSException *exception) {return nil;}
    @finally {fe35_bridge_input_wipe(&record,sizeof(record));}
}
OHCScanOwnerConfiguration *ohc_owner_configuration_from_local_controller(
        ohc_native_binding original,const uint8_t *asset,size_t assetSize,
        int64_t lifetimeMillis,id<OHCBTrustStore> trust,id<OHCNearbyNetwork> network,
        OHCBHiSightConfig *profile,NSData *profileCommitment) {
    return ohc_owner_configuration_from_identity_asset(original,asset,assetSize,
        local_controller_address(false),lifetimeMillis,trust,network,profile,profileCommitment);
}
