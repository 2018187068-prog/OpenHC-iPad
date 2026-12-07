#import "ScanOwnerKeychainIdentity.h"
#include "ScanStartReceiverKeychain.h"
#import <LocalAuthentication/LocalAuthentication.h>
#import <Security/Security.h>
#include <CommonCrypto/CommonDigest.h>

static const NSUInteger assetLimit=65536;

BOOL ohc_owner_with_keychain_identity(NSString *accessGroup,const uint8_t *expectedDigest,
    BOOL (^consume)(const uint8_t *,NSUInteger)) {
    if(!accessGroup.length || !expectedDigest || !consume)return NO;
    LAContext *context=[LAContext new];
    if(!context)return NO;
    context.interactionNotAllowed=YES;
    NSDictionary *query=@{(__bridge id)kSecClass:(__bridge id)kSecClassGenericPassword,
        (__bridge id)kSecAttrService:@"io.github.gcbond.openhc.fe36",
        (__bridge id)kSecAttrAccount:@"receiver-identity-v1",
        (__bridge id)kSecAttrAccessGroup:accessGroup,
        (__bridge id)kSecAttrSynchronizable:@NO,
        (__bridge id)kSecMatchLimit:(__bridge id)kSecMatchLimitOne,
        (__bridge id)kSecReturnAttributes:@YES,
        (__bridge id)kSecReturnData:@YES,
        (__bridge id)kSecUseAuthenticationContext:context};
    CFTypeRef value=NULL;
    OSStatus status=SecItemCopyMatching((__bridge CFDictionaryRef)query,&value);
    id result=CFBridgingRelease(value);
    if(status!=errSecSuccess || ![result isKindOfClass:NSDictionary.class])return NO;
    NSDictionary *item=result;
    id protection=item[(__bridge id)kSecAttrAccessible];
    id data=item[(__bridge id)kSecValueData];
    if(![protection isEqual:(__bridge id)kSecAttrAccessibleWhenUnlockedThisDeviceOnly] ||
       ![data isKindOfClass:NSData.class])return NO;
    NSData *asset=data;
    const NSUInteger size=asset.length;
    if(!size || size>assetLimit)return NO;
    const uint8_t *bytes=asset.bytes;
    uint8_t digest[CC_SHA256_DIGEST_LENGTH];
    if(!CC_SHA256(bytes,(CC_LONG)size,digest))return NO;
    unsigned difference=0;
    for(NSUInteger i=0;i<sizeof(digest);i++)difference|=digest[i]^expectedDigest[i];
    return !difference && consume(bytes,size);
}

#if defined(OHC_START_RECEIVER_KEYCHAIN_CHECK)
#ifndef OHC_START_KEYCHAIN_ACCESS_GROUP
#define OHC_START_KEYCHAIN_ACCESS_GROUP ""
#endif
bool ohc_start_receiver_keychain_matches(const ohc_start_trust_policy *policy) {
    if (!ohc_start_trust_policy_has_receiver_config(policy)) return false;
    @autoreleasepool {
        return ohc_owner_with_keychain_identity(@OHC_START_KEYCHAIN_ACCESS_GROUP,
            policy->receiver_config_digest, ^BOOL(const uint8_t *bytes, NSUInteger length) {
                return bytes != NULL && length > 0;
            });
    }
}
#endif
