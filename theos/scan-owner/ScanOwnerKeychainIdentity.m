#import "ScanOwnerKeychainIdentity.h"
#include "ScanStartReceiverKeychain.h"
#import <LocalAuthentication/LocalAuthentication.h>
#import <Security/Security.h>
#include <CommonCrypto/CommonDigest.h>

static const NSUInteger assetLimit=65536;

static NSDictionary *identityItem(NSString *group) {
    return @{(__bridge id)kSecClass:(__bridge id)kSecClassGenericPassword,
        (__bridge id)kSecAttrService:@"io.github.gcbond.openhc.fe36",
        (__bridge id)kSecAttrAccount:@"receiver-identity-v1",
        (__bridge id)kSecAttrAccessGroup:group,
        (__bridge id)kSecAttrSynchronizable:@NO};
}

static BOOL digestMatches(NSData *asset,const uint8_t *expected) {
    if(!asset.length || asset.length>assetLimit || !expected)return NO;
    uint8_t digest[CC_SHA256_DIGEST_LENGTH];
    if(!CC_SHA256(asset.bytes,(CC_LONG)asset.length,digest))return NO;
    unsigned difference=0;
    for(NSUInteger i=0;i<sizeof(digest);i++)difference|=digest[i]^expected[i];
    return difference==0;
}

BOOL ohc_owner_with_keychain_identity(NSString *accessGroup,const uint8_t *expectedDigest,
    BOOL (^consume)(const uint8_t *,NSUInteger)) {
    if(!accessGroup.length || !expectedDigest || !consume)return NO;
    LAContext *context=[LAContext new];
    if(!context)return NO;
    context.interactionNotAllowed=YES;
    NSMutableDictionary *query=[identityItem(accessGroup) mutableCopy];
    query[(__bridge id)kSecMatchLimit]=(__bridge id)kSecMatchLimitOne;
    query[(__bridge id)kSecReturnAttributes]=@YES;
    query[(__bridge id)kSecReturnData]=@YES;
    query[(__bridge id)kSecUseAuthenticationContext]=context;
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
    return digestMatches(asset,expectedDigest) && consume(asset.bytes,asset.length);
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
#ifdef OHC_START_GUARD_RECEIVER_PREFLIGHT
static NSMutableDictionary *importItem(const ohc_start_trust_policy *policy) {
    NSString *group=@OHC_START_KEYCHAIN_ACCESS_GROUP;
    if(!group.length || !ohc_start_trust_policy_has_receiver_config(policy))return nil;
    LAContext *context=[LAContext new];
    if(!context)return nil;
    context.interactionNotAllowed=YES;
    NSMutableDictionary *item=[identityItem(group) mutableCopy];
    item[(__bridge id)kSecUseAuthenticationContext]=context;
    /* Old items have no importer marker. Restrict rollback to this policy's
       import and never retry a deletion with a broader query. */
    NSMutableData *marker=[[@"openhc-p1-import-v1:" dataUsingEncoding:NSUTF8StringEncoding] mutableCopy];
    [marker appendBytes:policy->hash[OHC_START_GUARD] length:OHC_START_CDHASH_SIZE];
    [marker appendBytes:policy->receiver_config_digest length:OHC_START_CONFIG_DIGEST_SIZE];
    item[(__bridge id)kSecAttrGeneric]=marker;
    return item;
}

bool ohc_start_receiver_keychain_import(const ohc_start_trust_policy *policy,NSData *asset,
    BOOL (^validate)(const uint8_t *,NSUInteger)) {
    NSMutableDictionary *item=importItem(policy);
    if(!item || !validate ||
       !digestMatches(asset,policy->receiver_config_digest) || !validate(asset.bytes,asset.length))return false;
    item[(__bridge id)kSecAttrAccessible]=(__bridge id)kSecAttrAccessibleWhenUnlockedThisDeviceOnly;
    item[(__bridge id)kSecValueData]=asset;
    return SecItemAdd((__bridge CFDictionaryRef)item,NULL)==errSecSuccess;
}

bool ohc_start_receiver_keychain_rollback(const ohc_start_trust_policy *policy) {
    NSMutableDictionary *item=importItem(policy);
    if(!item)return false;
    id expected=item[(__bridge id)kSecAttrGeneric];
    [item removeObjectForKey:(__bridge id)kSecAttrGeneric];
    item[(__bridge id)kSecMatchLimit]=(__bridge id)kSecMatchLimitOne;
    item[(__bridge id)kSecReturnAttributes]=@YES;
    item[(__bridge id)kSecReturnPersistentRef]=@YES;
    CFTypeRef value=NULL;
    OSStatus status=SecItemCopyMatching((__bridge CFDictionaryRef)item,&value);
    id result=CFBridgingRelease(value);
    if(status!=errSecSuccess || ![result isKindOfClass:NSDictionary.class])return false;
    NSDictionary *attrs=result;
    NSData *ref=attrs[(__bridge id)kSecValuePersistentRef];
    if(![attrs[(__bridge id)kSecAttrGeneric] isEqual:expected] ||
       ![ref isKindOfClass:NSData.class] || !ref.length)return false;
    NSDictionary *exact=@{(__bridge id)kSecValuePersistentRef:ref,
        (__bridge id)kSecUseAuthenticationContext:item[(__bridge id)kSecUseAuthenticationContext]};
    return SecItemDelete((__bridge CFDictionaryRef)exact)==errSecSuccess;
}
#endif
#endif
