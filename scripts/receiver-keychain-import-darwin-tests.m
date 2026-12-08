#import <Foundation/Foundation.h>
#import <LocalAuthentication/LocalAuthentication.h>
#import <Security/Security.h>
#include <CommonCrypto/CommonDigest.h>
#include <assert.h>
#include <stdio.h>
#import "../theos/scan-owner/ScanOwnerKeychainIdentity.h"

static NSUInteger adds, deletes;
static NSData *marker;
static BOOL existing;
static BOOL keychain_denied;

bool ohc_start_trust_policy_has_receiver_config(const ohc_start_trust_policy *policy) {
    return policy && policy->epoch==1;
}

static void check_item(NSDictionary *item) {
    assert([item[(__bridge id)kSecClass] isEqual:(__bridge id)kSecClassGenericPassword]);
    assert([item[(__bridge id)kSecAttrService] isEqual:@"io.github.gcbond.openhc.fe36"]);
    assert([item[(__bridge id)kSecAttrAccount] isEqual:@"receiver-identity-v1"]);
    assert([item[(__bridge id)kSecAttrAccessGroup] isEqual:@OHC_START_KEYCHAIN_ACCESS_GROUP]);
    assert([item[(__bridge id)kSecAttrSynchronizable] isEqual:@NO]);
    LAContext *context=item[(__bridge id)kSecUseAuthenticationContext];
    assert(context.interactionNotAllowed);
}

OSStatus ohc_test_keychain_add(CFDictionaryRef attrs,CFTypeRef *result) {
    assert(!result);
    ++adds;
    NSDictionary *item=(__bridge NSDictionary *)attrs;
    check_item(item);
    assert([item[(__bridge id)kSecAttrAccessible] isEqual:(__bridge id)kSecAttrAccessibleWhenUnlockedThisDeviceOnly]);
    assert([item[(__bridge id)kSecValueData] isEqual:[@"synthetic-asset" dataUsingEncoding:NSUTF8StringEncoding]]);
    if(keychain_denied)return errSecMissingEntitlement;
    if(existing)return errSecDuplicateItem;
    marker=[item[(__bridge id)kSecAttrGeneric] copy];
    assert(marker.length>OHC_START_CONFIG_DIGEST_SIZE);
    existing=YES;
    return errSecSuccess;
}

OSStatus ohc_test_keychain_copy(CFDictionaryRef attrs,CFTypeRef *result) {
    NSDictionary *item=(__bridge NSDictionary *)attrs;
    assert([item[(__bridge id)kSecAttrAccessGroup] isEqual:@OHC_START_KEYCHAIN_ACCESS_GROUP]);
    assert([item[(__bridge id)kSecAttrService] isEqual:@"io.github.gcbond.openhc.fe36"]);
    assert([item[(__bridge id)kSecAttrAccount] isEqual:@"receiver-identity-v1"]);
    assert(!item[(__bridge id)kSecReturnData]);
    assert(result && [item[(__bridge id)kSecReturnPersistentRef] isEqual:@YES]);
    if(!existing)return errSecItemNotFound;
    NSMutableDictionary *found=[@{(__bridge id)kSecValuePersistentRef:[@"synthetic-ref" dataUsingEncoding:NSUTF8StringEncoding]} mutableCopy];
    if(marker)found[(__bridge id)kSecAttrGeneric]=marker;
    *result=CFBridgingRetain(found);
    return errSecSuccess;
}

OSStatus ohc_test_keychain_delete(CFDictionaryRef attrs) {
    ++deletes;
    NSDictionary *item=(__bridge NSDictionary *)attrs;
    assert(item.count==2);
    assert([item[(__bridge id)kSecValuePersistentRef] isEqual:[@"synthetic-ref" dataUsingEncoding:NSUTF8StringEncoding]]);
    existing=NO;
    marker=nil;
    return errSecSuccess;
}

int main(void) {
    @autoreleasepool {
        NSData *asset=[@"synthetic-asset" dataUsingEncoding:NSUTF8StringEncoding];
        ohc_start_trust_policy policy={.epoch=1,.hash={[OHC_START_GUARD]={1}}};
        assert(CC_SHA256(asset.bytes,(CC_LONG)asset.length,policy.receiver_config_digest));
        BOOL (^accept)(const uint8_t *,NSUInteger)=^BOOL(const uint8_t *bytes,NSUInteger n) {
            return bytes==asset.bytes && n==asset.length;
        };
        ohc_start_trust_policy unverified=policy;
        unverified.epoch=0;
        assert(!ohc_start_receiver_keychain_import(&unverified,asset,accept));
        assert(!ohc_start_receiver_keychain_import(&policy,[NSData data],accept));
        assert(!ohc_start_receiver_keychain_import(&policy,asset,^BOOL(__unused const uint8_t *b,__unused NSUInteger n){return NO;}));
        assert(adds==0);
        keychain_denied=YES;
        assert(!ohc_start_receiver_keychain_import(&policy,asset,accept));
        keychain_denied=NO;
        existing=YES;
        assert(!ohc_start_receiver_keychain_import(&policy,asset,accept));
        assert(!ohc_start_receiver_keychain_rollback(&policy) && existing);
        existing=NO;
        assert(ohc_start_receiver_keychain_import(&policy,asset,accept));
        assert(!ohc_start_receiver_keychain_import(&policy,asset,accept));
        ohc_start_trust_policy other=policy;
        other.hash[OHC_START_GUARD][0]^=1;
        assert(!ohc_start_receiver_keychain_rollback(&other) && existing);
        assert(ohc_start_receiver_keychain_rollback(&policy) && !existing);
        assert(adds==4 && deletes==1);
    }
    puts("RECEIVER_KEYCHAIN_IMPORT_SYNTHETIC_OK;NO_KEYCHAIN_OR_RADIO");
    return 0;
}
