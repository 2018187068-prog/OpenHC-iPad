#import "ScanOwnerProtectedTrust.h"
#ifdef OHC_START_GUARD_RECEIVER_PREFLIGHT
#include "ScanStartReceiverKeychain.h"
#endif
#import <LocalAuthentication/LocalAuthentication.h>
#import <Security/Security.h>
#include <fcntl.h>
#include <sys/file.h>
#include <sys/stat.h>
#include <unistd.h>

static const NSUInteger trustRecordLimit = 80 * 1024;

static LAContext *nonInteractiveContext(void) {
    LAContext *context = [LAContext new];
    context.interactionNotAllowed = YES;
    return context;
}

@interface OHCProtectedTrustWriter : NSObject <OHCBProtectedTrustWriter>
- (instancetype)initWithDirectory:(int)directory accessGroup:(NSString *)accessGroup;
- (OSStatus)readRecord:(NSData * __strong *)record;
@end

@implementation OHCProtectedTrustWriter {
    int _directory;
    NSDictionary *_item;
}

- (instancetype)initWithDirectory:(int)directory accessGroup:(NSString *)accessGroup {
    self = [super init];
    if (!self) return nil;
    _directory = -1;
    struct stat info;
    if (accessGroup.length == 0 || fstat(directory, &info) || !S_ISDIR(info.st_mode) ||
        info.st_uid != geteuid() || (info.st_mode & 07777) != 0700) return nil;
    _directory = fcntl(directory, F_DUPFD_CLOEXEC, 8);
    if (_directory < 0) return nil;
    _item = @{(__bridge id)kSecClass: (__bridge id)kSecClassGenericPassword,
              (__bridge id)kSecAttrService: @"io.github.gcbond.openhc.fe36",
              (__bridge id)kSecAttrAccount: @"owner-trust-v1",
              (__bridge id)kSecAttrAccessGroup: [accessGroup copy],
              (__bridge id)kSecAttrSynchronizable: @NO};
    return self;
}

- (void)dealloc {
    if (_directory >= 0) close(_directory);
}

- (OSStatus)readRecord:(NSData * __strong *)record {
    *record = nil;
    NSMutableDictionary *query = [_item mutableCopy];
    query[(__bridge id)kSecReturnAttributes] = @YES;
    query[(__bridge id)kSecReturnData] = @YES;
    query[(__bridge id)kSecMatchLimit] = (__bridge id)kSecMatchLimitOne;
    query[(__bridge id)kSecUseAuthenticationContext] = nonInteractiveContext();
    CFTypeRef value = NULL;
    OSStatus status = SecItemCopyMatching((__bridge CFDictionaryRef)query, &value);
    id result = CFBridgingRelease(value);
    if (status != errSecSuccess) return status;
    if (![result isKindOfClass:NSDictionary.class]) return errSecDecode;
    NSDictionary *attributes = result;
    id protection = attributes[(__bridge id)kSecAttrAccessible];
    id data = attributes[(__bridge id)kSecValueData];
    if (![protection isEqual:(__bridge id)kSecAttrAccessibleWhenUnlockedThisDeviceOnly] ||
        ![data isKindOfClass:NSData.class] || [data length] == 0 || [data length] > trustRecordLimit) {
        return errSecDecode;
    }
    *record = data;
    return errSecSuccess;
}

- (BOOL)replaceExpected:(OHCBKotlinByteArray * _Nullable)expected replacement:(OHCBKotlinByteArray *)replacement {
    if (replacement.size <= 0 || (NSUInteger)replacement.size > trustRecordLimit) return NO;
    int lock = openat(_directory, "fe36-trust.lock", O_RDWR | O_CREAT | O_NOFOLLOW | O_CLOEXEC | O_NONBLOCK, 0600);
    if (lock < 0) return NO;
    NSMutableData *pending = nil;
    @try {
        struct stat info;
        if (fstat(lock, &info) || !S_ISREG(info.st_mode) || info.st_uid != geteuid() ||
            (info.st_mode & 07777) != 0600 || info.st_nlink != 1 || flock(lock, LOCK_EX | LOCK_NB)) return NO;
        NSData *prior = nil;
        OSStatus status = [self readRecord:&prior];
        if (expected) {
            if (status != errSecSuccess || (NSUInteger)expected.size != prior.length) return NO;
            const uint8_t *bytes = prior.bytes;
            uint8_t difference = 0;
            for (int32_t i = 0; i < expected.size; ++i) difference |= bytes[i] ^ (uint8_t)[expected getIndex:i];
            if (difference) return NO;
        } else if (status != errSecItemNotFound) {
            return NO;
        }
        pending = [NSMutableData dataWithLength:(NSUInteger)replacement.size];
        uint8_t *bytes = pending.mutableBytes;
        for (int32_t i = 0; i < replacement.size; ++i) bytes[i] = (uint8_t)[replacement getIndex:i];
        if (!expected) {
            NSMutableDictionary *item = [_item mutableCopy];
            item[(__bridge id)kSecAttrAccessible] = (__bridge id)kSecAttrAccessibleWhenUnlockedThisDeviceOnly;
            item[(__bridge id)kSecValueData] = pending;
            return SecItemAdd((__bridge CFDictionaryRef)item, NULL) == errSecSuccess;
        }
        NSMutableDictionary *query = [_item mutableCopy];
        query[(__bridge id)kSecUseAuthenticationContext] = nonInteractiveContext();
        NSDictionary *values = @{(__bridge id)kSecValueData: pending};
        return SecItemUpdate((__bridge CFDictionaryRef)query, (__bridge CFDictionaryRef)values) == errSecSuccess;
    } @catch (__unused NSException *exception) {
        return NO;
    } @finally {
        volatile uint8_t *bytes = pending.mutableBytes;
        for (NSUInteger i = 0; i < pending.length; ++i) bytes[i] = 0;
        close(lock);
    }
}
@end

id<OHCBTrustStore> ohc_owner_open_protected_trust(int directory, NSString *accessGroup) {
    OHCProtectedTrustWriter *writer = [[OHCProtectedTrustWriter alloc] initWithDirectory:directory accessGroup:accessGroup];
    if (!writer) return nil;
    NSData *record = nil;
    OHCBKotlinByteArray *encoded = nil;
    @try {
        OSStatus status = [writer readRecord:&record];
        if (status != errSecSuccess && status != errSecItemNotFound) return nil;
        if (record) {
            encoded = [OHCBKotlinByteArray arrayWithSize:(int32_t)record.length];
            const int8_t *bytes = record.bytes;
            for (int32_t i = 0; i < encoded.size; ++i) [encoded setIndex:i value:bytes[i]];
        }
        return [OHCBPersistentTrustStore.companion openEncoded:encoded writer:writer error:NULL];
    } @catch (__unused NSException *exception) {
        return nil;
    } @finally {
        for (int32_t i = 0; i < encoded.size; ++i) [encoded setIndex:i value:0];
    }
}

#ifndef OHC_START_KEYCHAIN_ACCESS_GROUP
#define OHC_START_KEYCHAIN_ACCESS_GROUP ""
#endif
id<OHCBTrustStore> ohc_owner_open_device_trust(void) {
    NSString *accessGroup=@OHC_START_KEYCHAIN_ACCESS_GROUP;
    if(!accessGroup.length)return nil;
    int directory=open("/var/jb/var/db/openhc-owner-candidate",O_RDONLY|O_DIRECTORY|O_NOFOLLOW|O_CLOEXEC);
    if(directory<0)return nil;
    @try {return ohc_owner_open_protected_trust(directory,accessGroup);}
    @catch(__unused NSException *exception) {return nil;}
    @finally {close(directory);}
}

#ifdef OHC_START_GUARD_RECEIVER_PREFLIGHT
bool ohc_start_guard_protected_trust_available(void) {
    @autoreleasepool {return ohc_owner_open_device_trust()!=nil;}
}
#endif
