#import "DemoHotspotSettings.h"

@interface DemoHotspotCredentials ()
- (instancetype)initWithNetworkName:(NSString *)networkName passphrase:(NSString *)passphrase;
@end

@implementation DemoHotspotCredentials
- (instancetype)initWithNetworkName:(NSString *)networkName passphrase:(NSString *)passphrase {
    self = [super init];
    if (self) {
        _networkName = [networkName copy];
        _passphrase = [passphrase copy];
    }
    return self;
}
@end

// No access-group override: the App has only its own application identifier.
// Keep the name and passphrase in one item, both inside its protected value.
static NSDictionary *hotspotItem(void) {
    return @{
        (__bridge id)kSecClass: (__bridge id)kSecClassGenericPassword,
        (__bridge id)kSecAttrService: @"org.openhc.demo-v1.hotspot-settings",
        (__bridge id)kSecAttrAccount: @"network",
        (__bridge id)kSecAttrSynchronizable: @NO,
    };
}

@implementation DemoHotspotSettings
+ (OSStatus)loadCredentials:(DemoHotspotCredentials **)credentials {
    if (!credentials) return errSecParam;
    *credentials = nil;
    NSMutableDictionary *query = [hotspotItem() mutableCopy];
    query[(__bridge id)kSecReturnData] = @YES;
    query[(__bridge id)kSecMatchLimit] = (__bridge id)kSecMatchLimitOne;
    CFTypeRef raw = NULL;
    OSStatus status = SecItemCopyMatching((__bridge CFDictionaryRef)query, &raw);
    id data = CFBridgingRelease(raw);
    if (status != errSecSuccess) return status;
    if (![data isKindOfClass:NSData.class]) return errSecDecode;
    id decoded = [NSJSONSerialization JSONObjectWithData:data options:0 error:NULL];
    if (![decoded isKindOfClass:NSDictionary.class]) return errSecDecode;
    id networkName = decoded[@"name"];
    id passphrase = decoded[@"passphrase"];
    if (![networkName isKindOfClass:NSString.class] || [networkName length] == 0 ||
        ![passphrase isKindOfClass:NSString.class] || [passphrase length] == 0) return errSecDecode;
    *credentials = [[DemoHotspotCredentials alloc] initWithNetworkName:networkName passphrase:passphrase];
    return errSecSuccess;
}

+ (OSStatus)saveNetworkName:(NSString *)networkName passphrase:(NSString *)passphrase {
    if (!networkName.length || !passphrase.length) return errSecParam;
    NSData *data = [NSJSONSerialization dataWithJSONObject:@{@"name": networkName, @"passphrase": passphrase}
                                                  options:0 error:NULL];
    if (!data) return errSecParam;
    NSDictionary *values = @{
        (__bridge id)kSecValueData: data,
        (__bridge id)kSecAttrAccessible: (__bridge id)kSecAttrAccessibleWhenUnlockedThisDeviceOnly,
    };
    NSDictionary *query = hotspotItem();
    NSMutableDictionary *item = [query mutableCopy];
    [item addEntriesFromDictionary:values];
    OSStatus status = SecItemAdd((__bridge CFDictionaryRef)item, NULL);
    if (status != errSecDuplicateItem) return status;
    return SecItemUpdate((__bridge CFDictionaryRef)query, (__bridge CFDictionaryRef)values);
}

+ (OSStatus)clearCredentials {
    OSStatus status = SecItemDelete((__bridge CFDictionaryRef)hotspotItem());
    return status == errSecItemNotFound ? errSecSuccess : status;
}
@end
