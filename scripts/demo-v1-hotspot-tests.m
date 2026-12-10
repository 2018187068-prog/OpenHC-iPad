#import "DemoHotspotSettings.h"
#include <assert.h>

static NSData *stored;
static id invalidReadValue;
static OSStatus injectedStatus;
static NSUInteger addCount;
static NSUInteger updateCount;

static NSDictionary *checkQuery(CFDictionaryRef raw, NSUInteger extraKeys) {
    NSDictionary *query = (__bridge NSDictionary *)raw;
    assert(query.count == 4 + extraKeys);
    assert([query[(__bridge id)kSecClass] isEqual:(__bridge id)kSecClassGenericPassword]);
    assert([query[(__bridge id)kSecAttrService] isEqual:@"org.openhc.demo-v1.hotspot-settings"]);
    assert([query[(__bridge id)kSecAttrAccount] isEqual:@"network"]);
    assert([query[(__bridge id)kSecAttrSynchronizable] isEqual:@NO]);
    return query;
}

static void storeValues(NSDictionary *values) {
    assert([values[(__bridge id)kSecAttrAccessible] isEqual:(__bridge id)kSecAttrAccessibleWhenUnlockedThisDeviceOnly]);
    stored = values[(__bridge id)kSecValueData];
    assert([stored isKindOfClass:NSData.class]);
}

OSStatus demo_fixture_add(CFDictionaryRef raw, CFTypeRef *result) {
    assert(result == NULL);
    NSDictionary *item = checkQuery(raw, 2);
    addCount++;
    if (stored) return errSecDuplicateItem;
    if (injectedStatus) return injectedStatus;
    storeValues(item);
    return errSecSuccess;
}

OSStatus demo_fixture_update(CFDictionaryRef raw, CFDictionaryRef updates) {
    checkQuery(raw, 0);
    updateCount++;
    if (injectedStatus) return injectedStatus;
    assert(stored != nil);
    NSDictionary *values = (__bridge NSDictionary *)updates;
    assert(values.count == 2);
    storeValues(values);
    return errSecSuccess;
}

OSStatus demo_fixture_copy(CFDictionaryRef raw, CFTypeRef *result) {
    NSDictionary *query = checkQuery(raw, 2);
    assert([query[(__bridge id)kSecReturnData] isEqual:@YES]);
    assert([query[(__bridge id)kSecMatchLimit] isEqual:(__bridge id)kSecMatchLimitOne]);
    if (injectedStatus) return injectedStatus;
    if (!stored) return errSecItemNotFound;
    *result = CFBridgingRetain(invalidReadValue ?: stored);
    return errSecSuccess;
}

OSStatus demo_fixture_delete(CFDictionaryRef raw) {
    checkQuery(raw, 0);
    if (injectedStatus) return injectedStatus;
    if (!stored) return errSecItemNotFound;
    stored = nil;
    return errSecSuccess;
}

int main(void) {
    @autoreleasepool {
        NSString *fixtureName = @" Fixture 网络 ";
        NSString *fixturePassphrase = @" synthetic+only-123 ";
        DemoHotspotCredentials *credentials = nil;
        assert([DemoHotspotSettings loadCredentials:&credentials] == errSecItemNotFound && !credentials);
        assert([DemoHotspotSettings clearCredentials] == errSecSuccess);
        assert([DemoHotspotSettings saveNetworkName:@"" passphrase:fixturePassphrase] == errSecParam);
        assert([DemoHotspotSettings saveNetworkName:fixtureName passphrase:@""] == errSecParam);
        assert(addCount == 0 && updateCount == 0);
        assert([DemoHotspotSettings saveNetworkName:fixtureName passphrase:fixturePassphrase] == errSecSuccess);
        assert(addCount == 1 && updateCount == 0);
        assert([DemoHotspotSettings loadCredentials:&credentials] == errSecSuccess);
        assert([credentials.networkName isEqual:fixtureName] && [credentials.passphrase isEqual:fixturePassphrase]);

        injectedStatus = errSecInteractionNotAllowed;
        assert([DemoHotspotSettings saveNetworkName:@"Replacement" passphrase:@"fictional-456"] == injectedStatus);
        assert([DemoHotspotSettings loadCredentials:&credentials] == injectedStatus && !credentials);
        assert([DemoHotspotSettings clearCredentials] == injectedStatus);
        injectedStatus = errSecSuccess;
        assert([DemoHotspotSettings loadCredentials:&credentials] == errSecSuccess);
        assert([credentials.networkName isEqual:fixtureName] && [credentials.passphrase isEqual:fixturePassphrase]);
        assert([DemoHotspotSettings saveNetworkName:@"Replacement" passphrase:@"fictional-456"] == errSecSuccess);
        assert(addCount == 3 && updateCount == 2);
        assert([DemoHotspotSettings loadCredentials:&credentials] == errSecSuccess);
        assert([credentials.networkName isEqual:@"Replacement"] && [credentials.passphrase isEqual:@"fictional-456"]);

        invalidReadValue = @"not NSData";
        assert([DemoHotspotSettings loadCredentials:&credentials] == errSecDecode && !credentials);
        invalidReadValue = [@"{\"name\":\"Fixture\",\"passphrase\":42}" dataUsingEncoding:NSUTF8StringEncoding];
        assert([DemoHotspotSettings loadCredentials:&credentials] == errSecDecode && !credentials);
        invalidReadValue = nil;
        assert([DemoHotspotSettings clearCredentials] == errSecSuccess);
        assert([DemoHotspotSettings clearCredentials] == errSecSuccess);
        assert([DemoHotspotSettings loadCredentials:&credentials] == errSecItemNotFound && !credentials);
    }
    return 0;
}
