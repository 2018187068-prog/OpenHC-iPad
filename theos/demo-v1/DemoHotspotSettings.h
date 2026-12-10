#import <Foundation/Foundation.h>
#import <Security/Security.h>

NS_ASSUME_NONNULL_BEGIN

@interface DemoHotspotCredentials : NSObject
@property(nonatomic, readonly, copy) NSString *networkName;
@property(nonatomic, readonly, copy) NSString *passphrase;
- (instancetype)init NS_UNAVAILABLE;
+ (instancetype)new NS_UNAVAILABLE;
@end

// App-local settings only. Call off the main thread; no network or session side effects.
@interface DemoHotspotSettings : NSObject
// Returns errSecItemNotFound when unset; the output is nil on any failure. Never log the pair.
+ (OSStatus)loadCredentials:(DemoHotspotCredentials * _Nullable * _Nonnull)credentials;
// Both fields are required and are stored together verbatim; replaces an existing pair.
+ (OSStatus)saveNetworkName:(NSString *)networkName passphrase:(NSString *)passphrase;
// Idempotent: an absent item is already cleared.
+ (OSStatus)clearCredentials;
@end

NS_ASSUME_NONNULL_END
