#import <Foundation/Foundation.h>
NS_ASSUME_NONNULL_BEGIN
/* Foreground-only client to an already connected dedicated owner endpoint.
 * No root/guard/identity API. A fresh instance/connection per Start; no reconnect
 * or authority inference. Installed receiver uses only the denied factory. */
@interface OHCScanOwnerForeground : NSObject
/* No rootless launcher/FD/caller/recovery proof exists. This production factory
 * is unconditionally unavailable, including in Simulator/test builds. No path,
 * environment, URL, preference or test flag may turn this into admission. */
+ (nullable instancetype)productionClient;
+ (NSString *)productionBlockReason;
/* Authoritative lookup seam on App launch/restart. No verified idle/recovery
 * publisher is deployed; therefore this query reports unavailable. A local
 * missing client/fence or app restart must not be interpreted as owner IDLE. */
+ (void)queryProductionOwnerState:(void (^)(BOOL authoritativeStateUnavailable))result;
- (instancetype)init NS_UNAVAILABLE;
- (instancetype)initWithConnectedDescriptor:(int)fd NS_DESIGNATED_INITIALIZER;
@property(nonatomic, copy, nullable) void (^publication)(NSString *kind, uint64_t generation,
                                                       NSString * _Nullable qr, NSString * _Nullable pin);
- (void)start;
- (void)stop;
- (void)background;
@end
NS_ASSUME_NONNULL_END
