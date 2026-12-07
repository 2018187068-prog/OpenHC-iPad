#import <Foundation/Foundation.h>
#import <dispatch/dispatch.h>
#include "ScanVideoChannel.h"
#include "ScanStartError.h"
#ifdef OPENHC_RECEIVER_OWNER_SIM_FIXTURE
#import <TargetConditionals.h>
#if !TARGET_OS_SIMULATOR
#error Receiver fixture authority is Simulator only
#endif
#endif
NS_ASSUME_NONNULL_BEGIN
@class OHCScanOwnerForeground;
/* Success transfers one unstarted client to the completion, on main. The
 * receiver must adopt it exactly once or discard it without sending commands. */
typedef void (^OHCScanOwnerConnectionCompletion)(OHCScanOwnerForeground * _Nullable client);
typedef void (^OHCScanOwnerStartCompletion)(OHCScanOwnerForeground * _Nullable client,ohc_start_error failure);
#ifdef OPENHC_RECEIVER_OWNER_SIM_FIXTURE
/* One new, exclusively transferred test client per delivery. A source can
 * report absence with nil, or complete late even after being asked to cancel. */
typedef dispatch_block_t _Nullable (^OHCScanOwnerFixtureSource)(OHCScanOwnerConnectionCompletion deliver);
#endif
/* Foreground-only client to an already connected dedicated owner endpoint.
 * No root/guard/identity API. A fresh instance/connection per Start; no reconnect
 * or authority inference. Installed receiver uses only the production request. */
@interface OHCScanOwnerForeground : NSObject
/* Main only. Completion is deferred to main, at most once. The returned
 * main-only cancellation block revokes delivery; an undelivered client is
 * closed without commands. Keep the block until settlement or cancel it when
 * ending the attempt. A failure never attests to restoration. */
+ (dispatch_block_t)connectProductionWithCompletion:(OHCScanOwnerConnectionCompletion)completion;
+ (dispatch_block_t)connectProductionWithStartCompletion:(OHCScanOwnerStartCompletion)completion;
#ifdef OPENHC_RECEIVER_OWNER_SIM_FIXTURE
+ (dispatch_block_t)connectFixtureSource:(OHCScanOwnerFixtureSource)source
                              completion:(OHCScanOwnerConnectionCompletion)completion;
#endif
+ (NSString *)productionBlockReason;
/* Authoritative lookup seam on App launch/restart. No verified idle/recovery
 * publisher is deployed; therefore this query reports unavailable. A local
 * missing client/fence or app restart must not be interpreted as owner IDLE. */
+ (void)queryProductionOwnerState:(void (^)(BOOL authoritativeStateUnavailable))result;
- (instancetype)init NS_UNAVAILABLE;
- (instancetype)initWithConnectedDescriptor:(int)fd NS_DESIGNATED_INITIALIZER;
/* The trusted issuer transfers this endpoint after it has started the original owner. */
- (instancetype)initWithOriginalOwnerDescriptor:(int)fd;
@property(nonatomic, copy, nullable) void (^publication)(NSString *kind, uint64_t generation,
                                                       NSString * _Nullable qr, NSString * _Nullable pin);
/* Close an unstarted delivery without sending START, STOP or BACKGROUND. */
- (void)discardUnstartedConnection;
- (void)start;
- (void)stop;
- (void)background;
/* One gesture event at a time on the same private foreground connection. */
- (BOOL)canSubmitTouchForGeneration:(uint64_t)generation deadline:(int64_t)deadline;
- (void)submitTouchForGeneration:(uint64_t)generation deadline:(int64_t)deadline
    action:(int32_t)action x:(double)x y:(double)y completion:(void (^)(BOOL drained))completion;
@end
@interface OHCScanOwnerForeground (TrustedVideoDelivery)
/* Adopt both roles of one already admitted and started original owner.
 * The issuer must independently pin the video binding and profile limits for
 * this exact grant. Both descriptors transfer on success or failure. Main only. */
+ (nullable instancetype)adoptOriginalControlDescriptor:(int)control mediaDescriptor:(int)media
    binding:(ohc_video_binding)binding maximumWidth:(int)width maximumHeight:(int)height;
/* The existing trusted connection issuer may attach its original foreground
 * media endpoint before delivering this client. No source is installed by
 * this API. Distinct fd ownership transfers even on rejection. Main only. */
- (BOOL)stageTrustedVideoDescriptor:(int)fd binding:(ohc_video_binding)binding
    maximumWidth:(int)width maximumHeight:(int)height;
/* One read end per client, only after its exact authenticated NETWORK frame.
 * This is local display eligibility, never proof of Guard authorization. */
- (int)takeVideoForGeneration:(uint64_t)generation binding:(ohc_video_binding *)binding
    maximumWidth:(int *)width maximumHeight:(int *)height;
/* Pump queue, no UIKit/owner callbacks. */
- (BOOL)authorizesTakenVideoGeneration:(uint64_t)generation deadline:(int64_t)deadline;
@end
NS_ASSUME_NONNULL_END
