#import <Foundation/Foundation.h>
#import "../OHCAppleVideoSink.h"
#include "ScanVideoChannel.h"
NS_ASSUME_NONNULL_BEGIN
typedef BOOL (^OHCVideoPumpAuthorization)(uint64_t generation,int64_t absoluteDeadline);
typedef void (^OHCVideoPumpRevocation)(uint64_t generation);
typedef void (^OHCVideoPumpResult)(uint64_t generation,uint64_t transferredUnits,
    uint64_t decodedFrames,uint64_t enqueuedFrames,BOOL terminal);
/* Uninstalled candidate. The original owner supplies both dedicated connected
 * AF_UNIX endpoints/bindings and these callbacks. Authorization runs before
 * every actual read/write on the serial pump queue; Stop revokes the matching
 * generation. Result is delivered only to the supplied owner queue and is not
 * visible-frame proof. No key, pixel buffer, identity or payload crosses. */
@interface OHCForegroundVideoPipe : NSObject <OHCBHiSightVideoConsumer>
- (instancetype)init NS_UNAVAILABLE;
- (nullable instancetype)initWithDescriptor:(int)fd binding:(ohc_video_binding)binding
    writer:(BOOL)writer sink:(nullable OHCAppleVideoSink *)sink
    authorize:(OHCVideoPumpAuthorization)authorize revoke:(OHCVideoPumpRevocation)revoke
    ownerQueue:(dispatch_queue_t)ownerQueue result:(OHCVideoPumpResult)result;
/* Consumer copies one AU into a single bounded slot and returns immediately.
 * A second pending AU is terminal backpressure; no blocking send/timer exists. */
- (BOOL)acceptUnit:(OHCBAccessUnit *)unit;
- (BOOL)bindOwnerGeneration:(uint64_t)generation deadline:(int64_t)deadline
          profileCommitment:(NSData *)profileCommitment;
- (void)revokeOwnerGeneration:(uint64_t)generation;
- (void)setOwnerResultHandler:(void (^)(uint64_t generation,uint64_t sequence,
    uint64_t decodedFrames,uint64_t enqueuedFrames,uint64_t displayedFrames,BOOL terminal))handler;
- (void)close;
@property(nonatomic,readonly) uint64_t transferredUnits;
@property(nonatomic,readonly) uint64_t decodedFrames;
@property(nonatomic,readonly) uint64_t enqueuedFrames;
@property(nonatomic,readonly) uint64_t wouldBlockOperations;
@property(nonatomic,readonly) uint64_t partialOperations;
@property(nonatomic,readonly) uint64_t shortReadOperations;
@property(nonatomic,readonly) uint64_t bufferedBytes;
@end
NS_ASSUME_NONNULL_END
