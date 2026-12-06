#import <AVFoundation/AVFoundation.h>
#import "OHCSpeakerPlaybackQueue.h"

NS_ASSUME_NONNULL_BEGIN
/* Playback-only sink. The existing owner serializes every method, including
 * pump and close, with its lease. Engine and callbacks never confer admission. */
@interface OHCAppleSpeakerSink : NSObject
@property(nonatomic, readonly, getter=isClosed) BOOL closed;
- (nullable instancetype)initWithGeneration:(uint64_t)generation;
/* An exclusive, stopped engine. Supports offline rendering in the fixture. */
- (nullable instancetype)initWithGeneration:(uint64_t)generation engine:(AVAudioEngine *)engine NS_DESIGNATED_INITIALIZER;
- (instancetype)init NS_UNAVAILABLE;
- (BOOL)beginGeneration:(uint64_t)generation ticket:(uint64_t)ticket;
- (OHCAudioResult)offerGeneration:(uint64_t)generation ticket:(uint64_t)ticket lane:(int64_t)lane
    route:(OHCAudioRoute)route encoding:(OHCAudioEncoding)encoding rate:(unsigned)rate channels:(unsigned)channels
    bytes:(const uint8_t *)bytes length:(size_t)length;
/* A bounded turn per owner tick. Also returns NO after engine invalidation. */
- (BOOL)pump;
- (void)endGeneration:(uint64_t)generation ticket:(uint64_t)ticket lane:(int64_t)lane route:(OHCAudioRoute)route;
- (void)endGeneration:(uint64_t)generation ticket:(uint64_t)ticket;
- (void)close;
@end
NS_ASSUME_NONNULL_END
