#import "LocalSessionBuild.h"
#import <Foundation/Foundation.h>

@interface OHCLocalSessionRequest : NSObject
@end

// One instance per controller. All calls run on the main queue.
@interface OHCLocalSessionService : NSObject
- (instancetype)initWithClock:(NSTimeInterval (^)(void))clock;
- (void)setForeground:(BOOL)foreground;
- (OHCLocalSessionRequest *)issueForAttempt:(NSUInteger)attempt;
- (BOOL)startRequest:(OHCLocalSessionRequest *)request attempt:(NSUInteger)attempt
             expired:(dispatch_block_t)expired;
- (void)cancel;
@end
