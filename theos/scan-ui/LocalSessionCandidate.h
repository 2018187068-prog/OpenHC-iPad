#import "LocalSessionBuild.h"
#import "ReceiverController.h"

@interface OHCReceiverController (LocalSessionCandidate)
+ (instancetype)localSessionCandidate;
+ (instancetype)localSessionCandidateWithClock:(NSTimeInterval (^)(void))clock;
@end
