#import <TargetConditionals.h>
#if !TARGET_OS_SIMULATOR || !defined(OPENHC_LOCAL_SESSION_CANDIDATE)
#error The local session controller factory belongs to the isolated Simulator candidate.
#endif
#import "ReceiverController.h"

@interface OHCReceiverController (LocalSessionCandidate)
+ (instancetype)localSessionCandidate;
+ (instancetype)localSessionCandidateWithClock:(NSTimeInterval (^)(void))clock;
@end
