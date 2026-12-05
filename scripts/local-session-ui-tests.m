#ifdef OPENHC_LOCAL_SESSION_CANDIDATE
#import "../theos/scan-ui/LocalSessionCandidate.h"
#import "../theos/scan-ui/LocalSessionService.h"
#import <QuartzCore/QuartzCore.h>
#include <stdio.h>
#include <stdlib.h>

#define CHECK(expr) do { \
    if (!(expr)) { fprintf(stderr, "LOCAL_SESSION_UI_FAILED line=%d\n", __LINE__); exit(2); } \
} while (0)

static void await(BOOL (^condition)(void)) {
    CFTimeInterval end = CACurrentMediaTime() + 2.0;
    while (!condition() && CACurrentMediaTime() < end)
        [NSRunLoop.currentRunLoop runUntilDate:[NSDate dateWithTimeIntervalSinceNow:0.002]];
    CHECK(condition());
}

static void drainStart(void) {
    __block BOOL done = NO;
    dispatch_async(dispatch_get_main_queue(), ^{ done = YES; });
    await(^BOOL{ return done; });
}

static void tap(UIButton *button) {
    [button sendActionsForControlEvents:UIControlEventTouchUpInside];
}

static BOOL hasStatus(OHCReceiverController *controller, NSString *status) {
    return [controller.statusLabel.text isEqualToString:status];
}

static void requestChecks(void) {
    __block NSTimeInterval now = 1;
    OHCLocalSessionService *service = [[OHCLocalSessionService alloc] initWithClock:^{ return now; }];
    OHCLocalSessionService *other = [[OHCLocalSessionService alloc] initWithClock:^{ return now; }];
    CHECK(![service issueForAttempt:1]);
    [service setForeground:YES];
    [other setForeground:YES];
    OHCLocalSessionRequest *request = [service issueForAttempt:1];
    OHCLocalSessionRequest *foreign = [other issueForAttempt:1];
    CHECK(request && foreign && ![service issueForAttempt:2]);
    dispatch_block_t unexpected = ^{ CHECK(NO); };
    CHECK(![service startRequest:foreign attempt:1 expired:unexpected]);
    CHECK(![service startRequest:request attempt:2 expired:unexpected]);
    [service cancel];
    CHECK(![service startRequest:request attempt:1 expired:unexpected]);
    CHECK((request = [service issueForAttempt:2]));
    now += 10;
    CHECK(![service startRequest:request attempt:2 expired:unexpected]);
    CHECK((request = [service issueForAttempt:3]));
    CHECK([service startRequest:request attempt:3 expired:unexpected]);
    CHECK(![service startRequest:request attempt:3 expired:unexpected]);
    [service setForeground:NO];
    CHECK(![service startRequest:request attempt:3 expired:unexpected]);
}

static OHCReceiverDelegate *lifecycleDelegate;

void OHCCheckLocalSessionUI(void) {
    requestChecks();
    OHCReceiverController *controller = [OHCReceiverController localSessionCandidate];
    [controller loadViewIfNeeded];
    CHECK(!controller.startButton.enabled);
    [controller resumeForeground];
    CHECK(controller.startButton.enabled && !controller.stopButton.enabled);
    tap(controller.startButton);
    CHECK(hasStatus(controller, @"Opening local session…"));
    tap(controller.startButton);
    tap(controller.stopButton);
    tap(controller.startButton);
    drainStart();
    CHECK(hasStatus(controller, @"Local session active"));
    CHECK(!controller.startButton.enabled && controller.stopButton.enabled);
    tap(controller.startButton);
    CHECK(hasStatus(controller, @"Local session active"));
    CHECK(controller.qrView.hidden && !controller.qrView.image && !controller.pinLabel.text);
    tap(controller.stopButton);
    tap(controller.stopButton);
    CHECK(hasStatus(controller, @"Local session stopped") && controller.startButton.enabled);
    tap(controller.startButton);
    [controller invalidateForBackground];
    drainStart();
    CHECK(hasStatus(controller, @"Local session ended in background") && !controller.startButton.enabled);

    __block NSTimeInterval now = 100;
    OHCReceiverController *expired = [OHCReceiverController localSessionCandidateWithClock:^{ return now; }];
    [expired loadViewIfNeeded];
    [expired resumeForeground];
    tap(expired.startButton);
    now += 10;
    drainStart();
    CHECK(hasStatus(expired, @"Local session expired") && expired.startButton.enabled);

    __block NSUInteger reads = 0;
    OHCReceiverController *timer = [OHCReceiverController localSessionCandidateWithClock:^{
        return ++reads == 1 ? 100.0 : 109.95;
    }];
    [timer loadViewIfNeeded];
    [timer resumeForeground];
    tap(timer.startButton);
    await(^BOOL{ return hasStatus(timer, @"Local session expired"); });
    CHECK(timer.startButton.enabled && !timer.stopButton.enabled);

    for (NSUInteger active = 0; active < 2; ++active) {
        __weak OHCReceiverController *released;
        @autoreleasepool {
            OHCReceiverController *pending = [OHCReceiverController localSessionCandidate];
            released = pending;
            [pending loadViewIfNeeded];
            [pending resumeForeground];
            tap(pending.startButton);
            CHECK(hasStatus(pending, @"Opening local session…"));
            if (active) {
                drainStart();
                CHECK(hasStatus(pending, @"Local session active"));
            }
        }
        CHECK(!released);
        drainStart();
    }

    lifecycleDelegate = [OHCReceiverDelegate new];
    lifecycleDelegate.controller = controller;
    [(id<UIApplicationDelegate>)lifecycleDelegate applicationDidBecomeActive:UIApplication.sharedApplication];
    tap(controller.startButton);
    drainStart();
    CHECK(hasStatus(controller, @"Local session active"));
    puts("LOCAL_SESSION_UI_OK=1");
}

void OHCCheckLocalSessionBackground(void) {
    CHECK(lifecycleDelegate != nil);
    [(id<UIApplicationDelegate>)lifecycleDelegate applicationWillResignActive:UIApplication.sharedApplication];
    OHCReceiverController *controller = lifecycleDelegate.controller;
    CHECK(hasStatus(controller, @"Local session ended in background"));
    tap(controller.startButton);
    CHECK(!controller.startButton.enabled && !controller.stopButton.enabled);
    CHECK(controller.qrView.hidden && !controller.pinLabel.text);
    lifecycleDelegate = nil;
    puts("LOCAL_SESSION_UI_BACKGROUND_OK=1");
}
#endif
