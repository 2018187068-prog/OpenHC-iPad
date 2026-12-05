#import "LocalSessionService.h"
#include <math.h>

static const NSTimeInterval sessionDuration = 10.0;

@implementation OHCLocalSessionRequest
@end

@implementation OHCLocalSessionService {
    NSTimeInterval (^_clock)(void);
    OHCLocalSessionRequest *_request;
    NSUInteger _attempt;
    NSTimeInterval _deadline;
    dispatch_source_t _expiry;
    BOOL _foreground;
}

- (instancetype)initWithClock:(NSTimeInterval (^)(void))clock {
    if ((self = [super init])) _clock = [clock copy];
    return self;
}

- (void)setForeground:(BOOL)foreground {
    _foreground = foreground;
    if (!foreground) [self cancel];
}

- (OHCLocalSessionRequest *)issueForAttempt:(NSUInteger)attempt {
    if (!_foreground || _request || !attempt) return nil;
    NSTimeInterval now = _clock();
    if (!isfinite(now) || now < 0) return nil;
    _request = [OHCLocalSessionRequest new];
    _attempt = attempt;
    _deadline = now + sessionDuration;
    return _request;
}

- (BOOL)startRequest:(OHCLocalSessionRequest *)request attempt:(NSUInteger)attempt
             expired:(dispatch_block_t)expired {
    if (!_foreground || !request || request != _request || attempt != _attempt || _expiry || !expired) return NO;
    NSTimeInterval remaining = _deadline - _clock();
    if (!isfinite(remaining) || remaining <= 0 || remaining > sessionDuration) {
        [self cancel];
        return NO;
    }
    _expiry = dispatch_source_create(DISPATCH_SOURCE_TYPE_TIMER, 0, 0, dispatch_get_main_queue());
    if (!_expiry) {
        [self cancel];
        return NO;
    }
    dispatch_source_set_timer(_expiry, dispatch_time(DISPATCH_TIME_NOW, (int64_t)ceil(remaining * NSEC_PER_SEC)),
                              DISPATCH_TIME_FOREVER, 0);
    __weak OHCLocalSessionService *weak = self;
    dispatch_source_set_event_handler(_expiry, ^{
        OHCLocalSessionService *service = weak;
        if (!service || service->_request != request) return;
        [service cancel];
        expired();
    });
    dispatch_resume(_expiry);
    return YES;
}

- (void)cancel {
    _request = nil;
    _attempt = 0;
    _deadline = 0;
    if (_expiry) dispatch_source_cancel(_expiry);
    _expiry = nil;
}

- (void)dealloc { [self cancel]; }
@end
