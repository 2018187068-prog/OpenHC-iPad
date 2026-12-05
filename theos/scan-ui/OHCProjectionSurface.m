#import "OHCProjectionSurface.h"
#import <AVFoundation/AVFoundation.h>

// Match the existing endpoint-5 single-point action values.
enum { TouchDown=0, TouchUp=1, TouchMove=2 };
static BOOL insideVideo(CGRect rect,CGPoint p) {
    return !CGRectIsNull(rect) && !CGRectIsEmpty(rect) &&
        p.x>=CGRectGetMinX(rect) && p.x<CGRectGetMaxX(rect) &&
        p.y>=CGRectGetMinY(rect) && p.y<CGRectGetMaxY(rect);
}
@implementation OHCProjectionSurface {
    CGRect (^_inputRect)(void);
    OHCProjectionInputReady _ready;
    OHCProjectionInputSubmit _submit;
    dispatch_block_t _revoke;
    UITouch *_finger;
    CGRect _gestureRect;
    CGPoint _move, _up;
    BOOL _assigned, _flight, _hasMove, _ending;
    uint64_t _ticket;
}
+ (Class)layerClass {return AVSampleBufferDisplayLayer.class;}
- (instancetype)initWithFrame:(CGRect)frame {
    if((self=[super initWithFrame:frame])) {
        self.userInteractionEnabled=NO;
        self.multipleTouchEnabled=YES; // detect a second pointer; never send it
    }
    return self;
}
- (BOOL)bindInputWithRect:(CGRect (^)(void))rect ready:(OHCProjectionInputReady)ready
    submit:(OHCProjectionInputSubmit)submit revoke:(dispatch_block_t)revoke {
    NSAssert(NSThread.isMainThread,@"projection input on main");
    if(_assigned || !rect || !ready || !submit || !revoke || !ready())return NO;
    _assigned=YES;_inputRect=[rect copy];_ready=[ready copy];_submit=[submit copy];_revoke=[revoke copy];
    self.userInteractionEnabled=YES;return YES;
}
- (void)revokeInput {
    NSAssert(NSThread.isMainThread,@"projection input on main");
    dispatch_block_t revoke=_revoke;
    _revoke=nil;_ready=nil;_submit=nil;_inputRect=nil;
    _finger=nil;_flight=_hasMove=_ending=NO;
    self.userInteractionEnabled=NO;
    if(revoke)revoke();
}
- (CGRect)liveRect {
    if(!_submit || self.hidden || !self.window || !_ready())return CGRectNull;
    return CGRectIntersection(self.bounds,_inputRect());
}
- (BOOL)pointInside:(CGPoint)point withEvent:(UIEvent *)event {
    // Do not admit a second gesture while the previous UP is still draining.
    return !_ending && [super pointInside:point withEvent:event] && insideVideo([self liveRect],point);
}
- (BOOL)normalizedPoint:(CGPoint *)point touch:(UITouch *)touch {
    CGRect rect=[self liveRect];
    if(CGRectIsNull(rect) || CGRectIsEmpty(rect) || !CGRectEqualToRect(rect,_gestureRect))return NO;
    CGPoint p=[touch locationInView:self];
    if(!insideVideo(rect,p))return NO;
    *point=CGPointMake((p.x-CGRectGetMinX(rect))/CGRectGetWidth(rect),(p.y-CGRectGetMinY(rect))/CGRectGetHeight(rect));
    return YES;
}
- (void)sendAction:(int32_t)action point:(CGPoint)p {
    // Integrity is checked on the actual submission turn (including buffered UP).
    if(!_submit || !CGRectEqualToRect([self liveRect],_gestureRect)){[self revokeInput];return;}
    _flight=YES;uint64_t ticket=++_ticket;
    __weak OHCProjectionSurface *weak=self;
    _submit(action,p.x,p.y,^(BOOL drained){
        dispatch_async(dispatch_get_main_queue(),^{
            OHCProjectionSurface *view=weak;
            if(!view || !view->_flight || view->_ticket!=ticket)return;
            view->_flight=NO;
            if(!drained || !CGRectEqualToRect([view liveRect],view->_gestureRect)){[view revokeInput];return;}
            if(action==TouchUp){view->_ending=NO;return;}
            if(view->_hasMove){view->_hasMove=NO;[view sendAction:TouchMove point:view->_move];}
            else if(view->_ending)[view sendAction:TouchUp point:view->_up];
        });
    });
}
- (BOOL)isSingleTouch:(NSSet<UITouch *> *)touches event:(UIEvent *)event {
    if(touches.count!=1)return NO;
    for(UITouch *touch in event.allTouches)
        if(touch!=touches.anyObject && touch.phase!=UITouchPhaseEnded && touch.phase!=UITouchPhaseCancelled)return NO;
    return YES;
}
- (void)touchesBegan:(NSSet<UITouch *> *)touches withEvent:(UIEvent *)event {
    if(_ending)return;
    if(_finger){[self revokeInput];return;}
    if(![self isSingleTouch:touches event:event])return;
    _gestureRect=[self liveRect];CGPoint p;
    if(![self normalizedPoint:&p touch:touches.anyObject])return;
    _finger=touches.anyObject;[self sendAction:TouchDown point:p];
}
- (void)touchesMoved:(NSSet<UITouch *> *)touches withEvent:(UIEvent *)event {
    if(!_finger)return;
    CGPoint p;
    if(![self isSingleTouch:touches event:event] || _finger!=touches.anyObject || ![self normalizedPoint:&p touch:_finger]) {
        [self revokeInput];return;
    }
    if(_flight){_move=p;_hasMove=YES;} // coalesce adjacent MOVE only
    else [self sendAction:TouchMove point:p];
}
- (void)touchesEnded:(NSSet<UITouch *> *)touches withEvent:(UIEvent *)event {
    if(!_finger)return;
    if(![self isSingleTouch:touches event:event] || _finger!=touches.anyObject || ![self normalizedPoint:&_up touch:_finger]) {
        [self revokeInput];return;
    }
    _finger=nil;_ending=YES;
    if(!_flight)[self sendAction:TouchUp point:_up];
}
- (void)touchesCancelled:(NSSet<UITouch *> *)touches withEvent:(UIEvent *)event {
    (void)touches;(void)event;
    if(_finger || _ending)[self revokeInput];
}
@end
