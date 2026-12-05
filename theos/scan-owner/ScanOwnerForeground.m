#import "ScanOwnerForeground.h"
#import <UIKit/UIKit.h>
#import <CoreFoundation/CoreFoundation.h>
#include <sys/socket.h>
#include <fcntl.h>
#include <unistd.h>
#include <errno.h>
#include <string.h>
#include <time.h>
#include "ScanReceiverViewState.h"
static int64_t foregroundNow(void) {
    struct timespec t={0};if(clock_gettime(CLOCK_MONOTONIC,&t))return -1;
    return (int64_t)t.tv_sec*1000+t.tv_nsec/1000000;
}
static BOOL frameInteger(id value) {
    return [value isKindOfClass:NSNumber.class] &&
        CFGetTypeID((__bridge CFTypeRef)value)!=CFBooleanGetTypeID() &&
        !CFNumberIsFloatType((__bridge CFNumberRef)value);
}
/* Main owns settlement; the producer can deliver on any queue, including
 * after cancellation. The queued result owns its client until settlement. */
@interface OHCScanOwnerPendingConnection : NSObject
@property(nonatomic, copy, nullable) OHCScanOwnerConnectionCompletion completion;
#ifdef OPENHC_RECEIVER_OWNER_SIM_FIXTURE
@property(nonatomic, copy, nullable) dispatch_block_t cancelSource;
#endif
- (void)deliver:(OHCScanOwnerForeground * _Nullable)client;
- (void)cancel;
@end
@implementation OHCScanOwnerPendingConnection
- (void)deliver:(OHCScanOwnerForeground *)client {
    dispatch_async(dispatch_get_main_queue(),^{
        OHCScanOwnerConnectionCompletion completion=self.completion;
        self.completion=nil;
#ifdef OPENHC_RECEIVER_OWNER_SIM_FIXTURE
        self.cancelSource=nil;
#endif
        if(completion)completion(client);
        else [client discardUnstartedConnection];
    });
}
- (void)cancel {
    NSAssert(NSThread.isMainThread,@"connection cancellation on main");
    self.completion=nil;
#ifdef OPENHC_RECEIVER_OWNER_SIM_FIXTURE
    dispatch_block_t cancelSource=self.cancelSource;
    self.cancelSource=nil;
    if(cancelSource)cancelSource();
#endif
}
@end

@interface OHCScanOwnerForeground ()
- (void)fail;
- (void)readFrames;
- (void)backgroundNotification:(NSNotification *)notification;
@end
@implementation OHCScanOwnerForeground {
    int _fd;
    dispatch_queue_t _io;
    dispatch_source_t _timer;
    NSMutableData *_input;
    BOOL _started, _invalidated;
    ohc_receiver_view _view;
    int _videoFD, _videoWidth, _videoHeight;
    ohc_video_binding _videoBinding;
    BOOL _videoAssigned, _videoTaken, _videoAuthorized;
}
+ (dispatch_block_t)connectProductionWithCompletion:(OHCScanOwnerConnectionCompletion)completion {
    NSAssert(NSThread.isMainThread,@"connection request on main");
    OHCScanOwnerPendingConnection *pending=[OHCScanOwnerPendingConnection new];
    pending.completion=completion;
    /* No trusted per-attempt FD issuer is deployed. A future handoff must
     * come from the existing launcher/Guard through ScanOwnerAssembly's
     * original authority, caller/descriptor, configuration and lease checks,
     * with independent recovery evidence. This client does not perform or
     * replace those checks, open another transport, or infer owner state. */
    [pending deliver:nil];
    return ^{[pending cancel];};
}
#ifdef OPENHC_RECEIVER_OWNER_SIM_FIXTURE
+ (dispatch_block_t)connectFixtureSource:(OHCScanOwnerFixtureSource)source
                              completion:(OHCScanOwnerConnectionCompletion)completion {
    NSAssert(NSThread.isMainThread,@"connection request on main");
    OHCScanOwnerPendingConnection *pending=[OHCScanOwnerPendingConnection new];
    pending.completion=completion;
    pending.cancelSource=source(^(OHCScanOwnerForeground *client){[pending deliver:client];});
    return ^{[pending cancel];};
}
#endif
+ (NSString *)productionBlockReason { return @"TRUSTED_LAUNCH_FD_CALLER_RECOVERY_UNVERIFIED"; }
+ (void)queryProductionOwnerState:(void (^)(BOOL))result {
    /* Deliberately no idle/restored result, lookup path or test override.
     * The uninstalled ScanLaunchCandidate requires a trusted backend first. */
    result(YES);
}
- (instancetype)initWithConnectedDescriptor:(int)fd {
    NSAssert(NSThread.isMainThread,@"foreground constructed on main");
    if((self=[super init])) {
        _videoFD=-1;_fd=fd; int flags=fcntl(fd,F_GETFL),one=1;
        if(flags<0 || fcntl(fd,F_SETFD,FD_CLOEXEC) || fcntl(fd,F_SETFL,flags|O_NONBLOCK) ||
           setsockopt(fd,SOL_SOCKET,SO_NOSIGPIPE,&one,sizeof(one))) {close(fd);_fd=-1;return nil;}
        _io=dispatch_queue_create("org.openhc.scan-foreground.io",DISPATCH_QUEUE_SERIAL);
        _input=[NSMutableData data];
    } return self;
}
- (void)discardPendingVideo {
    if(_videoFD>=0){close(_videoFD);_videoFD=-1;}
}
- (BOOL)stageTrustedVideoDescriptor:(int)fd binding:(ohc_video_binding)binding
    maximumWidth:(int)width maximumHeight:(int)height {
    NSAssert(NSThread.isMainThread,@"foreground delivery on main");
    // An aliased fd is not an independently owned descriptor.
    if(fd<0 || (!_started && !_invalidated && fd==_fd) || fd==_videoFD)return NO;
    int64_t now=foregroundNow();
    if(_started || _invalidated || _videoAssigned || !binding.generation || now<0 || binding.deadline<=now ||
       width<=0 || width>4096 || height<=0 || height>4096){close(fd);return NO;}
    _videoAssigned=YES;_videoFD=fd;_videoBinding=binding;_videoWidth=width;_videoHeight=height;
    return YES;
}
- (int)takeVideoForGeneration:(uint64_t)generation binding:(ohc_video_binding *)binding
    maximumWidth:(int *)width maximumHeight:(int *)height {
    NSAssert(NSThread.isMainThread,@"foreground adoption on main");
    if(_videoFD<0 || !_view.accepting || !_view.network || generation!=_view.generation)return -1;
    if(!_view.auth_seen){[self discardPendingVideo];return -1;}
    int64_t now=foregroundNow();
    if(now<0 || _videoBinding.generation!=generation || _videoBinding.deadline!=_view.deadline ||
       _videoBinding.deadline<=now){[self discardPendingVideo];return -1;}
    int fd=_videoFD;_videoFD=-1;*binding=_videoBinding;*width=_videoWidth;*height=_videoHeight;
    @synchronized(self){_videoTaken=YES;_videoAuthorized=YES;}
    return fd;
}
- (BOOL)authorizesTakenVideoGeneration:(uint64_t)generation deadline:(int64_t)deadline {
    int64_t now=foregroundNow();
    @synchronized(self){return _videoTaken && _videoAuthorized && now>=0 && now<deadline &&
        _videoBinding.generation==generation && _videoBinding.deadline==deadline;}
}
- (void)clear {
    NSAssert(NSThread.isMainThread,@"foreground lifecycle on main");
    _view.pairing_visible=NO;_view.pairing_allowed=NO;
    if(self.publication)self.publication(@"CLEAR_PAIRING",_view.generation,nil,nil);
}
- (void)invalidate:(const char *)frame {
    NSAssert(NSThread.isMainThread,@"foreground lifecycle on main");
    if(_invalidated)return;
    _invalidated=YES;
    @synchronized(self){_videoAuthorized=NO;}
    [self discardPendingVideo];
    [NSNotificationCenter.defaultCenter removeObserver:self];
    const char *command=_started?frame:NULL;
    ohc_view_stop(&_view);
    if(_started) {
        [self clear];
        if(self.publication)self.publication(@"WITHDRAWN",_view.generation,nil,nil);
    }
    dispatch_async(_io,^{
        if(self->_fd>=0) {
            if(command){ssize_t n=send(self->_fd,command,strlen(command),0);(void)n;}
            shutdown(self->_fd,SHUT_RDWR);close(self->_fd);self->_fd=-1;
        }
        if(self->_timer)dispatch_source_cancel(self->_timer);
        [self->_input setLength:0];
    });
}
- (void)discardUnstartedConnection {
    NSAssert(!_started,@"only an unstarted delivery can be discarded");
    [self invalidate:NULL];
}
- (void)stop {[self invalidate:"STOP\n"];}
- (void)background {[self invalidate:"BACKGROUND\n"];}
- (void)backgroundNotification:(NSNotification *)notification {(void)notification;[self background];}
- (void)start {
    NSAssert(NSThread.isMainThread,@"foreground Start on main");
    if(_started || _invalidated)return;_started=YES;ohc_view_begin(&_view);
    [NSNotificationCenter.defaultCenter addObserver:self selector:@selector(backgroundNotification:)
        name:UIApplicationWillResignActiveNotification object:nil];
    dispatch_async(_io,^{
        if(self->_fd<0 || send(self->_fd,"START\n",6,0)!=6){[self fail];return;}
        self->_timer=dispatch_source_create(DISPATCH_SOURCE_TYPE_TIMER,0,0,self->_io);
        dispatch_source_set_timer(self->_timer,dispatch_time(DISPATCH_TIME_NOW,0),20*NSEC_PER_MSEC,2*NSEC_PER_MSEC);
        __weak OHCScanOwnerForeground *weak=self;
        dispatch_source_set_event_handler(self->_timer,^{[weak readFrames];});dispatch_resume(self->_timer);
    });
}
- (void)fail {dispatch_async(dispatch_get_main_queue(),^{[self invalidate:NULL];});}
- (void)readFrames {
    if(_fd<0)return;
    /* The original absolute owner/common deadline travels on private frames.
     * Tick on main even if the owner becomes silent. Never extend that deadline. */
    dispatch_async(dispatch_get_main_queue(),^{
        int64_t now=foregroundNow();
        if(self->_videoFD>=0 && (now<0 || now>=self->_videoBinding.deadline))[self discardPendingVideo];
        if(self->_view.accepting && !ohc_view_tick(&self->_view,now))[self invalidate:"STOP\n"];
    });
    uint8_t bytes[4096];ssize_t count=recv(_fd,bytes,sizeof(bytes),0);
    if(count==0 || (count<0 && errno!=EAGAIN && errno!=EWOULDBLOCK && errno!=EINTR)){[self fail];return;}
    if(count>0)[_input appendBytes:bytes length:(NSUInteger)count];
    if(_input.length>8192){[self fail];return;}
    for(int i=0;i<16 && _input.length>=4;i++) {
        const uint8_t *p=_input.bytes;
        uint32_t size=((uint32_t)p[0]<<24)|((uint32_t)p[1]<<16)|((uint32_t)p[2]<<8)|p[3];
        if(!size || size>4096){[self fail];return;}
        if(_input.length<4+size)return;
        NSData *body=[_input subdataWithRange:NSMakeRange(4,size)];
        [_input replaceBytesInRange:NSMakeRange(0,4+size) withBytes:NULL length:0];
        id object=[NSJSONSerialization JSONObjectWithData:body options:0 error:NULL];
        if(![object isKindOfClass:NSDictionary.class]){[self fail];return;}
        NSDictionary *e=object; NSString *kind=e[@"kind"];NSNumber *gen=e[@"generation"],*deadline=e[@"deadlineMillis"];
        if(![kind isKindOfClass:NSString.class] || !frameInteger(gen) || gen.longLongValue<=0 ||
           !frameInteger(deadline) || deadline.longLongValue<=0 ||
           ![@[@"STARTED",@"PAIRING_READY",@"CLEAR_PAIRING",@"CONTROL_CONNECTED",@"AUTH_HANDOFF",@"FE36_AUTHENTICATED",@"NETWORK_CONNECTED",@"FIRST_FRAME_ENQUEUED"] containsObject:kind]){[self fail];return;}
        NSString *qr=e[@"qr"],*pin=e[@"pin"];
        if([kind isEqualToString:@"CONTROL_CONNECTED"] && (qr || pin)){[self fail];return;}
        if([kind isEqualToString:@"FE36_AUTHENTICATED"] && e.count!=3){[self fail];return;}
        if([kind isEqualToString:@"PAIRING_READY"] &&
           (![qr isKindOfClass:NSString.class] || [qr lengthOfBytesUsingEncoding:NSUTF8StringEncoding]>2048 ||
            ![pin isKindOfClass:NSString.class] || pin.length!=6 ||
            [pin rangeOfCharacterFromSet:NSCharacterSet.decimalDigitCharacterSet.invertedSet].location!=NSNotFound)){
            [self fail];return;
        }
        dispatch_async(dispatch_get_main_queue(),^{
            if(!self->_view.accepting)return;
            uint64_t g=gen.unsignedLongLongValue;
            ohc_view_event event=[kind isEqualToString:@"STARTED"]?OHC_VIEW_STARTED:
                [kind isEqualToString:@"PAIRING_READY"]?OHC_VIEW_PAIRING:
                [kind isEqualToString:@"CLEAR_PAIRING"]?OHC_VIEW_CLEAR:
                [kind isEqualToString:@"CONTROL_CONNECTED"]?OHC_VIEW_CONTROL_CONNECTED:
                [kind isEqualToString:@"AUTH_HANDOFF"]?OHC_VIEW_HANDOFF:
                [kind isEqualToString:@"FE36_AUTHENTICATED"]?OHC_VIEW_AUTHENTICATED:
                [kind isEqualToString:@"NETWORK_CONNECTED"]?OHC_VIEW_NETWORK:OHC_VIEW_FRAME;
            if(!ohc_view_observe(&self->_view,event,g,deadline.longLongValue,foregroundNow())) {
                if(!self->_view.accepting)[self invalidate:"STOP\n"];
                return;
            }
            if(self->_videoFD>=0 && (self->_videoBinding.generation!=g ||
               self->_videoBinding.deadline>self->_view.deadline))[self discardPendingVideo];
            @synchronized(self){if(self->_videoTaken && self->_videoBinding.deadline!=self->_view.deadline)
                self->_videoAuthorized=NO;}
            if(event==OHC_VIEW_STARTED) {
                if(self.publication)self.publication(kind,g,nil,nil);
                return;
            }
            if([kind isEqualToString:@"CLEAR_PAIRING"])[self clear];
            else if([kind isEqualToString:@"PAIRING_READY"]){
                if(self->_view.pairing_visible && self.publication)self.publication(kind,g,qr,pin);
            }else if(self.publication)self.publication(kind,g,nil,nil);
        });
    }
}
- (void)dealloc {
    [NSNotificationCenter.defaultCenter removeObserver:self];
    if(_timer)dispatch_source_cancel(_timer);if(_fd>=0)close(_fd);if(_videoFD>=0)close(_videoFD);
}
@end
