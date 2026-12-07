#import "ScanOwnerForeground.h"
#ifdef OHC_FOREGROUND_ORIGINAL_START
#import "ScanOwnerForegroundMach.h"
#endif
#import <UIKit/UIKit.h>
#import <CoreFoundation/CoreFoundation.h>
#include <sys/socket.h>
#include <fcntl.h>
#include <unistd.h>
#include <errno.h>
#include <string.h>
#include <time.h>
#include <math.h>
#include <stdio.h>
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
@property(nonatomic, copy, nullable) OHCScanOwnerStartCompletion completion;
#if defined(OPENHC_RECEIVER_OWNER_SIM_FIXTURE) || defined(OHC_FOREGROUND_ORIGINAL_START)
@property(nonatomic, copy, nullable) dispatch_block_t cancelSource;
#endif
#ifdef OHC_FOREGROUND_ORIGINAL_START
@property(nonatomic, copy, nullable) dispatch_block_t cancelMach;
@property(nonatomic) BOOL offeredOriginal;
#endif
- (void)deliver:(OHCScanOwnerForeground * _Nullable)client failure:(ohc_start_error)failure;
- (void)cancel;
@end
@implementation OHCScanOwnerPendingConnection
- (void)deliver:(OHCScanOwnerForeground *)client failure:(ohc_start_error)failure {
    dispatch_async(dispatch_get_main_queue(),^{
        OHCScanOwnerStartCompletion completion=self.completion;
        self.completion=nil;
#if defined(OPENHC_RECEIVER_OWNER_SIM_FIXTURE) || defined(OHC_FOREGROUND_ORIGINAL_START)
        dispatch_block_t cancelSource=self.cancelSource;
        self.cancelSource=nil;
#endif
#ifdef OHC_FOREGROUND_ORIGINAL_START
        self.cancelMach=nil;
        if(!client && self.offeredOriginal && cancelSource)cancelSource();
#elif defined(OPENHC_RECEIVER_OWNER_SIM_FIXTURE)
        (void)cancelSource;
#endif
        if(completion)completion(client,failure);
        else [client discardUnstartedConnection];
    });
}
- (void)cancel {
    NSAssert(NSThread.isMainThread,@"connection cancellation on main");
    self.completion=nil;
#ifdef OHC_FOREGROUND_ORIGINAL_START
    dispatch_block_t cancelMach=self.cancelMach;self.cancelMach=nil;
    if(cancelMach)cancelMach();
#endif
#if defined(OPENHC_RECEIVER_OWNER_SIM_FIXTURE) || defined(OHC_FOREGROUND_ORIGINAL_START)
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
    BOOL _started, _invalidated, _touchReady, _originalOwnerStarted;
    uint64_t _touchTicket;
    void (^_touchCompletion)(BOOL);
    ohc_receiver_view _view;
    int _videoFD, _videoWidth, _videoHeight;
    ohc_video_binding _videoBinding;
    BOOL _videoAssigned, _videoTaken, _videoAuthorized;
}
+ (dispatch_block_t)connectProductionWithCompletion:(OHCScanOwnerConnectionCompletion)completion {
    return [self connectProductionWithStartCompletion:^(OHCScanOwnerForeground *client,ohc_start_error failure){
        (void)failure;completion(client);
    }];
}
+ (dispatch_block_t)connectProductionWithStartCompletion:(OHCScanOwnerStartCompletion)completion {
    NSAssert(NSThread.isMainThread,@"connection request on main");
    OHCScanOwnerPendingConnection *pending=[OHCScanOwnerPendingConnection new];
    pending.completion=completion;
    /* Only the sealed source can supply a per-attempt offer. The existing
     * launcher/Guard and ScanOwnerAssembly remain responsible for admission,
     * custody and recovery; this adapter opens no fallback transport. */
#ifdef OHC_FOREGROUND_ORIGINAL_START
    pending.cancelSource=ohc_foreground_request_original_start(^(mach_port_t service,uint64_t attempt,
        uint64_t deadlineNS,int width,int height,ohc_receipt_peer_policy issuer,
        ohc_owner_admission admission,id context,ohc_start_error failure) {
        dispatch_async(dispatch_get_main_queue(),^{
            if(!pending.completion || pending.offeredOriginal) {
                if(MACH_PORT_VALID(service))mach_port_deallocate(mach_task_self(),service);
                return;
            }
            pending.offeredOriginal=YES;
            const bool serviceValid=MACH_PORT_VALID(service);
            if(!serviceValid || !pending.cancelSource || !issuer || !admission || !context) {
                if(serviceValid)mach_port_deallocate(mach_task_self(),service);
                [pending deliver:nil failure:serviceValid?OHC_START_ERROR_GENERIC:failure];return;
            }
            pending.cancelMach=ohc_foreground_connect_original_mach(service,attempt,deadlineNS,width,height,
                issuer,admission,context,^(OHCScanOwnerForeground *client){
                    [pending deliver:client failure:client?OHC_START_ERROR_NONE:OHC_START_ERROR_GENERIC];
                });
        });
    });
#else
    [pending deliver:nil failure:OHC_START_ERROR_GENERIC];
#endif
    return ^{[pending cancel];};
}
#ifdef OPENHC_RECEIVER_OWNER_SIM_FIXTURE
+ (dispatch_block_t)connectFixtureSource:(OHCScanOwnerFixtureSource)source
                              completion:(OHCScanOwnerConnectionCompletion)completion {
    NSAssert(NSThread.isMainThread,@"connection request on main");
    OHCScanOwnerPendingConnection *pending=[OHCScanOwnerPendingConnection new];
    pending.completion=^(OHCScanOwnerForeground *client,ohc_start_error failure){(void)failure;completion(client);};
    pending.cancelSource=source(^(OHCScanOwnerForeground *client){
        [pending deliver:client failure:client?OHC_START_ERROR_NONE:OHC_START_ERROR_GENERIC];
    });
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
- (instancetype)initWithOriginalOwnerDescriptor:(int)fd {
    if((self=[self initWithConnectedDescriptor:fd]))_originalOwnerStarted=YES;
    return self;
}
+ (instancetype)adoptOriginalControlDescriptor:(int)control mediaDescriptor:(int)media
    binding:(ohc_video_binding)binding maximumWidth:(int)width maximumHeight:(int)height {
    NSAssert(NSThread.isMainThread,@"original foreground delivery on main");
    if(control<0 || media<0 || control==media) {
        if(control>=0)close(control);
        if(media>=0 && media!=control)close(media);
        return nil;
    }
    OHCScanOwnerForeground *client=[[self alloc] initWithOriginalOwnerDescriptor:control];
    if(!client) {
        close(media);
        return nil;
    }
    if(![client stageTrustedVideoDescriptor:media binding:binding maximumWidth:width maximumHeight:height]) {
        [client discardUnstartedConnection];
        return nil;
    }
    return client;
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
    _touchReady=NO;
    void (^touchCompletion)(BOOL)=_touchCompletion;_touchCompletion=nil;
    if(touchCompletion)touchCompletion(NO);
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
- (BOOL)canSubmitTouchForGeneration:(uint64_t)generation deadline:(int64_t)deadline {
    NSAssert(NSThread.isMainThread,@"foreground input on main");
    int64_t now=foregroundNow();
    return _touchReady && _view.accepting && _view.auth_seen && _view.network && _view.frame &&
        generation==_view.generation && deadline==_view.deadline && now>=_view.last_now && now<deadline;
}
- (void)submitTouchForGeneration:(uint64_t)generation deadline:(int64_t)deadline
    action:(int32_t)action x:(double)x y:(double)y completion:(void (^)(BOOL))completion {
    NSAssert(NSThread.isMainThread,@"foreground input on main");
    if(!_touchCompletion && completion && _touchTicket<UINT64_MAX &&
       [self canSubmitTouchForGeneration:generation deadline:deadline] &&
       action>=0 && action<=2 && isfinite(x) && isfinite(y) && x>=0 && x<=1 && y>=0 && y<=1) {
        unsigned px=(unsigned)fmin(x*65536,65535),py=(unsigned)fmin(y*65536,65535);
        _touchCompletion=[completion copy];
        uint64_t ticket=++_touchTicket;
        __weak OHCScanOwnerForeground *weak=self;
        dispatch_after(dispatch_time(DISPATCH_TIME_NOW,NSEC_PER_SEC),dispatch_get_main_queue(),^{
            OHCScanOwnerForeground *client=weak;
            if(client && client->_touchCompletion && client->_touchTicket==ticket)[client stop];
        });
        dispatch_async(_io,^{
            char frame[12];
            int size=snprintf(frame,sizeof(frame),"T%d%04x%04x\n",(int)action,px,py);
            int64_t now=foregroundNow();
            if(_fd<0 || now<0 || now>=deadline || size!=11 || send(_fd,frame,(size_t)size,0)!=size)[self fail];
        });
        return;
    }
    if(completion)completion(NO);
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
        if(self->_fd<0 || (!self->_originalOwnerStarted && send(self->_fd,"START\n",6,0)!=6)) {
            [self fail];return;
        }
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
        /* An original owner is already running. Its trusted handoff deadline
         * applies even if it stays silent before sending STARTED. */
        if(self->_view.accepting && self->_originalOwnerStarted && self->_videoAssigned &&
           (now<0 || now>=self->_videoBinding.deadline)) {
            [self invalidate:"STOP\n"];
            return;
        }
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
        BOOL touchReady=[kind isEqual:@"TOUCH_READY"],drained=[kind isEqual:@"TOUCH_DRAINED"],
            rejected=[kind isEqual:@"TOUCH_REJECTED"];
        if(![kind isKindOfClass:NSString.class] || !frameInteger(gen) || gen.longLongValue<=0 ||
           !frameInteger(deadline) || deadline.longLongValue<=0 ||
           (!touchReady && !drained && !rejected && ![@[@"STARTED",@"PAIRING_READY",@"CLEAR_PAIRING",@"CONTROL_CONNECTED",@"AUTH_HANDOFF",@"FE36_AUTHENTICATED",@"NETWORK_CONNECTED",@"FIRST_FRAME_ENQUEUED"] containsObject:kind])){[self fail];return;}
        if(touchReady || drained || rejected) {
            if(e.count!=3){[self fail];return;}
            dispatch_async(dispatch_get_main_queue(),^{
                if(!self->_view.accepting)return;
                uint64_t generation=gen.unsignedLongLongValue;
                int64_t due=deadline.longLongValue;
                if(touchReady && !self->_touchReady && generation==self->_view.generation &&
                   due==self->_view.deadline && self->_view.auth_seen && self->_view.network && self->_view.frame &&
                   ohc_view_tick(&self->_view,foregroundNow())) {
                    self->_touchReady=YES;
                    if(self.publication)self.publication(kind,generation,nil,nil);
                    return;
                }
                if((drained || rejected) && self->_touchCompletion &&
                   [self canSubmitTouchForGeneration:generation deadline:due]) {
                    void (^completion)(BOOL)=self->_touchCompletion;self->_touchCompletion=nil;
                    if(rejected)self->_touchReady=NO;
                    completion(drained);return;
                }
                [self invalidate:"STOP\n"];
            });
            continue;
        }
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
            if(event==OHC_VIEW_STARTED && self->_originalOwnerStarted && self->_videoAssigned &&
               (self->_videoBinding.generation!=g || self->_videoBinding.deadline!=deadline.longLongValue)) {
                [self invalidate:"STOP\n"];
                return;
            }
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
