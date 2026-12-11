#import "../OHCAppleSpeakerSink.h"
#import "ScanOwnerRuntime.h"
#import "../OHCAppleVideoSink.h"
#include "ScanReceiverViewState.h"
#include <fcntl.h>
#include <sys/socket.h>
#include <errno.h>
#include <string.h>
#include <time.h>
#include <stdio.h>
#include <unistd.h>
#include <netinet/in.h>
#ifdef OHC_DEMO_LOCAL_OWNER
#include "../demo-local/DemoDarwin.h"
#include <sys/stat.h>
#include <poll.h>
#endif
#ifdef OPENHC_RECEIVER_OWNER_SIM_FIXTURE
#include <poll.h>
#endif

/* Only successful actual display enqueues are observed, never acceptUnit's
 * consumed/dropped return value. No payload or key enters this notification. */
@interface OHCScanVideoObservation : NSObject <OHCBHiSightVideoConsumer>
@property(nonatomic, strong) OHCAppleVideoSink *sink;
@property(nonatomic, strong) id<OHCBHiSightVideoConsumer> consumer;
@property(nonatomic, copy) void (^firstFrame)(void);
@property(nonatomic) BOOL observed;
@end
@implementation OHCScanVideoObservation
- (BOOL)acceptUnit:(OHCBAccessUnit *)unit {
    uint64_t before=self.sink ? self.sink.enqueuedFrames : 0;
    BOOL accepted=self.consumer ? [self.consumer acceptUnit:unit] : [self.sink acceptUnit:unit];
    uint64_t after=self.sink ? self.sink.enqueuedFrames : before;
    if(!self.consumer && !self.observed && ohc_receiver_new_enqueue(accepted,before,after)) {
        self.observed=YES;if(self.firstFrame)self.firstFrame();
    }
    return accepted;
}
@end

static int64_t ownerNow(void) {
    struct timespec t; clock_gettime(CLOCK_MONOTONIC,&t);
    return (int64_t)t.tv_sec*1000+t.tv_nsec/1000000;
}
typedef struct {
    void *runtime; uint64_t owner_generation;
#ifdef OPENHC_RECEIVER_OWNER_SIM_FIXTURE
    int readyStopFD;
#endif
} OHCScanWorkerContext;
@interface OHCScanOwnerRuntime () {
    ohc_owner _owner;
    ohc_owner_connection _connection;
    fe35_bridge_input _input;
    fe35_scan_binding _binding;
    int _client, _stop[2];
    uint64_t _nonce, _workerGeneration;
    int64_t _commonGeneration;
    dispatch_queue_t _executor, _worker;
    dispatch_source_t _timer;
    OHCBScanReceiverConfig *_config;
    OHCBScanReceiverSession *_session;
    id<OHCScanLeaseAdapter> _lease;
    NSString *_pairingPIN;
    BOOL _testEvidence;
    ohc_owner_peer _injectedEvidence;
    int _handoffCount;
    OHCScanOwnerRuntime *_keepAlive;
    NSMutableData *_output;
    BOOL _outputFailed;
    OHCBFe36AuthConfig *_authConfig;
    id<OHCBTrustStore> _authTrust;
    OHCScanOwnerKeySink _keySink;
    OHCFe36AuthTransport *_authTransport;
    id<OHCNearbyNetwork> _network;
    OHCWifiBoundary _wifiBoundary;
    BOOL _liveControl;
    OHCNearbyWifiTransport *_wifiTransport;
    OHCBHiSightConfig *_videoConfig;
    OHCAppleVideoSink *_videoSink;
    OHCAppleSpeakerSink *_speakerSink;
    id<OHCScanOwnerVideoConsumer> _videoConsumer;
    NSData *_videoProfileCommitment;
    OHCScanVideoObservation *_videoObservation;
    int64_t _publicationDeadline;
    BOOL _authPublished, _networkPublished, _framePublished, _touchPublished, _foregroundTouchInFlight;
    ohc_native_authority *_originalAuthority;
#ifdef OHC_DEMO_LOCAL_OWNER
    BOOL _demoSession;
    int _demoGuard, _demoStack;
    ohc_owner_peer _demoPeer;
#endif
    ohc_native_binding _originalBinding;
    int _originalMedia, _originalLease;
}
- (void)effect:(ohc_owner_effect)e generation:(uint64_t)g;
- (void)pollConnection;
- (void)consume:(NSArray<OHCBScanReceiverEvent *> *)events;
- (int)notify:(const char *)kind generation:(int64_t)g ownerGeneration:(uint64_t)captured channel:(int)channel now:(int64_t)now;
- (void)launchWorker;
- (void)failedLaunch:(int)status;
- (BOOL)closeUnstartedVideo;
- (void)revokeForegroundVideo;
- (void)publishForegroundResult:(uint64_t)generation sequence:(uint64_t)sequence
                         decoded:(uint64_t)decoded enqueued:(uint64_t)enqueued
                        displayed:(uint64_t)displayed terminal:(BOOL)terminal;
- (void)publishKind:(NSString *)kind generation:(uint64_t)g qr:(NSString *)qr pin:(NSString *)pin;
#ifdef OPENHC_RECEIVER_OWNER_SIM_FIXTURE
- (void)testReportReadyStop:(BOOL)signalled;
#endif
@end
static void ownerEffect(void *p, ohc_owner_effect e, uint64_t g, int64_t deadline) {
    (void)deadline;
    [(__bridge OHCScanOwnerRuntime *)p effect:e generation:g];
}
static void ownerSink(void *p, void *events) {
    [(__bridge OHCScanOwnerRuntime *)p consume:(__bridge NSArray *)events];
}
static int ownerNotify(void *p,int64_t g,const char *kind,int channel,int64_t now) {
    OHCScanWorkerContext *worker=p;
    OHCScanOwnerRuntime *runtime=(__bridge OHCScanOwnerRuntime *)worker->runtime;
    int result=[runtime notify:kind generation:g
        ownerGeneration:worker->owner_generation channel:channel now:now];
#ifdef OPENHC_RECEIVER_OWNER_SIM_FIXTURE
    if(!result && worker->readyStopFD>=0 && !strcmp(kind,"SDP_READY")) {
        /* Hold only this test worker between dual-ready and the incoming
         * timer. The executor/main queues stay live; do not consume Stop. */
        struct pollfd stop={.fd=worker->readyStopFD,.events=POLLIN};
        int observed=poll(&stop,1,1000);
        [runtime testReportReadyStop:observed==1 && stop.revents==POLLIN];
    }
#endif
    return result;
}
#ifdef OPENHC_SCAN_OWNER_TEST
static bool testAdmission(const ohc_owner_peer *p) { return p->policy_epoch == 0x54455354; }
#endif
@implementation OHCScanOwnerRuntime
- (instancetype)initWithConfig:(OHCBScanReceiverConfig *)config
                    bridgeInput:(const fe35_bridge_input *)input lease:(id<OHCScanLeaseAdapter>)lease {
    if (!config || !input || !lease || config.lifetimeMillis<=0 || config.lifetimeMillis>240000) return nil;
    if ((self=[super init])) {
        _config=config; _input=*input; _lease=lease;
        _client=_stop[0]=_stop[1]=-1;
        _output=[NSMutableData data];
        _executor=dispatch_queue_create("org.openhc.scan-owner.serial",DISPATCH_QUEUE_SERIAL);
        _worker=dispatch_queue_create("org.openhc.scan-owner.native",DISPATCH_QUEUE_SERIAL);
        ohc_owner_init(&_owner,ownerEffect,(__bridge void *)self);
        _timer=dispatch_source_create(DISPATCH_SOURCE_TYPE_TIMER,0,0,_executor);
        dispatch_source_set_timer(_timer,dispatch_time(DISPATCH_TIME_NOW,0),20*NSEC_PER_MSEC,2*NSEC_PER_MSEC);
        __weak OHCScanOwnerRuntime *weak=self;
        if([_lease respondsToSelector:@selector(setUnavailable:)]) {
            _lease.unavailable=^(uint64_t generation) {
                OHCScanOwnerRuntime *strong=weak;
                if(!strong) { return; }
                dispatch_async(strong->_executor,^{
                    if(generation!=strong->_owner.generation) { return; }
                    /* Revoke/cancel first, then retain fence and delegate. A
                     * lost guard is NOT independent execution-exit knowledge. */
                    if(strong->_originalAuthority) {
                        ohc_owner_cancel_original(&strong->_owner,&strong->_connection,generation,ownerNow());
                        [strong revokeForegroundVideo];
                    } else (void)ohc_owner_transport_event(&strong->_owner,generation,"STOP",ownerNow());
                    ohc_owner_execution_exited(&strong->_owner,generation,false);
                });
            };
        }
        dispatch_source_set_event_handler(_timer,^{ [weak pollConnection]; });
        dispatch_resume(_timer);
    } return self;
}
- (void)acceptConnectedDescriptor:(int)fd {
    dispatch_async(_executor,^{
        if (self->_client>=0 || self->_owner.state!=OHC_IDLE || self->_nonce==UINT64_MAX) { close(fd); return; }
        int flags=fcntl(fd,F_GETFL);
        int one=1;
        if (flags<0 || fcntl(fd,F_SETFD,FD_CLOEXEC) || fcntl(fd,F_SETFL,flags|O_NONBLOCK) ||
            setsockopt(fd,SOL_SOCKET,SO_NOSIGPIPE,&one,sizeof(one))) { close(fd); return; }
        ohc_owner_peer p={0};
        if (!ohc_owner_collect_peer(fd,++self->_nonce,1,&p) || !ohc_owner_open(&self->_connection,&p)) { close(fd); return; }
        self->_client=fd;
    });
}
- (BOOL)startOriginalAuthority:(ohc_native_authority *)authority binding:(ohc_native_binding)binding
    control:(int)control media:(int)media lease:(int)lease {
    __block BOOL started=NO;
    dispatch_sync(_executor,^{
        if(self->_client>=0 || self->_originalAuthority || !self->_authConfig ||
           !self->_authTrust || !self->_network || !self->_videoConfig || !self->_videoConsumer ||
           self->_videoProfileCommitment.length!=32 ||
           memcmp(self->_videoProfileCommitment.bytes,binding.video.profile,32))return;
        int flags=fcntl(control,F_GETFL),one=1;
        if(flags<0 || fcntl(control,F_SETFD,FD_CLOEXEC) || fcntl(control,F_SETFL,flags|O_NONBLOCK) ||
           setsockopt(control,SOL_SOCKET,SO_NOSIGPIPE,&one,sizeof(one)))return;
        self->_originalAuthority=authority;self->_originalBinding=binding;
        self->_originalMedia=media;self->_originalLease=lease;self->_client=control;
        started=ohc_owner_start_original(&self->_owner,&self->_connection,authority,&binding,
            control,media,lease,ownerNow());
        if(started)self->_connection.touch_allowed=self->_videoConfig.touchInput;
        else {self->_client=-1;self->_originalAuthority=NULL;}
    });
    if(!started && control>=0)close(control);return started;
}
#ifdef OHC_DEMO_LOCAL_OWNER
- (BOOL)demoGuardCurrent {
    return _demoSession && demo_parent_is(OHC_DEMO_GUARD) &&
        demo_channel_live(_demoGuard) && ownerNow()<_originalBinding.video.deadline;
}
- (BOOL)startDemoGuardDescriptor:(int)guard control:(int)control
    stack:(int)stack binding:(ohc_video_binding)binding {
    __block BOOL started=NO;
    dispatch_sync(_executor,^{
        struct stat endpoint;
        uid_t uid;gid_t gid;
        if(self->_client>=0 || self->_originalAuthority || self->_demoSession ||
           !self->_authConfig || !self->_authTrust || !self->_network ||
           !self->_videoConfig || !self->_videoConsumer || !binding.generation ||
           binding.generation>INT64_MAX || binding.deadline<=ownerNow() ||
           binding.deadline-ownerNow()>240000 || self->_videoProfileCommitment.length!=32 ||
           memcmp(self->_videoProfileCommitment.bytes,binding.profile,32) ||
           control<0 || stack<0 || guard<0 || control==stack || control==guard || stack==guard ||
           !demo_parent_is(OHC_DEMO_GUARD) || demo_configure_fd(control) ||
           fstat(control,&endpoint) || getpeereid(control,&uid,&gid) || uid!=0)return;
        self->_originalBinding.video=binding;
        self->_demoGuard=guard;self->_demoStack=stack;self->_demoSession=YES;
        if(![self demoGuardCurrent]) {self->_demoSession=NO;return;}
        ohc_owner_peer peer={.connection=binding.generation,.policy_epoch=1,
            .endpoint_device=endpoint.st_dev,.endpoint_inode=endpoint.st_ino,
            .kernel_verified=true,.endpoint_verified=true};
        if(!ohc_owner_open(&self->_connection,&peer)) {self->_demoSession=NO;return;}
        self->_demoPeer=peer;
        self->_client=control;
        self->_owner.peer=peer;self->_owner.generation=binding.generation;
        self->_owner.deadline=binding.deadline;self->_owner.last_now=ownerNow();
        self->_owner.phase_deadline=ownerNow()+3000;self->_owner.state=OHC_ARMING;
        self->_connection.started=true;self->_connection.clock_set=true;
        self->_connection.opened_at=ownerNow();self->_connection.touch_allowed=YES;
        started=YES;
        [self effect:OHC_ARM_GUARD generation:binding.generation];
    });
    if(!started) {if(control>=0)close(control);if(stack>=0 && stack!=control)close(stack);}
    return started;
}
#endif
- (void)stopOriginal {
    dispatch_async(_executor,^{
        if(self->_originalAuthority
#ifdef OHC_DEMO_LOCAL_OWNER
           || self->_demoSession
#endif
        ) {
            ohc_owner_cancel_original(&self->_owner,&self->_connection,self->_owner.generation,ownerNow());
            [self revokeForegroundVideo];
        }
    });
}
- (BOOL)originalCanExit {
    __block BOOL ready=NO;
    dispatch_sync(_executor,^{ready=(self->_originalAuthority
#ifdef OHC_DEMO_LOCAL_OWNER
        || self->_demoSession
#endif
        ) && self->_owner.state>=OHC_STOPPING &&
        (!self->_owner.worker_started || self->_owner.worker_returned);
        /* Process entry is handing execution back to its wait-owning guard.
         * Drop process-local retention, without releasing any recovery fence. */
        if(ready)self->_keepAlive=nil;
    });return ready;
}
- (BOOL)configureAuthentication:(OHCBFe36AuthConfig *)config trust:(id<OHCBTrustStore>)trust
    keySink:(OHCScanOwnerKeySink)sink {
    if(!config || !trust || !sink) return NO;
    __block BOOL configured=NO;
    dispatch_sync(_executor,^{
        if(self->_owner.state!=OHC_IDLE || self->_authConfig || self->_client>=0) return;
        self->_authConfig=config; self->_authTrust=trust; self->_keySink=[sink copy]; configured=YES;
    }); return configured;
}
- (BOOL)configureContinuingAuthentication:(OHCBFe36AuthConfig *)config trust:(id<OHCBTrustStore>)trust
    network:(id<OHCNearbyNetwork>)network boundary:(OHCWifiBoundary)boundary {
    if(!config || !trust || !network || !boundary) return NO;
    __block BOOL configured=NO;
    dispatch_sync(_executor,^{
        if(self->_owner.state!=OHC_IDLE || self->_authConfig || self->_client>=0) return;
        self->_authConfig=config;self->_authTrust=trust;self->_network=network;
        self->_wifiBoundary=[boundary copy];configured=YES;
    });return configured;
}
- (BOOL)configureLiveAuthentication:(OHCBFe36AuthConfig *)config trust:(id<OHCBTrustStore>)trust
    network:(id<OHCNearbyNetwork>)network {
    if(!config || !trust || !network) return NO;
    __block BOOL configured=NO;
    dispatch_sync(_executor,^{
        if(self->_owner.state!=OHC_IDLE || self->_authConfig || self->_client>=0) return;
        self->_authConfig=config;self->_authTrust=trust;self->_network=network;
        self->_liveControl=YES;configured=YES;
    });return configured;
}
- (BOOL)configureVideoAuthentication:(OHCBFe36AuthConfig *)config trust:(id<OHCBTrustStore>)trust
    network:(id<OHCNearbyNetwork>)network profile:(OHCBHiSightConfig *)profile sink:(OHCAppleVideoSink *)sink {
    if(!config || !trust || !network || !profile || !sink || sink.closed || sink.failed ||
       sink.enqueuedFrames || profile.videoWidth>sink.maximumWidth || profile.videoHeight>sink.maximumHeight ||
       profile.keyInput || profile.mediaKeyInput || profile.textInput ||
       !memchr(_input.device_id,0,sizeof(_input.device_id)) ||
       ![config.selfAuthId isEqualToString:[NSString stringWithUTF8String:_input.device_id]])return NO;
    __block BOOL configured=NO;
    dispatch_sync(_executor,^{
        if(self->_owner.state!=OHC_IDLE || self->_authConfig || self->_client>=0)return;
        self->_authConfig=config;self->_authTrust=trust;self->_network=network;
        self->_liveControl=YES;self->_videoConfig=profile;self->_videoSink=sink;configured=YES;
    });return configured;
}
- (BOOL)configureSpeakerPlayback:(OHCAppleSpeakerSink *)sink {
    if(!sink || sink.closed)return NO;
    __block BOOL configured=NO;
    dispatch_sync(_executor, ^{
        if(self->_owner.state!=OHC_IDLE || !self->_liveControl || !self->_videoConfig ||
           ![self->_network respondsToSelector:@selector(permitsSpeakerSocket:generation:deadline:ticket:dataSessionId:listener:accepted:)] ||
           self->_speakerSink || self->_client>=0)return;
        self->_speakerSink=sink;configured=YES;
    });
    return configured;
}
- (BOOL)submitTouchGeneration:(uint64_t)generation deadline:(int64_t)deadline
    action:(int32_t)action x:(double)x y:(double)y completion:(void (^)(BOOL))completion {
    __block BOOL staged=NO;
    void (^onOwner)(BOOL)=nil;
    if(completion)onOwner=^(BOOL drained){dispatch_async(dispatch_get_main_queue(),^{completion(drained);});};
    dispatch_sync(_executor, ^{
        [self pollConnection];
        staged=[self stageOwnerTouch:generation deadline:deadline action:action x:x y:y completion:onOwner];
    });
    return staged;
}
/* Runs on the owner executor after the original foreground has been checked. */
- (BOOL)stageOwnerTouch:(uint64_t)generation deadline:(int64_t)deadline action:(int32_t)action
    x:(double)x y:(double)y completion:(void (^)(BOOL))completion {
    int64_t now=ownerNow();
    if(_owner.state!=OHC_RUNNING || _owner.cancelled || generation!=_owner.generation ||
       generation!=_workerGeneration || deadline!=_publicationDeadline || now<0 || now>=deadline ||
       !_authPublished || !_networkPublished || !_framePublished ||
       !_videoConfig.touchInput || !_wifiTransport || !_session)return NO;
    [self consume:[_session tickGeneration:_commonGeneration nowMillis:now]];
    if(_owner.state!=OHC_RUNNING || _owner.cancelled)return NO;
    __weak OHCScanOwnerRuntime *weak=self;
    dispatch_queue_t executor=_executor;
    return [_wifiTransport stageTouchGeneration:_commonGeneration deadline:deadline
        action:action x:x y:y now:now completion:^(BOOL drained) {
            dispatch_async(executor,^{
                OHCScanOwnerRuntime *runtime=weak;
                [runtime pollConnection];
                BOOL current=runtime && runtime->_owner.state==OHC_RUNNING && !runtime->_owner.cancelled &&
                    generation==runtime->_owner.generation && generation==runtime->_workerGeneration &&
                    deadline==runtime->_publicationDeadline && ownerNow()<deadline;
                if(completion)completion(drained && current);
            });
        }];
}
- (BOOL)configureForegroundVideoAuthentication:(OHCBFe36AuthConfig *)config
    trust:(id<OHCBTrustStore>)trust network:(id<OHCNearbyNetwork>)network
    profile:(OHCBHiSightConfig *)profile profileCommitment:(NSData *)profileCommitment
    consumer:(id<OHCScanOwnerVideoConsumer>)consumer {
    if(!config || !trust || !network || !profile || !consumer || profileCommitment.length!=32 ||
       profile.keyInput || profile.mediaKeyInput || profile.textInput ||
       !memchr(_input.device_id,0,sizeof(_input.device_id)) ||
       ![config.selfAuthId isEqualToString:[NSString stringWithUTF8String:_input.device_id]] ||
       ![consumer respondsToSelector:@selector(acceptUnit:)] ||
       ![consumer respondsToSelector:@selector(bindOwnerGeneration:deadline:profileCommitment:)] ||
       ![consumer respondsToSelector:@selector(revokeOwnerGeneration:)] ||
       ![consumer respondsToSelector:@selector(setOwnerResultHandler:)]) return NO;
    __block BOOL configured=NO;
    dispatch_sync(_executor,^{
        if(self->_owner.state!=OHC_IDLE || self->_authConfig || self->_client>=0 ||
           self->_videoSink || self->_videoConsumer) return;
        self->_authConfig=config; self->_authTrust=trust; self->_network=network;
        self->_liveControl=YES; self->_videoConfig=profile;
        self->_videoConsumer=consumer; self->_videoProfileCommitment=[profileCommitment copy];
        configured=YES;
    });
    return configured;
}
#ifdef OPENHC_SCAN_OWNER_TEST
- (void)acceptTestDescriptor:(int)fd evidence:(ohc_owner_peer)evidence {
    dispatch_sync(_executor,^{
        NSAssert(self->_client<0 && self->_owner.state==OHC_IDLE,@"test single owner");
        self->_testEvidence=YES; self->_injectedEvidence=evidence;
        self->_owner.test_admit=testAdmission;
        NSAssert(!fcntl(fd,F_SETFD,FD_CLOEXEC) && !fcntl(fd,F_SETFL,O_NONBLOCK),@"test fd");
        int one=1;
        NSAssert(!setsockopt(fd,SOL_SOCKET,SO_NOSIGPIPE,&one,sizeof(one)),@"test SIGPIPE");
        NSAssert(ohc_owner_open(&self->_connection,&evidence),@"test evidence");
        self->_connection.touch_allowed=self->_videoConfig.touchInput;
        self->_client=fd;
    });
}
- (int)testHandoffCount { __block int n; dispatch_sync(_executor,^{n=self->_handoffCount;}); return n; }
- (int64_t)testPublicationDeadline { __block int64_t deadline; dispatch_sync(_executor,^{deadline=self->_publicationDeadline;}); return deadline; }
- (BOOL)testAwaitingRecovery {
    __block BOOL waiting;
    dispatch_sync(_executor,^{waiting=self->_owner.state==OHC_RESTORING &&
        self->_owner.worker_returned && self->_owner.execution_exited && !self->_owner.recovery_verified;});
    return waiting;
}
- (BOOL)testRecoveryVerified {
    __block BOOL verified;
    dispatch_sync(_executor,^{verified=self->_owner.state==OHC_IDLE && self->_owner.recovery_verified;});
    return verified;
}
#ifdef OPENHC_RECEIVER_OWNER_SIM_FIXTURE
- (void)testReportReadyStop:(BOOL)signalled {
    dispatch_sync(_executor,^{
        if(self.testNativeCallback)self.testNativeCallback(signalled ? @"READY_STOP_SIGNAL" : @"READY_STOP_PHASE_FAILED");
    });
}
#endif
#endif
- (void)pollConnection {
    int64_t now=ownerNow();
    if (_client>=0) {
        if(_outputFailed) goto disconnect;
        ohc_owner_peer p={0}; BOOL valid=NO;
#ifdef OPENHC_SCAN_OWNER_TEST
        if (_testEvidence) { p=_injectedEvidence; valid=YES; }
#endif
#ifdef OHC_DEMO_LOCAL_OWNER
        if(_demoSession) {valid=[self demoGuardCurrent];p=_demoPeer;}
        else
#endif
        if (!valid) valid=_originalAuthority ?
            ohc_owner_original_peer(_originalAuthority,&_originalBinding,_client,
                _originalMedia,_originalLease,now,&p) :
            ohc_owner_collect_peer(_client,_connection.peer.connection,1,&p);
        if (!valid || !ohc_owner_feed(&_owner,&_connection,&p,NULL,0,now)) goto disconnect;
        char frame[64]; ssize_t n=recv(_client,frame,sizeof(frame),0);
        if (n==0 || (n<0 && errno!=EAGAIN && errno!=EWOULDBLOCK && errno!=EINTR)) goto disconnect;
        if (n>0 && !ohc_owner_feed(&_owner,&_connection,&p,frame,(size_t)n,now)) goto disconnect;
        if(_connection.touch_pending) {
            _connection.touch_pending=false;
            if(_foregroundTouchInFlight)goto disconnect;
            uint64_t generation=_owner.generation;
            __weak OHCScanOwnerRuntime *weak=self;
            _foregroundTouchInFlight=[self stageOwnerTouch:generation deadline:_publicationDeadline
                action:_connection.touch_action x:_connection.touch_x/65536.0 y:_connection.touch_y/65536.0
                completion:^(BOOL drained) {
                    OHCScanOwnerRuntime *runtime=weak;if(!runtime)return;
                    runtime->_foregroundTouchInFlight=NO;
                    if(runtime->_owner.state==OHC_RUNNING && !runtime->_owner.cancelled &&
                       generation==runtime->_owner.generation)
                        [runtime publishKind:drained?@"TOUCH_DRAINED":@"TOUCH_REJECTED"
                            generation:generation qr:nil pin:nil];
                }];
            if(!_foregroundTouchInFlight && _owner.state==OHC_RUNNING && !_owner.cancelled)
                [self publishKind:@"TOUCH_REJECTED" generation:generation qr:nil pin:nil];
        }
        [self publishTouchIfReady];
        if (_output.length) {
            ssize_t written=send(_client,_output.bytes,_output.length,0);
            if(written>0) [_output replaceBytesInRange:NSMakeRange(0,(NSUInteger)written) withBytes:NULL length:0];
            else if(written==0 || (errno!=EAGAIN && errno!=EWOULDBLOCK && errno!=EINTR)) goto disconnect;
        }
    }
    ohc_owner_tick(&_owner,ownerNow()); return;
disconnect:
    ohc_owner_disconnect(&_owner,&_connection,now); close(_client); _client=-1;
    [_output setLength:0];
    _outputFailed=NO;
    ohc_owner_tick(&_owner,now);
}
- (void)publishKind:(NSString *)kind generation:(uint64_t)g qr:(NSString *)qr pin:(NSString *)pin {
    if(_client<0 || !_connection.connected) return;
    NSMutableDictionary *frame=[@{@"kind":kind,@"generation":@(g)} mutableCopy];
    frame[@"deadlineMillis"]=@(_publicationDeadline);
    if(qr)frame[@"qr"]=qr;
    if(pin)frame[@"pin"]=pin;
    NSData *body=[NSJSONSerialization dataWithJSONObject:frame options:0 error:NULL];
    if(!body || body.length>4096 || _output.length+body.length+4>8192) {
        _outputFailed=YES; /* next poll cancels; effect handlers never re-enter */
        return;
    }
    uint32_t n=(uint32_t)body.length;
    uint8_t header[4]={(uint8_t)(n>>24),(uint8_t)(n>>16),(uint8_t)(n>>8),(uint8_t)n};
    [_output appendBytes:header length:4];[_output appendData:body];
}
- (void)observeVerifiedRecovery:(BOOL)verified generation:(uint64_t)generation {
    dispatch_async(_executor,^{ ohc_owner_recovered(&self->_owner,generation,verified); });
}
- (void)effect:(ohc_owner_effect)e generation:(uint64_t)g {
#ifdef OPENHC_SCAN_OWNER_PROCESS_TEST
    fprintf(stderr,"OWNER_PHASE effect=%d state=%d generation=%llu now=%lld deadline=%lld phase_deadline=%lld worker_started=%d\n",
        (int)e,(int)_owner.state,(unsigned long long)g,(long long)ownerNow(),
        (long long)_owner.deadline,(long long)_owner.phase_deadline,_owner.worker_started);
#endif
    switch(e) {
    case OHC_ARM_GUARD: {
        _keepAlive=self;
        _publicationDeadline=_owner.deadline;_authPublished=_networkPublished=_framePublished=_touchPublished=NO;
        [self publishKind:@"STARTED" generation:g qr:nil pin:nil];
        [_lease arm:g deadline:_owner.deadline result:^(BOOL ready) {
            dispatch_async(self->_executor,^{
#ifdef OPENHC_SCAN_OWNER_PROCESS_TEST
                fprintf(stderr,"OWNER_ARM_RESULT ready=%d state=%d now=%lld phase_deadline=%lld\n",ready,
                    (int)self->_owner.state,(long long)ownerNow(),(long long)self->_owner.phase_deadline);
#endif
                ohc_owner_guard_ready(&self->_owner,g,ready,ownerNow());
            });
        }]; break;
    }
    case OHC_TAKEOVER: {
        [_lease takeover:g result:^(BOOL working) {
            dispatch_async(self->_executor,^{ohc_owner_working(&self->_owner,g,working,ownerNow());});
        }]; break;
    }
    case OHC_RUN_WORKER: {
        /* Defer: no state-machine reentrancy from an effect handler. */
        dispatch_async(_executor,^{
            if(self->_owner.state==OHC_RUNNING && self->_owner.generation==g) [self launchWorker];
            else if(self->_owner.generation==g) {
                /* Cancellation before queued launch: actual execution knowledge,
                 * no session/bridge/socket was created, not inferred from CLEANED. */
                fe35_scan_completion c={true,[self closeUnstartedVideo],1};
                if([self->_lease respondsToSelector:@selector(workerCompletion:generation:executionExited:)]) {
                    [self->_lease workerCompletion:c generation:g executionExited:YES];
                }
                ohc_owner_completed(&self->_owner,g,c,true,ownerNow());
            }
        }); break;
    }
    case OHC_CLEAR:
        _pairingPIN=nil;
        [self publishKind:@"CLEAR_PAIRING" generation:g qr:nil pin:nil];
        if (self.clearPairing) self.clearPairing(g);
        break;
    case OHC_CANCEL_WORKER:
#ifdef OHC_DEMO_LOCAL_OWNER
        /* Local cancellation must also fence an in-flight FE36 factory.
         * The Guard still owns reaping and all platform recovery. */
        /* Fence local reads immediately, but keep the write side available
         * for the final stage and completion reports to the Guard. */
        if(_demoSession)demo_owner_fence_guard_reads(_demoGuard);
#endif
        [_authTransport cancel];
        /* Revoke private key immediately. Provider cleanup runs on worker, outside this executor,
         * so a slow platform provider cannot block Stop/lease heartbeats. */
        [_wifiTransport revoke];
        [self revokeForegroundVideo];
        if (_stop[1]>=0) { ssize_t n=write(_stop[1],"S",1); (void)n; } break;
    case OHC_HEARTBEAT: [_lease heartbeat:g]; break;
    case OHC_STOP_HEARTBEAT: [_lease stopHeartbeat:g]; break;
    case OHC_REQUEST_RESTORE: {
        [_lease requestRestore:g result:^(BOOL verified) {
            dispatch_async(self->_executor,^{ohc_owner_recovered(&self->_owner,g,verified);});
        }]; break;
    }
    case OHC_DELEGATE_GUARD: [_lease delegateOnce:g]; break;
    case OHC_RELEASED: _keepAlive=nil; break;
    }
}
- (void)launchWorker {
    _workerGeneration=_owner.generation;
    [self pollConnection];
    if(_owner.state!=OHC_RUNNING || _owner.cancelled) {[self failedLaunch:1];return;}
    if(_originalAuthority && ownerNow()>=_owner.deadline) {[self failedLaunch:1];return;}
    if (pipe(_stop) || fcntl(_stop[0],F_SETFD,FD_CLOEXEC) ||
        fcntl(_stop[1],F_SETFD,FD_CLOEXEC) || fcntl(_stop[1],F_SETFL,O_NONBLOCK)) {
        [self failedLaunch:90]; return;
    }
    _session=[[OHCBScanReceiverSession alloc] initWithConfig:_config];
    int64_t commonStartNow=ownerNow();
    BOOL sameSession=_originalAuthority!=NULL;
#ifdef OHC_DEMO_LOCAL_OWNER
    sameSession=sameSession || _demoSession;
#endif
    NSArray *start=sameSession ?
        [_session startOriginalGeneration:(int64_t)_owner.generation absoluteDeadline:_owner.deadline nowMillis:commonStartNow] :
        [_session startNowMillis:commonStartNow];
    _commonGeneration=_session.generation;
    _publicationDeadline=MIN(_owner.deadline,_session.deadlineMillis.longLongValue);
#ifdef OPENHC_SCAN_OWNER_PROCESS_TEST
    if(_network) fprintf(stderr,"OWNER_COMMON_START generation=%llu now=%lld common_deadline=%lld effective_deadline=%lld\n",
        (unsigned long long)_workerGeneration,(long long)commonStartNow,
        _session.deadlineMillis ? _session.deadlineMillis.longLongValue : -1LL,(long long)_publicationDeadline);
#endif
    _binding=(fe35_scan_binding){(__bridge void *)_session,(__bridge void *)self,ownerSink};
    [self consume:start];
    if(_authConfig) {
        __weak OHCScanOwnerRuntime *weak=self;
        const uint64_t ownerGeneration=_workerGeneration;
        if(_network) {
            _wifiTransport=[[OHCNearbyWifiTransport alloc] initWithNetwork:_network
                accept:^BOOL(OHCNearbyWifiTransport *adapter,int fd,int64_t now) {
                    (void)now;OHCScanOwnerRuntime *strong=weak;if(!strong)return NO;
                    __block BOOL accepted=NO;
                    dispatch_sync(strong->_executor,^{
                        [strong pollConnection];
                        int64_t current=ownerNow();ohc_owner_tick(&strong->_owner,current);
                        if(strong->_owner.generation!=ownerGeneration || strong->_owner.state!=OHC_RUNNING ||
                            strong->_owner.cancelled || strong->_wifiTransport!=adapter) return;
                        [strong consume:[strong->_session tickGeneration:strong->_commonGeneration nowMillis:current]];
                        if(strong->_owner.state==OHC_RUNNING && !strong->_owner.cancelled)
                            accepted=strong->_liveControl ||
                                [adapter deliverTo:strong->_wifiBoundary owner:ownerGeneration descriptor:fd];
                        if(accepted && fd>=0 && !strong->_networkPublished) {
                            struct sockaddr_in peer={0};socklen_t size=sizeof(peer);
                            if(!getpeername(fd,(struct sockaddr *)&peer,&size) && size==sizeof(peer) && peer.sin_family==AF_INET) {
                                strong->_networkPublished=YES;
                                [strong publishKind:@"NETWORK_CONNECTED" generation:ownerGeneration qr:nil pin:nil];
                            }
                        }
                    });return accepted;
                }];
            if(!_wifiTransport || (sameSession && ![_wifiTransport requireOriginalNetworkAssociation])) {
                [self failedLaunch:93];return;
            }
            if(_liveControl && ![_wifiTransport enableLiveControl:&_input receiverConfig:_config]) {[self failedLaunch:93];return;}
            if(_videoConfig) {
                _videoObservation=[OHCScanVideoObservation new];
                __weak OHCScanVideoObservation *observation=_videoObservation;
                if(_videoConsumer) {
                    id<OHCScanOwnerVideoConsumer> consumer=_videoConsumer;
                    if(![consumer bindOwnerGeneration:ownerGeneration deadline:_publicationDeadline
                                     profileCommitment:_videoProfileCommitment]) {[self failedLaunch:94];return;}
                    [consumer setOwnerResultHandler:^(uint64_t generation,uint64_t sequence,
                        uint64_t decoded,uint64_t enqueued,uint64_t displayed,BOOL terminal) {
                        OHCScanOwnerRuntime *strong=weak;if(!strong)return;
                        dispatch_async(strong->_executor,^{
                            [strong publishForegroundResult:generation sequence:sequence decoded:decoded
                                enqueued:enqueued displayed:displayed terminal:terminal];
                        });
                    }];
                    _videoObservation.consumer=consumer;
                } else {
                    _videoObservation.sink=_videoSink;
                    _videoObservation.firstFrame=^{
                        OHCScanOwnerRuntime *strong=weak;if(!strong)return;
                        dispatch_async(strong->_executor,^{
                            [strong pollConnection];int64_t now=ownerNow();
                            [strong consume:[strong->_session tickGeneration:strong->_commonGeneration nowMillis:now]];
                            if(strong->_owner.generation!=ownerGeneration || strong->_owner.state!=OHC_RUNNING ||
                               strong->_owner.cancelled || strong->_videoObservation!=observation ||
                               !strong->_networkPublished || strong->_framePublished)return;
                            strong->_framePublished=YES;
                            [strong publishKind:@"FIRST_FRAME_ENQUEUED" generation:ownerGeneration qr:nil pin:nil];
                        });
                    };
                }
                if(_speakerSink && ![_wifiTransport enableSpeakerPlayback:_speakerSink]) { [self failedLaunch:95]; return; }
                OHCAppleVideoSink *sink=_videoSink;
                if(![_wifiTransport enableHiSight:_videoConfig consumer:_videoObservation closeSink:^{
                    if(self->_videoConsumer) [self->_videoConsumer revokeOwnerGeneration:ownerGeneration];
                    [sink close];
                }]) {
                    [self failedLaunch:94];return;
                }
            }
        }
        _authTransport=[[OHCFe36AuthTransport alloc] initWithConfig:_authConfig trust:_authTrust
            commit:^BOOL(OHCFe36AuthTransport *adapter,int64_t incarnation,int64_t now) {
                (void)now; OHCScanOwnerRuntime *strong=weak; if(!strong) return NO;
                __block BOOL delivered=NO;
                dispatch_sync(strong->_executor,^{
                    [strong pollConnection]; /* drain queued Stop/background/EOF before promotion */
                    int64_t current=ownerNow(); ohc_owner_tick(&strong->_owner,current);
                    if(strong->_owner.generation!=ownerGeneration || strong->_owner.state!=OHC_RUNNING ||
                        strong->_owner.cancelled || strong->_authTransport!=adapter) return;
                    /* Common deadline, reversal and endpoint cancellation are
                     * processed under the same executor immediately before key. */
                    [strong consume:[strong->_session tickGeneration:strong->_commonGeneration nowMillis:current]];
                    if(strong->_owner.state==OHC_RUNNING && !strong->_owner.cancelled) {
                        __block BOOL stored=YES;
                        const int64_t commonGeneration=strong->_commonGeneration;
                        __block BOOL sameAuthConnection=NO;
                        delivered=[adapter deliver:incarnation now:current sink:^(int64_t common,int64_t connection,const uint8_t key[16]) {
                            sameAuthConnection=common==commonGeneration && connection==incarnation;
                            if(strong->_wifiTransport) {
                                stored=[strong->_wifiTransport storeKey:key];
                            } else strong->_keySink(ownerGeneration,common,connection,key);
                        }];
                        /* A verified step only stages a candidate. Successful
                         * deliver consumes the terminal FE36 result for this
                         * incarnation, independently of Wi-Fi accepting it. */
                        int64_t observed=ownerNow();
                        if(delivered && sameAuthConnection && commonGeneration>0 &&
                           strong->_connection.connected && strong->_workerGeneration==ownerGeneration &&
                           strong->_owner.control_observed && strong->_owner.handed && !strong->_authPublished &&
                           observed>=current && observed<strong->_publicationDeadline) {
                            strong->_authPublished=YES;
                            [strong publishKind:@"FE36_AUTHENTICATED" generation:ownerGeneration qr:nil pin:nil];
                        }
                        delivered=delivered && stored;
                    }
                }); return delivered;
            }];
        if(!_authTransport) { [self failedLaunch:92]; return; }
    }
    fe35_bridge_handle bridge=fe35_bridge_create(&_input);
    if (!bridge) {
        [self failedLaunch:91]; return;
    }
    /* Original Guard sessions may reach FE35 only through an issuer-selected,
     * transaction-bound connected daemon stream. The non-original route below
     * is reserved for the existing isolated Simulator fixture. */
    int authenticatedBTstackFD=-1;
    BOOL originalSession=_originalAuthority!=NULL;
#ifdef OHC_DEMO_LOCAL_OWNER
    if(_demoSession) {
        originalSession=YES;
        authenticatedBTstackFD=_demoStack;
        _demoStack=-1;
        if(![self demoGuardCurrent] || authenticatedBTstackFD<0) {
            if(authenticatedBTstackFD>=0)close(authenticatedBTstackFD);
            fe35_bridge_close(bridge);[self failedLaunch:96];return;
        }
    }
#endif
    if(_originalAuthority) {
        const BOOL hasAuthenticatedStream=ohc_native_authority_owner_btstack_descriptor(
            _originalAuthority,&_originalBinding,ownerNow(),&authenticatedBTstackFD);
        if(!hasAuthenticatedStream || authenticatedBTstackFD<0) {
            if(authenticatedBTstackFD>=0)close(authenticatedBTstackFD);
            fe35_bridge_close(bridge);
            [self failedLaunch:96];return;
        }
    }
    const uint64_t ownerGeneration=_workerGeneration;
    const int64_t commonGeneration=_commonGeneration;
    const int64_t originalDeadline=_publicationDeadline;
    NSString *expectedLocalAddress=originalSession ? _config.bluetoothAddress : nil;
    NSString *runDirectory=originalSession ? nil : [_lease.privateRunDirectory copy];
    OHCFe36AuthTransport *auth=self->_authTransport;
    OHCNearbyWifiTransport *wifi=self->_wifiTransport;
    /* Strong self capture retains session/binding/sink through final callback and
     * typed return. Worker only touches native; common callbacks sync to executor. */
    dispatch_async(_worker,^{ @autoreleasepool {
        OHCScanWorkerContext context={.runtime=(__bridge void *)self,.owner_generation=ownerGeneration
#ifdef OPENHC_RECEIVER_OWNER_SIM_FIXTURE
            ,.readyStopFD=self.testWaitForReadyStop?self->_stop[0]:-1
#endif
        };
        fe35_scan_transport t={&context,commonGeneration,self->_stop[0],ownerNotify};
        fe36_auth_transport a={0}; if(auth) a=[auth binding];
        fe35_wifi_transport w={0};if(wifi) w=[wifi binding];
        fe35_scan_completion completion=originalSession ?
            openhc_btstack_scan_wifi_authenticated_fd(authenticatedBTstackFD,
                originalDeadline,expectedLocalAddress.UTF8String,bridge,&t,auth?&a:NULL,wifi?&w:NULL) : wifi ?
            openhc_btstack_scan_wifi_inbound(runDirectory.fileSystemRepresentation,bridge,&t,&a,&w) : auth ?
            openhc_btstack_scan_auth_inbound(runDirectory.fileSystemRepresentation,bridge,&t,&a) :
            openhc_btstack_scan_inbound(runDirectory.fileSystemRepresentation,bridge,&t);
        dispatch_async(self->_executor,^{
            if([self->_lease respondsToSelector:@selector(workerCompletion:generation:executionExited:)]) {
                [self->_lease workerCompletion:completion generation:ownerGeneration executionExited:YES];
            }
            ohc_owner_completed(&self->_owner,ownerGeneration,completion,true,ownerNow());
            /* Returned in-process worker is independent execution knowledge; it
             * does NOT prove daemon absence or successful restoration. */
            close(self->_stop[0]); close(self->_stop[1]); self->_stop[0]=self->_stop[1]=-1;
            self->_binding=(fe35_scan_binding){0}; self->_session=nil;
            self->_authTransport=nil;
            self->_wifiTransport=nil;
            self->_videoObservation=nil;
            if (self.finished) self.finished(completion,self->_owner.delegated);
        });
    }});
}
- (void)failedLaunch:(int)status {
    fe35_scan_completion c={true,false,status};
    if([_lease respondsToSelector:@selector(workerCompletion:generation:executionExited:)]) {
        [_lease workerCompletion:c generation:_workerGeneration executionExited:YES];
    }
    ohc_owner_completed(&_owner,_workerGeneration,c,true,ownerNow());
    if(_stop[0]>=0)close(_stop[0]);if(_stop[1]>=0)close(_stop[1]);_stop[0]=_stop[1]=-1;
    _binding=(fe35_scan_binding){0};_session=nil;
    [_authTransport cancel];_authTransport=nil;
    [_wifiTransport cancel];_wifiTransport=nil;
    (void)[self closeUnstartedVideo];_videoObservation=nil;
    if(self.finished)self.finished(c,_owner.delegated);
}
- (BOOL)closeUnstartedVideo {
    [self revokeForegroundVideo];
    @try {
        [_speakerSink close];
        if(!_videoSink)return !_speakerSink || _speakerSink.closed;
        [_videoSink close];return _videoSink.closed && (!_speakerSink || _speakerSink.closed);
    }
    @catch(__unused NSException *e) {return NO;}
}
- (void)revokeForegroundVideo {
    if(_videoConsumer) {
        BOOL sameSession=_originalAuthority!=NULL;
#ifdef OHC_DEMO_LOCAL_OWNER
        sameSession=sameSession || _demoSession;
#endif
        uint64_t generation=sameSession ? _originalBinding.video.generation : _workerGeneration;
        @try {[_videoConsumer revokeOwnerGeneration:generation];}
        @catch(__unused NSException *e) { }
    }
}
- (void)publishTouchIfReady {
    if(_touchPublished || !_connection.touch_allowed || !_authPublished || !_networkPublished || !_framePublished ||
       _owner.state!=OHC_RUNNING || _owner.cancelled || _workerGeneration!=_owner.generation)return;
    if(![_wifiTransport touchReadyForGeneration:_commonGeneration deadline:_publicationDeadline now:ownerNow()])return;
    _touchPublished=YES;
    [self publishKind:@"TOUCH_READY" generation:_workerGeneration qr:nil pin:nil];
}
- (void)publishForegroundResult:(uint64_t)generation sequence:(uint64_t)sequence
                         decoded:(uint64_t)decoded enqueued:(uint64_t)enqueued
                        displayed:(uint64_t)displayed terminal:(BOOL)terminal {
    (void)sequence; (void)decoded; (void)displayed;
    if(!_videoConsumer || generation!=_workerGeneration || generation!=_owner.generation ||
       _owner.state!=OHC_RUNNING || _owner.cancelled || !_networkPublished) return;
    if(terminal) { [self revokeForegroundVideo]; return; }
    if(enqueued && !_framePublished) {
        [self pollConnection];
        int64_t now=ownerNow();
        [self consume:[_session tickGeneration:_commonGeneration nowMillis:now]];
        if(_owner.state==OHC_RUNNING && !_owner.cancelled) {
            _framePublished=YES;
            [self publishKind:@"FIRST_FRAME_ENQUEUED" generation:generation qr:nil pin:nil];
        }
    }
}
- (int)notify:(const char *)kind generation:(int64_t)g ownerGeneration:(uint64_t)captured channel:(int)channel now:(int64_t)now {
    (void)now;
    __block int result=1;
    dispatch_sync(_executor,^{
        if (!self->_session || g!=self->_commonGeneration || captured!=self->_workerGeneration ||
            captured!=self->_owner.generation) return;
#ifdef OPENHC_SCAN_OWNER_TEST
        if (self.testNativeCallback) self.testNativeCallback([NSString stringWithUTF8String:kind]);
#endif
        int64_t current=ownerNow(); /* one clock sampled on the serial executor */
        BOOL active=ohc_owner_transport_event(&self->_owner,self->_workerGeneration,kind,current);
        /* Even cancelled sessions receive final STOP/CLEANED and retain sink. */
        const char *forward=active || !strcmp(kind,"CLEANED") ? kind : "STOP";
        result=fe35_scan_notify(&self->_binding,g,forward,channel,current);
        if (!strcmp(kind,"ACCEPTED") && active) {
            [self consume:[self->_session takeAuthHandoffGeneration:g nowMillis:current]];
        }
    }); return result;
}
- (void)consume:(NSArray<OHCBScanReceiverEvent *> *)events {
    if (_workerGeneration!=_owner.generation) return;
    /* The sink runs on _executor after the core call has returned, never from
     * an effect handler. Preflight the whole common batch before forwarding
     * terminal CLEAR/CLOSE: scan expiry need not reach the owner lease deadline.
     * A nonterminal ACCEPTED CLEAR has no CLOSE and does not cancel handoff. */
    int64_t now=ownerNow();
    for (OHCBScanReceiverEvent *e in events) {
#ifdef OPENHC_SCAN_OWNER_PROCESS_TEST
        if(_network && e.generation==_commonGeneration && [e.kind isEqualToString:@"STOPPED"]) {
            const char *reason=[e.reason isEqualToString:@"STOP_REQUESTED"] ? "STOP_REQUESTED" :
                [e.reason isEqualToString:@"DEADLINE_EXPIRED"] ? "DEADLINE_EXPIRED" : "unknown";
            fprintf(stderr,"OWNER_COMMON_STOP generation=%llu now=%lld reason=%s\n",
                (unsigned long long)_workerGeneration,(long long)now,reason);
        }
#endif
        if(e.generation==_commonGeneration)
            ohc_owner_common_event(&_owner,_workerGeneration,e.kind.UTF8String,now);
    }
    for (OHCBScanReceiverEvent *e in events) {
        if(e.generation!=_commonGeneration) continue;
        if([e.kind isEqualToString:@"PAIRING_READY"]) {
            if(!ohc_owner_pairing(&_owner,_workerGeneration)) continue;
            _pairingPIN=[e.pinCode copy];
            [self publishKind:e.kind generation:_workerGeneration qr:e.qrCode pin:e.pinCode];
        }
        /* No native ACCEPTED-only or auth-success fallback; this event can
         * precede handoff (which may fail) and carries neither QR nor PIN. */
        if(ohc_owner_observe_control_connected(&_owner,_workerGeneration,e.kind.UTF8String,
                                               now,_publicationDeadline)) {
            [self publishKind:@"CONTROL_CONNECTED" generation:_workerGeneration qr:nil pin:nil];
        }
        if([e.kind isEqualToString:@"AUTH_HANDOFF"]) {
            /* PIN originates only from common; preserve before CLEAR at ACCEPTED
             * using the common handoff contract, never manufacture a new PIN. */
            if(!ohc_owner_handoff(&_owner,_workerGeneration)) continue;
            if(_authTransport) {
                NSNumber *commonDeadline=_session.deadlineMillis;
                int64_t deadline=commonDeadline ? MIN(_owner.deadline,commonDeadline.longLongValue) : 0;
                if((_wifiTransport && ![_wifiTransport handoffGeneration:_commonGeneration deadline:deadline]) ||
                   ![_authTransport handoff:e now:now deadline:deadline]) {
                    (void)ohc_owner_transport_event(&_owner,_workerGeneration,"STOP",now);
                    continue;
                }
            }
            _handoffCount++;
            [self publishKind:e.kind generation:_workerGeneration qr:nil pin:nil];
        }
        if(self.events) self.events(@[e]);
    }
}
- (void)dealloc {
    /* Unstarted configuration has no transport owner to close its sink. */
    [self revokeForegroundVideo];
    @try {[_videoSink close];[_speakerSink close];} @catch(__unused NSException *e) { }
    if(_timer) dispatch_source_cancel(_timer);
    if(_client>=0) close(_client);
    if(_stop[0]>=0) close(_stop[0]); if(_stop[1]>=0) close(_stop[1]);
    memset(&_input,0,sizeof(_input));
}
@end
