#import "../theos/scan-ui/ReceiverController.h"
#import "../theos/scan-owner/ScanOwnerForeground.h"
#import "../theos/scan-owner/OHCForegroundVideoPipe.h"
#import <QuartzCore/QuartzCore.h>
#include <stdio.h>
#include <math.h>
#include <stdlib.h>
#include <sys/socket.h>
#include <poll.h>
#include <unistd.h>
#include <time.h>
#include <errno.h>
#include <string.h>
#include "../theos/scan-owner/ScanReceiverViewState.h"
#include "../theos/scan-ui/HotspotReadiness.h"
#include "../theos/platform-status-plugin/PlatformStatusCore.h"
#include <net/if.h>
#ifdef OPENHC_MACH_OWNER_FIXTURE
#import "../theos/scan-owner/ScanOwnerForegroundMach.h"
#endif
static unsigned checks;
extern NSData *OHCAppleVideoTestAnnexB(void);
extern NSData *OHCAppleVideoTestPacket(NSData *,uint16_t);
#define R(c) do{++checks;if(!(c)){fprintf(stderr,"RECEIVER_CANDIDATE_UI_FAILED line=%u check=%u\n",(unsigned)__LINE__,checks);exit(2);}}while(0)
static int64_t socketNow(void) {
    struct timespec t={0};R(clock_gettime(CLOCK_MONOTONIC,&t)==0);
    return (int64_t)t.tv_sec*1000+t.tv_nsec/1000000;
}
static void awaitSocket(BOOL (^done)(void)) {
    /* Test watchdog only; no product deadline, retry or admission changes. */
    CFTimeInterval end=CACurrentMediaTime()+2;
    // A successful predicate may consume the last bytes of a frame. Do not
    // call it again after success (recv with a zero-length buffer returns 0).
    BOOL complete=done();
    while(!complete && CACurrentMediaTime()<end) {
        [NSRunLoop.currentRunLoop runUntilDate:[NSDate dateWithTimeIntervalSinceNow:0.002]];
        complete=done();
    }
    R(complete);
}
static void bindPipe(OHCForegroundVideoPipe *pipe, ohc_video_binding binding) {
    NSData *commitment=[NSData dataWithBytes:binding.profile length:32];
    R([pipe bindOwnerGeneration:binding.generation deadline:binding.deadline profileCommitment:commitment]);
}
static void socketSend(int fd,NSData *data) {
    __block NSUInteger sent=0;
    awaitSocket(^BOOL{
        if(sent==data.length)return YES;
        ssize_t n=send(fd,(const uint8_t *)data.bytes+sent,data.length-sent,MSG_DONTWAIT);
        if(n<0){R(errno==EAGAIN || errno==EWOULDBLOCK || errno==EINTR);return NO;}
        R(n>0);sent+=(NSUInteger)n;return sent==data.length;
    });
}
static void socketFrame(int fd,NSString *kind,uint64_t generation,int64_t deadline) {
    NSMutableDictionary *event=[@{@"kind":kind,@"generation":@(generation),@"deadlineMillis":@(deadline)} mutableCopy];
    if([kind isEqualToString:@"PAIRING_READY"]){event[@"qr"]=@"TEST_ONLY_QR";event[@"pin"]=@"123456";}
    NSData *body=[NSJSONSerialization dataWithJSONObject:event options:0 error:NULL];
    R(body && body.length<=4096);
    uint32_t n=(uint32_t)body.length;
    uint8_t prefix[4]={(uint8_t)(n>>24),(uint8_t)(n>>16),(uint8_t)(n>>8),(uint8_t)n};
    socketSend(fd,[NSData dataWithBytes:prefix length:2]);
    NSMutableData *rest=[NSMutableData dataWithBytes:prefix+2 length:2];[rest appendData:body];
    socketSend(fd,rest);
}
static void foregroundSockets(void) {
    for(unsigned scenario=0;scenario<4;scenario++) {
        int fd[2];R(socketpair(AF_UNIX,SOCK_STREAM,0,fd)==0);
        OHCScanOwnerForeground *client=[[OHCScanOwnerForeground alloc] initWithConnectedDescriptor:fd[0]];R(client!=nil);
        const uint64_t generation=700+scenario;
        const int64_t deadline=socketNow()+10000; /* synthetic absolute owner frame */
        __block unsigned started=0,pairing=0,cleared=0,connected=0,handoff=0,authenticated=0,withdrawn=0;
        __block BOOL visible=NO;
        __block ohc_owner_start_fence fence;ohc_owner_fence_init(&fence);ohc_owner_fence_close(&fence);
        client.publication=^(NSString *kind,uint64_t g,NSString *qr,NSString *pin){
            R(NSThread.isMainThread);R(g==generation);
            if([kind isEqualToString:@"STARTED"]){R(!qr && !pin);R(ohc_owner_fence_bind(&fence,g));started++;}
            else if([kind isEqualToString:@"PAIRING_READY"]){R([qr isEqualToString:@"TEST_ONLY_QR"] && [pin isEqualToString:@"123456"]);pairing++;visible=YES;}
            else if([kind isEqualToString:@"CLEAR_PAIRING"]){R(!qr && !pin);cleared++;visible=NO;}
            else if([kind isEqualToString:@"CONTROL_CONNECTED"]){R(!qr && !pin && !visible);connected++;}
            else if([kind isEqualToString:@"AUTH_HANDOFF"]){R(!qr && !pin && connected==1);handoff++;}
            else if([kind isEqualToString:@"FE36_AUTHENTICATED"]){R(!qr && !pin && handoff==1);authenticated++;}
            else if([kind isEqualToString:@"WITHDRAWN"]){R(!qr && !pin);withdrawn++;visible=NO;}
            else R(NO);
        };
        [client start];
        const int peer=fd[1];
        __block NSMutableData *command=[NSMutableData data];
        awaitSocket(^BOOL{
            char bytes[16];ssize_t n=recv(peer,bytes,sizeof(bytes),MSG_DONTWAIT);
            if(n<0)R(errno==EAGAIN || errno==EWOULDBLOCK || errno==EINTR);
            else R(n>0); /* EOF before START completion is a failure. */
            if(n>0)[command appendBytes:bytes length:(NSUInteger)n];
            return command.length>=6;
        });
        R([command isEqualToData:[@"START\n" dataUsingEncoding:NSASCIIStringEncoding]]);
        socketFrame(fd[1],@"STARTED",generation,deadline);
        awaitSocket(^BOOL{return started==1;});R(fence.generation==generation && fence.closed && !visible);
        /* Ordered stale frame precedes valid publication: draining proves rejection. */
        socketFrame(fd[1],@"PAIRING_READY",generation-1,deadline);
        socketFrame(fd[1],@"PAIRING_READY",generation,deadline);
        awaitSocket(^BOOL{return pairing==1;});R(started==1 && visible && !withdrawn && !cleared);
        if(scenario==0){close(fd[1]);fd[1]=-1;} /* real EOF */
        else if(scenario==1)[client stop];
        else if(scenario==2) {
            socketFrame(fd[1],@"PAIRING_READY",generation,deadline-1); /* replay ignored */
            socketFrame(fd[1],@"PAIRING_READY",generation,deadline+1); /* renewal rejected */
        }
        else {
            socketFrame(fd[1],@"CONTROL_CONNECTED",generation,deadline); /* before clear */
            socketFrame(fd[1],@"CLEAR_PAIRING",generation,deadline);
            socketFrame(fd[1],@"CONTROL_CONNECTED",generation-1,deadline);
            socketFrame(fd[1],@"CONTROL_CONNECTED",generation,deadline);
            socketFrame(fd[1],@"CONTROL_CONNECTED",generation,deadline); /* replay */
            socketFrame(fd[1],@"CLEAR_PAIRING",generation,deadline); /* ordered drain marker */
            awaitSocket(^BOOL{return cleared==2;});
            R(connected==1 && !visible && !withdrawn && !handoff && !authenticated);
            socketFrame(fd[1],@"FE36_AUTHENTICATED",generation,deadline); /* before handoff */
            socketFrame(fd[1],@"AUTH_HANDOFF",generation,deadline);
            socketFrame(fd[1],@"FE36_AUTHENTICATED",generation-1,deadline);
            socketFrame(fd[1],@"FE36_AUTHENTICATED",generation,deadline);
            socketFrame(fd[1],@"FE36_AUTHENTICATED",generation,deadline); /* replay */
            socketFrame(fd[1],@"CLEAR_PAIRING",generation,deadline); /* ordered drain marker */
            awaitSocket(^BOOL{return cleared==3;});
            R(handoff==1 && authenticated==1 && !visible && !withdrawn); /* no network event */
            [client stop];
        }
        awaitSocket(^BOOL{return withdrawn!=0;});
        R(connected==(scenario==3 ? 1u : 0u) && authenticated==connected);
        R(!visible && cleared && pairing==1 && started==1 && fence.closed);
        R(!ohc_owner_start_allowed(&fence)); /* local withdrawal is not recovery */
        if(fd[1]>=0) {
            __block NSMutableData *stop=[NSMutableData data];
            awaitSocket(^BOOL{
                char bytes[16];ssize_t n=recv(peer,bytes,sizeof(bytes),MSG_DONTWAIT);
                if(n<0){R(errno==EAGAIN || errno==EWOULDBLOCK || errno==EINTR);return NO;}
                if(!n)return YES;
                [stop appendBytes:bytes length:(NSUInteger)n];R(stop.length<=5);return NO;
            });
            R([stop isEqualToData:[@"STOP\n" dataUsingEncoding:NSASCIIStringEncoding]]);
        }
        client.publication=nil;
        if(fd[1]>=0)close(fd[1]);
    }
    puts("RECEIVER_FOREGROUND_SOCKET_CASES_OK=4");
}
static void productionConnectionDenied(void) {
    __block unsigned completionCount=0;
    [OHCScanOwnerForeground connectProductionWithCompletion:^(OHCScanOwnerForeground *client){
        R(NSThread.isMainThread && !client);completionCount++;
    }];
    dispatch_block_t cancel=[OHCScanOwnerForeground connectProductionWithCompletion:^(__unused OHCScanOwnerForeground *client){R(NO);}];
    R(cancel && !completionCount);
    cancel();cancel();
    __block BOOL drained=NO;
    dispatch_async(dispatch_get_main_queue(),^{drained=YES;});
    awaitSocket(^BOOL{return drained && completionCount;});
    R(completionCount==1);
    puts("RECEIVER_PRODUCTION_CONNECTION_DENIED_OK=1;ASYNC=1;CANCEL_SUPPRESSES_COMPLETION=1");
}
#ifdef OPENHC_RECEIVER_OWNER_SIM_FIXTURE
@interface OHCReceiverController (ReceiverSocketFixture)
- (BOOL)primeOwnerSmokeConnectionSource:(OHCScanOwnerFixtureSource)source;
- (void)setOwnerSmokePairingDisplayed:(void (^)(uint64_t))callback;
@end
#ifdef OPENHC_RECEIVER_PROJECTION_CONSUMER
/* Send controlled locations through the actual UIView responder overrides;
 * no private UITouch construction, injected OS events, or owner credentials. */
@interface OHCProjectionTestPoint : NSObject
@property(nonatomic) CGPoint point;
- (CGPoint)locationInView:(UIView *)view;
@end
@implementation OHCProjectionTestPoint
- (CGPoint)locationInView:(UIView *)view {(void)view;return self.point;}
@end
static void projectionResponderInput(void) {
    UIWindow *window=[[UIWindow alloc] initWithFrame:CGRectMake(0,0,320,220)];
    UIViewController *root=[UIViewController new];window.rootViewController=root;
    [root loadViewIfNeeded];window.hidden=NO;
    OHCProjectionSurface *surface=[[OHCProjectionSurface alloc] initWithFrame:CGRectMake(0,0,300,200)];
    [root.view addSubview:surface];R(surface.window==window && !surface.userInteractionEnabled);
    __block BOOL available=YES;
    __block unsigned revoked=0;
    __block void (^finish)(BOOL)=nil;
    NSMutableArray<NSNumber *> *actions=[NSMutableArray array];
    NSMutableArray<NSValue *> *points=[NSMutableArray array];
    R([surface bindInputWithRect:^CGRect{return CGRectMake(50,0,200,200);}
        ready:^BOOL{return available;}
        submit:^(int32_t action,double x,double y,void (^complete)(BOOL)){
            R(!finish);finish=[complete copy];[actions addObject:@(action)];
            [points addObject:[NSValue valueWithCGPoint:CGPointMake(x,y)]];
        } revoke:^{revoked++;}]);
    R([surface hitTest:CGPointMake(49,100) withEvent:nil]==nil);
    R([surface hitTest:CGPointMake(250,100) withEvent:nil]==nil);
    R([surface hitTest:CGPointMake(100,100) withEvent:nil]==surface);
    OHCProjectionTestPoint *finger=[OHCProjectionTestPoint new];
    NSSet<UITouch *> *gesture=(NSSet *)[NSSet setWithObject:finger];
    finger.point=CGPointMake(49,80);[surface touchesBegan:gesture withEvent:nil];R(!actions.count);
    finger.point=CGPointMake(100,80);[surface touchesBegan:gesture withEvent:nil];
    R([actions isEqual:@[@0]] && CGPointEqualToPoint(points[0].CGPointValue,CGPointMake(.25,.4)));
    finger.point=CGPointMake(120,100);[surface touchesMoved:gesture withEvent:nil];
    finger.point=CGPointMake(150,100);[surface touchesMoved:gesture withEvent:nil];
    finger.point=CGPointMake(200,150);[surface touchesEnded:gesture withEvent:nil];
    R(actions.count==1 && ![surface hitTest:CGPointMake(100,100) withEvent:nil]);
    void (^done)(BOOL)=finish;finish=nil;done(YES);
    awaitSocket(^BOOL{return actions.count==2;});
    R([actions[1] isEqual:@2] && CGPointEqualToPoint(points[1].CGPointValue,CGPointMake(.5,.5)));
    done=finish;finish=nil;done(YES);
    awaitSocket(^BOOL{return actions.count==3;});
    R([actions[2] isEqual:@1] && CGPointEqualToPoint(points[2].CGPointValue,CGPointMake(.75,.75)));
    done=finish;finish=nil;done(YES);
    awaitSocket(^BOOL{return [surface hitTest:CGPointMake(100,100) withEvent:nil]==surface;});
    // A tap also reserves UP while DOWN owns the downstream slot.
    [surface touchesBegan:gesture withEvent:nil];[surface touchesEnded:gesture withEvent:nil];
    R(actions.count==4 && [actions.lastObject isEqual:@0]);
    done=finish;finish=nil;done(YES);
    awaitSocket(^BOOL{return actions.count==5;});R([actions.lastObject isEqual:@1]);
    done=finish;finish=nil;done(YES);
    awaitSocket(^BOOL{return [surface hitTest:CGPointMake(100,100) withEvent:nil]==surface;});
    // One in-flight DOWN plus pending UP: a timed-out/withdrawn grant cannot drain UP.
    [surface touchesBegan:gesture withEvent:nil];[surface touchesEnded:gesture withEvent:nil];
    R(actions.count==6 && [actions.lastObject isEqual:@0]);
    available=NO;done=finish;finish=nil;done(YES);
    awaitSocket(^BOOL{return revoked==1;});R(!surface.userInteractionEnabled && actions.count==6);
    [surface revokeInput];R(revoked==1);
    [surface touchesBegan:gesture withEvent:nil];R(actions.count==6);
    // Cancellation, real submit failure, second finger, and crossing into a bar.
    for(unsigned scenario=0;scenario<4;scenario++) {
        OHCProjectionSurface *other=[[OHCProjectionSurface alloc] initWithFrame:surface.frame];
        [root.view addSubview:other];__block unsigned stops=0,sent=0;
        R([other bindInputWithRect:^CGRect{return CGRectMake(50,0,200,200);} ready:^BOOL{return YES;}
            submit:^(int32_t action,double x,double y,void (^complete)(BOOL)){
                R(action==0 && x==.25 && y==.5 && !finish);sent++;finish=[complete copy];
            } revoke:^{stops++;}]);
        finger.point=CGPointMake(100,100);[other touchesBegan:gesture withEvent:nil];
        R(sent==1 && finish);
        done=finish;finish=nil;
        if(scenario==0)[other touchesCancelled:gesture withEvent:nil];
        else if(scenario==1)done(NO);
        else if(scenario==2)[other touchesBegan:(NSSet *)[NSSet setWithObject:[OHCProjectionTestPoint new]] withEvent:nil];
        else {finger.point=CGPointMake(49,100);[other touchesMoved:gesture withEvent:nil];}
        if(scenario!=1)done(YES); // late success cannot revive a revoked grant
        awaitSocket(^BOOL{return stops==1;});R(sent==1 && !other.userInteractionEnabled);
        [other removeFromSuperview];
    }
    window.hidden=YES;
    puts("RECEIVER_PROJECTION_INPUT_RESPONDER_OK=1;SIMULATOR_CALLBACKS_ONLY=1;NO_INPUT_AUTHORITY=1");
}
static UIView *projectedSurface(UIView *view) {
    if([view.layer isKindOfClass:AVSampleBufferDisplayLayer.class])return view;
    for(UIView *child in view.subviews){UIView *found=projectedSurface(child);if(found)return found;}
    return nil;
}
static void projectionGeometry(OHCReceiverController *c,UIView *surface,CGSize viewport) {
    c.view.frame=(CGRect){CGPointZero,viewport};[c.view setNeedsLayout];[c.view layoutIfNeeded];
    CGRect outer=[surface convertRect:surface.bounds toView:c.view],inner=[c projectedVideoRect];
    CGFloat square=MIN(outer.size.width,outer.size.height); /* actual fixture AU is 32x32 */
    R(square>0 && !CGRectIsNull(inner) && CGRectContainsRect(CGRectInset(outer,-.01,-.01),inner));
    R(fabs(inner.size.width-square)<.01 && fabs(inner.size.height-square)<.01 &&
      fabs(CGRectGetMidX(inner)-CGRectGetMidX(outer))<.01 && fabs(CGRectGetMidY(inner)-CGRectGetMidY(outer))<.01);
    R(!CGRectIntersectsRect(inner,[c.statusLabel convertRect:c.statusLabel.bounds toView:c.view]));
    R(c.qrView.hidden && !c.qrView.image && !surface.userInteractionEnabled);
    if(outer.size.width>outer.size.height+1)R(!CGRectContainsPoint(inner,CGPointMake(CGRectGetMinX(outer)+.1,CGRectGetMidY(outer))));
    if(outer.size.height>outer.size.width+1)R(!CGRectContainsPoint(inner,CGPointMake(CGRectGetMidX(outer),CGRectGetMinY(outer)+.1)));
}
static void projectionNoBytesAndEOF(int peer) {
    awaitSocket(^BOOL{
        uint8_t byte;ssize_t n=recv(peer,&byte,1,MSG_DONTWAIT);
        if(n<0){R(errno==EAGAIN || errno==EWOULDBLOCK || errno==EINTR);return NO;}
        R(n==0);return YES;
    });
}
#ifdef OPENHC_MACH_OWNER_FIXTURE
/* Inert simulator-only issuer. The local port and audited token here only
 * exercise receipt decoding/role custody; no production identity is inferred. */
@interface OHCMachDeliveryFixture : NSObject {
@public
    uint64_t attempt,deadlineNS;
    ohc_video_binding expected;
    ohc_owner_session offered;
    audit_token_t sender;
    unsigned grants;
}
@end
@implementation OHCMachDeliveryFixture
@end
static bool machFixtureIssuer(const audit_token_t *sender,void *context) {
    OHCMachDeliveryFixture *f=(__bridge OHCMachDeliveryFixture *)context;
    return memcmp(sender,&f->sender,sizeof(*sender))==0;
}
static bool machFixtureGate(const audit_token_t *token,mach_port_t reply,uint64_t attempt,uint64_t deadline,void *context) {
    OHCMachDeliveryFixture *f=(__bridge OHCMachDeliveryFixture *)context;
    return MACH_PORT_VALID(reply) && attempt==f->attempt && deadline==f->deadlineNS && machFixtureIssuer(token,context);
}
static bool machFixtureReject(const audit_token_t *token,mach_port_t reply,uint64_t attempt,uint64_t deadline,void *context) {
    (void)token;(void)reply;(void)attempt;(void)deadline;(void)context;return false;
}
static bool machFixtureAdmit(const audit_token_t *token,uint64_t attempt,uint64_t deadline,const uint8_t guard[16],
    const ohc_video_binding *binding,void *context) {
    OHCMachDeliveryFixture *f=(__bridge OHCMachDeliveryFixture *)context;
    uint8_t pin[16]={3};
    return machFixtureIssuer(token,context) && attempt==f->attempt && deadline==f->deadlineNS &&
        !memcmp(guard,pin,sizeof(pin)) && !memcmp(binding,&f->expected,sizeof(*binding));
}
static bool machFixtureGrant(const audit_token_t *token,uint64_t attempt,uint64_t deadline,ohc_owner_session *out,void *context) {
    OHCMachDeliveryFixture *f=(__bridge OHCMachDeliveryFixture *)context;
    if(attempt!=f->attempt || deadline!=f->deadlineNS || !machFixtureIssuer(token,context) || f->grants++)return false;
    *out=f->offered;f->offered=(ohc_owner_session)OHC_OWNER_SESSION_EMPTY;return true;
}
/* The Simulator executable alone links this issuer. Production links the
 * unavailable translation unit, and has no switch for plugging in a source. */
static BOOL provisionFixture;
static OHCOriginalStartOffer delayedFixtureOffer;
static unsigned fixtureRevocations;
dispatch_block_t ohc_foreground_request_original_start(OHCOriginalStartOffer offer) {
    R(NSThread.isMainThread);
    if(!provisionFixture) {
        offer(MACH_PORT_NULL,0,0,0,0,NULL,NULL,nil,OHC_START_ERROR_GENERIC);return ^{};
    }
    R(!delayedFixtureOffer);
    delayedFixtureOffer=[offer copy];
    return ^{R(NSThread.isMainThread);fixtureRevocations++;};
}
static void originalMachDelivery(void) {
    enum { Grant, WrongPin, Cancel, CancelBeforeOffer };
    for(unsigned scenario=Grant;scenario<=CancelBeforeOffer;scenario++) {
        OHCMachDeliveryFixture *f=[OHCMachDeliveryFixture new];
        mach_msg_type_number_t info=TASK_AUDIT_TOKEN_COUNT;
        R(task_info(mach_task_self(),TASK_AUDIT_TOKEN,(task_info_t)&f->sender,&info)==KERN_SUCCESS);
        f->attempt=990+scenario;
        f->deadlineNS=(uint64_t)(socketNow()+5000)*UINT64_C(1000000);
        f->expected=(ohc_video_binding){.generation=880+scenario,.deadline=(int64_t)(f->deadlineNS/UINT64_C(1000000))};
        f->expected.instance[0]=1;f->expected.peer[0]=2;f->expected.profile[0]=3;
        int control[2],media[2];R(!socketpair(AF_UNIX,SOCK_STREAM,0,control));R(!socketpair(AF_UNIX,SOCK_STREAM,0,media));
        f->offered=(ohc_owner_session){.control=control[0],.media=media[0],.guard={3},.video=f->expected};
        if(scenario==WrongPin)f->offered.video.profile[0]++;
        mach_port_t port=MACH_PORT_NULL;
        R(mach_port_allocate(mach_task_self(),MACH_PORT_RIGHT_RECEIVE,&port)==KERN_SUCCESS);
        R(mach_port_insert_right(mach_task_self(),port,port,MACH_MSG_TYPE_MAKE_SEND)==KERN_SUCCESS);
        __block OHCScanOwnerForeground *delivered=nil;
        __block unsigned completed=0;
        provisionFixture=YES;fixtureRevocations=0;
        dispatch_block_t cancel=[OHCScanOwnerForeground connectProductionWithCompletion:^(OHCScanOwnerForeground *client){
            R(NSThread.isMainThread);completed++;delivered=client;
        }];
        provisionFixture=NO;
        R(!completed && delayedFixtureOffer);
        if(scenario==CancelBeforeOffer){cancel();cancel();R(fixtureRevocations==1);}
        OHCOriginalStartOffer offer=delayedFixtureOffer;delayedFixtureOffer=nil;
        offer(port,f->attempt,f->deadlineNS,64,64,machFixtureIssuer,machFixtureAdmit,f,OHC_START_ERROR_NONE);
        if(scenario==CancelBeforeOffer) {
            __block BOOL settled=NO;
            dispatch_async(dispatch_get_main_queue(),^{settled=YES;});
            awaitSocket(^BOOL{return settled;});
            mach_port_type_t type=0;
            R(mach_port_type(mach_task_self(),port,&type)==KERN_SUCCESS && !(type&MACH_PORT_TYPE_SEND));
            R(!f->grants && !completed && !delivered);
            ohc_owner_session_close(&f->offered);
        } else {
            awaitSocket(^BOOL{
                (void)ohc_receipt_receive_with_owner(port,machFixtureReject,machFixtureGate,machFixtureGrant,(__bridge void *)f);
                if(f->grants!=1)return NO;
                /* Reply was encoded in this main-queue turn, so UIKit cannot
                 * settle it before the cancellation below. */
                if(scenario==Cancel)cancel();
                return YES;
            });
            if(scenario!=Cancel) {
                awaitSocket(^BOOL{return completed!=0;});
                R(completed==1 && (delivered!=nil)==(scenario==Grant));
                [delivered discardUnstartedConnection];
            }
        }
        projectionNoBytesAndEOF(control[1]);projectionNoBytesAndEOF(media[1]);
        if(scenario==Cancel || scenario==CancelBeforeOffer)R(!completed && !delivered);
        R(fixtureRevocations==(scenario==Grant?0u:1u));
        R(mach_port_mod_refs(mach_task_self(),port,MACH_PORT_RIGHT_RECEIVE,-1)==KERN_SUCCESS);
        close(control[1]);close(media[1]);
    }
    puts("RECEIVER_ORIGINAL_MACH_DELIVERY_OK=4;INERT_SIMULATOR_ISSUER");
}
#endif
static void originalStartGrantTerminatesBeforePairing(void) {
    enum { Silent, WrongGeneration, WrongDeadline, Count };
    for(unsigned scenario=0;scenario<Count;scenario++) {
        int control[2],media[2];
        R(!socketpair(AF_UNIX,SOCK_STREAM,0,control));R(!socketpair(AF_UNIX,SOCK_STREAM,0,media));
        const int owner=control[1],video=media[1];
        const uint64_t generation=1450+scenario;
        const int64_t deadline=socketNow()+(scenario==Silent?500:10000);
        ohc_video_binding binding={.generation=generation,.deadline=deadline};
        binding.instance[0]=1;binding.peer[0]=2;binding.profile[0]=3;
        OHCScanOwnerForeground *client=[OHCScanOwnerForeground adoptOriginalControlDescriptor:control[0]
            mediaDescriptor:media[0] binding:binding maximumWidth:64 maximumHeight:64];
        R(client);
        __block unsigned withdrawn=0;
        client.publication=^(NSString *kind,uint64_t g,NSString *qr,NSString *pin){
            R(g==0 && !qr && !pin);
            R([kind isEqual:@"CLEAR_PAIRING"] || [kind isEqual:@"WITHDRAWN"]);
            if([kind isEqual:@"WITHDRAWN"])withdrawn++;
        };
        [client start];
        if(scenario!=Silent)socketFrame(owner,@"STARTED",generation+(scenario==WrongGeneration),
            deadline-(scenario==WrongDeadline));
        awaitSocket(^BOOL{return withdrawn==1;});
        if(scenario==Silent)R(socketNow()>=deadline);
        else R(socketNow()<deadline);
        enum { stopSize=sizeof("STOP\n")-1 };
        __block size_t used=0;char stop[stopSize], *bytes=stop;
        awaitSocket(^BOOL{
            ssize_t n=recv(owner,bytes+used,stopSize-used,MSG_DONTWAIT);
            if(n<0){R(errno==EAGAIN || errno==EWOULDBLOCK || errno==EINTR);return NO;}
            R(n>0);used+=(size_t)n;return used==stopSize;
        });
        R(!memcmp(stop,"STOP\n",stopSize)); /* START must never be resent. */
        projectionNoBytesAndEOF(owner);projectionNoBytesAndEOF(video);
        close(owner);close(video);
    }
    puts("RECEIVER_ORIGINAL_START_SILENCE_AND_BAD_PIN_STOP_OK=1");
}
static void receiverControllerProjection(void) {
    for(unsigned scenario=0;scenario<9;scenario++) {
        enum {Stop,Home,ControlEOF,MediaEOF,Expiry,WrongGeneration,WrongDeadline,Late,MissingAuth};
        int control[2],media[2];R(!socketpair(AF_UNIX,SOCK_STREAM,0,control));R(!socketpair(AF_UNIX,SOCK_STREAM,0,media));
        int owner=control[1],video=media[1];const uint64_t generation=1400+scenario;
        int64_t deadline=socketNow()+(scenario==Expiry?2800:10000);
        ohc_video_binding binding={.generation=generation,.deadline=deadline};
        binding.instance[0]=1;binding.peer[0]=2;binding.profile[0]=3;
        if(scenario==WrongGeneration)binding.generation++;
        if(scenario==WrongDeadline)binding.deadline--;
        const BOOL original=scenario==Stop || scenario==Late;
        OHCScanOwnerForeground *client;
        if(original) {
            client=[OHCScanOwnerForeground adoptOriginalControlDescriptor:control[0] mediaDescriptor:media[0]
                binding:binding maximumWidth:64 maximumHeight:64];
            R(client);
        } else {
            client=[[OHCScanOwnerForeground alloc] initWithConnectedDescriptor:control[0]];
            R(client && [client stageTrustedVideoDescriptor:media[0] binding:binding maximumWidth:64 maximumHeight:64]);
        }
        OHCReceiverController *c=[OHCReceiverController new];[c loadViewIfNeeded];
        c.view.frame=CGRectMake(0,0,820,640);
        // Install the window before Start, not between first-frame layout and
        // DOWN/UP; a changing projection rectangle rightly cancels the gesture.
        __attribute__((objc_precise_lifetime)) UIWindow *window=nil;
        if(scenario==Stop) {
            window=[[UIWindow alloc] initWithFrame:c.view.frame];
            window.rootViewController=c;window.hidden=NO;
            [window layoutIfNeeded];
        }
        __block OHCScanOwnerConnectionCompletion deliver=nil;
        R([c primeOwnerSmokeConnectionSource:^dispatch_block_t(OHCScanOwnerConnectionCompletion result){deliver=[result copy];return nil;}]);
        [c.startButton sendActionsForControlEvents:UIControlEventTouchUpInside];R(deliver);
        if(scenario==Late) {
            [c stopReceiver];deliver(client);deliver=nil;
            projectionNoBytesAndEOF(owner);projectionNoBytesAndEOF(video);
            R(!projectedSurface(c.view) && CGRectIsNull([c projectedVideoRect]));
            close(owner);close(video);continue;
        }
        deliver(client);deliver=nil;
        if(!original) {
            __block NSUInteger startLength=0;char command[6];char *bytes=command;
            awaitSocket(^BOOL{
                if(startLength==6)return YES;
                ssize_t n=recv(owner,bytes+startLength,6-startLength,MSG_DONTWAIT);
                if(n<0){R(errno==EAGAIN || errno==EWOULDBLOCK || errno==EINTR);return NO;}
                R(n>0);startLength+=(NSUInteger)n;return startLength==6;
            });
            R(!memcmp(command,"START\n",6));
        }
        if(scenario==Stop) {
            int late[2];R(!socketpair(AF_UNIX,SOCK_STREAM,0,late));
            R(![client stageTrustedVideoDescriptor:late[0] binding:binding maximumWidth:64 maximumHeight:64]);
            projectionNoBytesAndEOF(late[1]);close(late[1]);
        }
        socketFrame(owner,@"STARTED",generation,deadline);
        socketFrame(owner,@"PAIRING_READY",generation,deadline);
        awaitSocket(^BOOL{return !c.qrView.hidden;});R(!projectedSurface(c.view) && CGRectIsNull([c projectedVideoRect]));
        socketFrame(owner,@"CLEAR_PAIRING",generation,deadline);
        socketFrame(owner,@"CONTROL_CONNECTED",generation,deadline);
        socketFrame(owner,@"AUTH_HANDOFF",generation,deadline);
        if(scenario!=MissingAuth) {
            socketFrame(owner,@"FE36_AUTHENTICATED",generation,deadline);
            socketFrame(owner,@"NETWORK_CONNECTED",generation-1,deadline);
            awaitSocket(^BOOL{return [c.statusLabel.text hasPrefix:@"FE36 认证已通过"];});
            R(!projectedSurface(c.view) && CGRectIsNull([c projectedVideoRect]));
        }
        socketFrame(owner,@"NETWORK_CONNECTED",generation,deadline);
        awaitSocket(^BOOL{return [c.statusLabel.text hasPrefix:@"原 lease 下 TCP 已接入"];});
        if(scenario==WrongGeneration || scenario==WrongDeadline || scenario==MissingAuth) {
            projectionNoBytesAndEOF(video);
            R(!projectedSurface(c.view) && CGRectIsNull([c projectedVideoRect]));
            [c stopReceiver];close(owner);close(video);continue;
        }
        UIView *surface=projectedSurface(c.view);R(surface && surface.hidden);
        AVSampleBufferDisplayLayer *layer=(AVSampleBufferDisplayLayer *)surface.layer;
        R(layer.superlayer && [layer.videoGravity isEqualToString:AVLayerVideoGravityResizeAspect]);
        NSData *annex=OHCAppleVideoTestAnnexB();
        NSMutableData *storage=[NSMutableData dataWithLength:annex.length+OHC_VIDEO_CHANNEL_HEADER];
        ohc_video_channel sender;R(ohc_video_channel_init(&sender,&binding,storage.mutableBytes,storage.length,true,socketNow()));
        R(ohc_video_channel_queue(&sender,annex.bytes,annex.length,90000,false,socketNow()));
        size_t count=0;const uint8_t *frame=ohc_video_channel_pending(&sender,&count,socketNow());
        R(frame && count==storage.length);socketSend(video,[NSData dataWithBytes:frame length:count]);
        ohc_video_channel_close(&sender);
        awaitSocket(^BOOL{return !surface.hidden;});
        // The socket gesture uses the window's settled geometry. Other
        // scenarios keep both independent portrait/landscape fit assertions.
        if(scenario!=Stop) {
            projectionGeometry(c,surface,CGSizeMake(820,640));
            projectionGeometry(c,surface,CGSizeMake(425,900));
        }
        for(int bad=0;bad<3;bad++) {
            R(![c bindProjectionInputForClient:bad==0?nil:client generation:generation+(bad==1)
                deadline:deadline+(bad==2) ready:^BOOL{R(NO);return NO;}
                submit:^(int32_t a,double x,double y,void (^complete)(BOOL)){(void)a;(void)x;(void)y;(void)complete;R(NO);}
                revoke:^{R(NO);}]);
        }
        /* The existing ACK is still exactly one record, no touch/visible result. */
        __block size_t ackBytes=0;
        awaitSocket(^BOOL{
            if(ackBytes==OHC_VIDEO_RESULT_FRAME)return YES;
            uint8_t chunk[OHC_VIDEO_RESULT_FRAME];ssize_t n=recv(video,chunk,sizeof(chunk)-ackBytes,MSG_DONTWAIT);
            if(n<0){R(errno==EAGAIN || errno==EWOULDBLOCK || errno==EINTR);return NO;}
            R(n>0);ackBytes+=(size_t)n;return ackBytes==OHC_VIDEO_RESULT_FRAME;
        });
        if(scenario==Stop) {
            [window layoutIfNeeded];
            [c.view layoutIfNeeded];
            socketFrame(owner,@"FIRST_FRAME_ENQUEUED",generation,deadline);
            socketFrame(owner,@"TOUCH_READY",generation,deadline);
            awaitSocket(^BOOL{return surface.userInteractionEnabled;});
            OHCProjectionTestPoint *finger=[OHCProjectionTestPoint new];
            CGRect rect=[c projectedVideoRect];
            finger.point=[surface convertPoint:CGPointMake(CGRectGetMidX(rect),CGRectGetMidY(rect)) fromView:c.view];
            NSSet *gesture=(NSSet *)[NSSet setWithObject:finger];
            R([surface pointInside:finger.point withEvent:nil]);
            [surface touchesBegan:gesture withEvent:nil];
            [surface touchesEnded:gesture withEvent:nil];
            for(unsigned event=0;event<2;event++) {
                enum { touchSize=11 };
                __block size_t count=0; char command[touchSize]; char *bytes=command;
                awaitSocket(^BOOL{
                    ssize_t n=recv(owner,bytes+count,touchSize-count,MSG_DONTWAIT);
                    if(n<0){R(errno==EAGAIN || errno==EWOULDBLOCK || errno==EINTR);return NO;}
                    if(!n)fprintf(stderr,"RECEIVER_PROJECTION_TOUCH_EOF event=%u bytes=%zu status=%s\n",
                        event,count,c.statusLabel.text.UTF8String);
                    R(n>0);count+=(size_t)n;return count==touchSize;
                });
                R(command[0]=='T' && command[1]=='0'+event && command[10]=='\n');
                socketFrame(owner,@"TOUCH_DRAINED",generation,deadline);
            }
            /* Exercise the actual Stop action after the first enqueue. The
             * local UI must withdraw immediately, before any recovery reply. */
            R(c.stopButton.enabled);
            [c.stopButton sendActionsForControlEvents:UIControlEventTouchUpInside];
            R(!surface.superview && !layer.superlayer && CGRectIsNull([c projectedVideoRect]));
            R(!c.stopButton.enabled && !c.startButton.enabled && c.qrView.hidden && !c.qrView.image);
            [c stopReceiver]; /* no second STOP even if called again */
            enum { stopSize=sizeof("STOP\n")-1 };
            __block size_t stopped=0;uint8_t stop[stopSize];uint8_t *stopBytes=stop;
            awaitSocket(^BOOL{
                if(stopped==stopSize)return YES;
                ssize_t n=recv(owner,stopBytes+stopped,stopSize-stopped,MSG_DONTWAIT);
                if(n<0){R(errno==EAGAIN || errno==EWOULDBLOCK || errno==EINTR);return NO;}
                R(n>0);stopped+=(size_t)n;return stopped==stopSize;
            });
            R(!memcmp(stop,"STOP\n",stopSize));
            projectionNoBytesAndEOF(owner);
            window.hidden=YES;
            puts("RECEIVER_PROJECTION_TOUCH_OWNER_SOCKET_STOP_OK=1");
        }
        else if(scenario==Home)[c invalidateForBackground];
        else if(scenario==ControlEOF){close(owner);owner=-1;}
        else if(scenario==MediaEOF) {
            R(shutdown(video,SHUT_WR)==0);
            enum { stopSize=sizeof("STOP\n")-1 };
            char stop[stopSize], *bytes=stop;
            __block size_t used=0;
            awaitSocket(^BOOL{
                ssize_t n=recv(owner,bytes+used,stopSize-used,MSG_DONTWAIT);
                if(n<0){R(errno==EAGAIN || errno==EWOULDBLOCK || errno==EINTR);return NO;}
                R(n>0);used+=(size_t)n;return used==stopSize;
            });
            R(!memcmp(stop,"STOP\n",stopSize));
            projectionNoBytesAndEOF(owner);
            R(!c.stopButton.enabled && !c.startButton.enabled);
            puts("RECEIVER_PROJECTION_MEDIA_EOF_STOPS_OWNER_OK=1");
        }
        else while(socketNow()<deadline)[NSRunLoop.currentRunLoop runUntilDate:[NSDate dateWithTimeIntervalSinceNow:.01]];
        awaitSocket(^BOOL{return !surface.superview;});R(!layer.superlayer && CGRectIsNull([c projectedVideoRect]));
        projectionNoBytesAndEOF(video);R(!c.startButton.enabled);
        [c stopReceiver];if(owner>=0)close(owner);close(video);
    }
    puts("RECEIVER_PROJECTION_CASES_OK=9;SIMULATOR_ONLY=1;VISIBLE_FRAME_NOT_PROVEN=1");
}
#endif
static void receiverControllerDeallocationLateResult(void) {
    __weak OHCReceiverController *weak=nil;
    __block OHCScanOwnerConnectionCompletion deliver=nil;
    __block unsigned requested=0,cancelled=0;
    int fd[2];R(socketpair(AF_UNIX,SOCK_STREAM,0,fd)==0);
    __attribute__((objc_precise_lifetime)) OHCScanOwnerForeground *client=nil;
    @autoreleasepool {
        OHCReceiverController *controller=[OHCReceiverController new];
        weak=controller;[controller loadViewIfNeeded];
        R([controller primeOwnerSmokeConnectionSource:^dispatch_block_t(OHCScanOwnerConnectionCompletion result){
            R(NSThread.isMainThread);requested++;deliver=[result copy];
            return ^{R(NSThread.isMainThread);cancelled++;};
        }]);
        [controller.startButton sendActionsForControlEvents:UIControlEventTouchUpInside];
        R(requested==1 && deliver && controller.stopButton.enabled && !controller.startButton.enabled);
        client=[[OHCScanOwnerForeground alloc] initWithConnectedDescriptor:fd[0]];R(client);
        controller=nil;
    }
    /* Drain UIKit's autoreleased setup objects before asserting dealloc. */
    R(!weak && requested==1 && cancelled==1);
    OHCScanOwnerConnectionCompletion late=deliver;
    dispatch_async(dispatch_get_global_queue(QOS_CLASS_USER_INITIATED,0),^{late(client);});
    deliver=nil;
    const int peer=fd[1];
    awaitSocket(^BOOL{
        char message[16];ssize_t n=recv(peer,message,sizeof(message),MSG_DONTWAIT);
        if(n<0){R(errno==EAGAIN || errno==EWOULDBLOCK || errno==EINTR);return NO;}
        R(n==0); /* Late result after actual dealloc closes without commands. */
        return YES;
    });
    close(peer);
}
static void receiverControllerPendingCancellation(void) {
    for(unsigned scenario=0;scenario<4;scenario++) {
        if(scenario==3) { receiverControllerDeallocationLateResult(); continue; }
        OHCReceiverController *c=[OHCReceiverController new];[c loadViewIfNeeded];
        __block OHCScanOwnerConnectionCompletion deliver=nil;
        __block unsigned requested=0,cancelled=0;
        R([c primeOwnerSmokeConnectionSource:^dispatch_block_t(OHCScanOwnerConnectionCompletion result){
            R(NSThread.isMainThread);requested++;deliver=[result copy];
            /* Deliberately doesn't suppress an already in-flight result. */
            return ^{R(NSThread.isMainThread);cancelled++;};
        }]);
        [c.startButton sendActionsForControlEvents:UIControlEventTouchUpInside];
        [c startReceiver]; /* Duplicate while the single connection is pending. */
        R(requested==1 && deliver && c.stopButton.enabled && !c.startButton.enabled);
        R(c.qrView.hidden && !c.qrView.image && c.pinLabel.hidden && !c.pinLabel.text);
        int fd[2];R(socketpair(AF_UNIX,SOCK_STREAM,0,fd)==0);
        /* Hold the client past EOF; only active discard (not dealloc) passes. */
        __attribute__((objc_precise_lifetime)) OHCScanOwnerForeground *client=
            [[OHCScanOwnerForeground alloc] initWithConnectedDescriptor:fd[0]];
        R(client);
        if(scenario==0) { /* Successful result queued before Stop, not yet adopted. */
            deliver(client);
            [c.stopButton sendActionsForControlEvents:UIControlEventTouchUpInside];
        } else if(scenario==1) {
            OHCReceiverDelegate *delegate=[OHCReceiverDelegate new];delegate.controller=c;
            [delegate applicationWillResignActive:UIApplication.sharedApplication];
            [delegate applicationDidEnterBackground:UIApplication.sharedApplication];
            R(!c.stopButton.enabled && !c.startButton.enabled && !c.refreshHotspotButton.enabled);
            [delegate applicationDidBecomeActive:UIApplication.sharedApplication];
        } else if(scenario==2) { /* Terminal denial revokes the attempt. */
            deliver(nil);
            awaitSocket(^BOOL{return !c.stopButton.enabled;});
            R([c.statusLabel.text containsString:OHCScanOwnerForeground.productionBlockReason]);
        }
        R(cancelled==(scenario==2?0:1));
        NSString *status=c.statusLabel.text;
        if(scenario!=0) {
            OHCScanOwnerConnectionCompletion late=deliver;
            dispatch_async(dispatch_get_global_queue(QOS_CLASS_USER_INITIATED,0),^{late(client);});
        }
        deliver=nil;
        const int peer=fd[1];
        awaitSocket(^BOOL{
            char message[16];ssize_t n=recv(peer,message,sizeof(message),MSG_DONTWAIT);
            if(n<0){R(errno==EAGAIN || errno==EWOULDBLOCK || errno==EINTR);return NO;}
            R(n==0); /* EOF with no START, STOP, BACKGROUND, or other bytes. */
            return YES;
        });
        close(peer);
        R([c.statusLabel.text isEqualToString:status] && !c.startButton.enabled && !c.stopButton.enabled);
        R(c.qrView.hidden && !c.qrView.image && c.pinLabel.hidden && !c.pinLabel.text);
    }
    puts("RECEIVER_CONTROLLER_PENDING_CANCEL_OK=4;LATE_EOF_WITHOUT_COMMANDS=1;SIMULATOR_SOCKET_ONLY=1");
}
static void receiverControllerTermination(void) {
    for(unsigned scenario=0;scenario<3;scenario++) {
        int fd[2];R(socketpair(AF_UNIX,SOCK_STREAM,0,fd)==0);
        OHCReceiverController *c=[OHCReceiverController new];[c loadViewIfNeeded];
        OHCScanOwnerForeground *client=[[OHCScanOwnerForeground alloc] initWithConnectedDescriptor:fd[0]];
        __block OHCScanOwnerConnectionCompletion deliver=nil;
        R(client && [c primeOwnerSmokeConnectionSource:^dispatch_block_t(OHCScanOwnerConnectionCompletion result){
            deliver=[result copy];return nil;
        }]);
        [c.startButton sendActionsForControlEvents:UIControlEventTouchUpInside];
        R(c.stopButton.enabled && !c.startButton.enabled && deliver);
        const int peer=fd[1];
        char early;
        R(recv(peer,&early,1,MSG_DONTWAIT)==-1 && (errno==EAGAIN || errno==EWOULDBLOCK));
        deliver(client);deliver=nil;
        R(c.qrView.hidden && c.pinLabel.hidden);
        enum {startLength=6};
        char command[startLength]; __block size_t received=0;
        char *buffer=command;
        awaitSocket(^BOOL{
            if(received==startLength)return YES;
            ssize_t n=recv(peer,buffer+received,startLength-received,MSG_DONTWAIT);
            if(n<0){R(errno==EAGAIN || errno==EWOULDBLOCK || errno==EINTR);return NO;}
            R(n>0);received+=(size_t)n;return received==startLength;
        });
        R(memcmp(command,"START\n",startLength)==0);
        if(scenario) {
            __block unsigned displays=0;
            [c setOwnerSmokePairingDisplayed:^(uint64_t generation){R(generation==71);displays++;}];
            int64_t deadline=socketNow()+10000;
            socketFrame(peer,@"STARTED",71,deadline);
            socketFrame(peer,@"PAIRING_READY",70,deadline);
            socketFrame(peer,@"PAIRING_READY",71,deadline);
            awaitSocket(^BOOL{return !c.qrView.hidden;});
            R(displays==1 && c.qrView.image && !c.pinLabel.hidden && [c.pinLabel.text isEqualToString:@"123456"]);
        }
        if(scenario==2)[c.stopButton sendActionsForControlEvents:UIControlEventTouchUpInside];
        else close(peer);
        awaitSocket(^BOOL{return !c.stopButton.enabled;});
        R(!c.startButton.enabled && c.qrView.hidden && !c.qrView.image && c.pinLabel.hidden && !c.pinLabel.text);
        if(!scenario)R([c.statusLabel.text containsString:@"FE35 会话未建立"]);
        [c resumeForeground];R(!c.startButton.enabled);
        if(scenario==2) {
            NSMutableData *stop=[NSMutableData data];
            awaitSocket(^BOOL{
                char bytes[16];ssize_t n=recv(peer,bytes,sizeof(bytes),MSG_DONTWAIT);
                if(n<0){R(errno==EAGAIN || errno==EWOULDBLOCK || errno==EINTR);return NO;}
                if(n>0)[stop appendBytes:bytes length:(NSUInteger)n];
                return n==0;
            });
            R([stop isEqualToData:[@"STOP\n" dataUsingEncoding:NSASCIIStringEncoding]]);
            close(peer);
        }
    }
    puts("RECEIVER_CONTROLLER_TERMINATION_OK=3;SIMULATOR_SOCKET_ONLY=1");
}
#endif
static OHCBKotlinByteArray *pipeBytes(NSData *data) {
    OHCBKotlinByteArray *bytes=[OHCBKotlinByteArray arrayWithSize:(int32_t)data.length];
    const uint8_t *p=data.bytes;for(int32_t i=0;i<bytes.size;i++)[bytes setIndex:i value:(int8_t)p[i]];
    return bytes;
}

@interface OHCForegroundCountingSink : OHCAppleVideoSink {
    NSUInteger _acceptedUnits,_acceptedBytes;
    int64_t _acceptedPts;
    BOOL _acceptedGap;
}
@property(nonatomic,readonly) NSUInteger acceptedUnits;
@property(nonatomic,readonly) NSUInteger acceptedBytes;
@property(nonatomic,readonly) int64_t acceptedPts;
@property(nonatomic,readonly) BOOL acceptedGap;
@end
@implementation OHCForegroundCountingSink
- (BOOL)acceptAnnexB:(NSData *)data pts90k:(int64_t)pts discontinuity:(BOOL)gap {
    @synchronized(self) {_acceptedUnits++;_acceptedBytes=data.length;_acceptedPts=pts;_acceptedGap=gap;}
    return data.length>0;
}
- (NSUInteger)acceptedUnits {@synchronized(self) {return _acceptedUnits;}}
- (NSUInteger)acceptedBytes {@synchronized(self) {return _acceptedBytes;}}
- (int64_t)acceptedPts {@synchronized(self) {return _acceptedPts;}}
- (BOOL)acceptedGap {@synchronized(self) {return _acceptedGap;}}
/* Transport-only fake receipt: no decoder or display enqueue is exercised.
 * The reverse-result protocol requires a nonzero enqueued receipt for an
 * accepted AU; decoded/displayed remain zero in this fixture. */
- (uint64_t)enqueuedFrames {return self.acceptedUnits;}
@end

static void foregroundMediaPartialIo(CALayer *parent) {
    /* One framed AU much larger than the deliberately small socket buffer
     * forces real positive short writes; the reader drains via its READ source.
     * This checks transport framing only; the separate tiny AU cases exercise VT. */
    NSMutableData *annex=[NSMutableData dataWithBytes:(uint8_t[]){0,0,0,1,0x65} length:5];
    [annex increaseLengthBy:256*1024-5];memset((uint8_t *)annex.mutableBytes+5,0x55,annex.length-5);
    NSData *wire=OHCAppleVideoTestPacket(annex,120);int fd[2];R(!socketpair(AF_UNIX,SOCK_STREAM,0,fd));
    int small=4096;R(!setsockopt(fd[0],SOL_SOCKET,SO_SNDBUF,&small,sizeof(small)));
    R(!setsockopt(fd[1],SOL_SOCKET,SO_RCVBUF,&small,sizeof(small)));
    ohc_video_binding binding={.generation=980,.deadline=socketNow()+10000};
    binding.instance[0]=1;binding.peer[0]=2;binding.profile[0]=3;
    __block BOOL writerRevoked=NO,readerRevoked=NO,readerTerminal=NO;
    __block unsigned acknowledgements=0;
    OHCVideoPumpAuthorization authorize=^BOOL(uint64_t g,int64_t d){return
        g==binding.generation && d==binding.deadline && socketNow()<binding.deadline;};
    OHCVideoPumpRevocation writerRevoke=^(uint64_t g){dispatch_async(dispatch_get_main_queue(),^{R(g==binding.generation);writerRevoked=YES;});};
    OHCVideoPumpRevocation readerRevoke=^(uint64_t g){dispatch_async(dispatch_get_main_queue(),^{R(g==binding.generation);readerRevoked=YES;});};
    OHCForegroundVideoPipe *writer=[[OHCForegroundVideoPipe alloc] initWithDescriptor:fd[0] binding:binding
        writer:YES sink:nil authorize:authorize revoke:writerRevoke ownerQueue:dispatch_get_main_queue()
        result:^(uint64_t g,uint64_t tx,uint64_t decoded,uint64_t enqueued,BOOL terminal){
            R(g==binding.generation && tx<=1 && !decoded && enqueued<=1);(void)terminal;}];R(writer!=nil);
    bindPipe(writer,binding);
    [writer setOwnerResultHandler:^(uint64_t g,uint64_t sequence,uint64_t decoded,uint64_t enqueued,uint64_t displayed,BOOL terminal){
        dispatch_async(dispatch_get_main_queue(),^{
            R(g==binding.generation && sequence==1 && !decoded && enqueued==1 && !displayed && !terminal);
            R(++acknowledgements==1);
        });
    }];
    OHCBKotlinByteArray *key=[OHCBKotlinByteArray arrayWithSize:16];for(int i=0;i<16;i++)[key setIndex:i value:(int8_t)i];
    OHCBHiSightVideoStream *stream=[[OHCBHiSightVideoStream alloc] initWithSessionKey:key consumer:writer];
    for(int i=0;i<16;i++)[key setIndex:i value:0];
    for(NSUInteger at=0;at<wire.length;at+=32768) {
        NSUInteger n=MIN((NSUInteger)32768,wire.length-at);
        R([stream feedData:pipeBytes([wire subdataWithRange:NSMakeRange(at,n)])]);
    }
    /* One send per WRITE callback can exhaust readiness on a short write
     * without ever issuing another send that returns EAGAIN. Observe the
     * blocked socket and retained frame, rather than requiring that syscall. */
    const int writerFD=fd[0];
    const NSUInteger framedBytes=OHC_VIDEO_CHANNEL_HEADER+annex.length;
    awaitSocket(^BOOL{
        struct pollfd state={.fd=writerFD,.events=POLLOUT};
        int ready=poll(&state,1,0);
        if(ready<0){R(errno==EINTR);return NO;}
        R(!(state.revents&(POLLERR|POLLHUP|POLLNVAL)));
        uint64_t pending=writer.bufferedBytes;
        return !ready && writer.partialOperations>0 && pending>0 && pending<framedBytes;
    });
    R(!writerRevoked && writer.transferredUnits==0 && !acknowledgements);
    int actualSend=0,actualReceive=0;socklen_t optionLength=sizeof(int);
    R(!getsockopt(writerFD,SOL_SOCKET,SO_SNDBUF,&actualSend,&optionLength));optionLength=sizeof(int);
    R(!getsockopt(fd[1],SOL_SOCKET,SO_RCVBUF,&actualReceive,&optionLength));
    fprintf(stderr,"PARTIAL_IO_NO_READER sndbuf=%d rcvbuf=%d pending=%llu partial=%llu wouldBlock=%llu\n",
        actualSend,actualReceive,(unsigned long long)writer.bufferedBytes,
        (unsigned long long)writer.partialOperations,(unsigned long long)writer.wouldBlockOperations);
    AVSampleBufferDisplayLayer *layer=[AVSampleBufferDisplayLayer new];layer.frame=CGRectMake(0,0,32,32);[parent addSublayer:layer];
    OHCForegroundCountingSink *sink=[[OHCForegroundCountingSink alloc] initWithLayer:layer maximumWidth:32 maximumHeight:32];R(sink!=nil);
    OHCForegroundVideoPipe *reader=[[OHCForegroundVideoPipe alloc] initWithDescriptor:fd[1] binding:binding
        writer:NO sink:sink authorize:authorize revoke:readerRevoke ownerQueue:dispatch_get_main_queue()
        result:^(uint64_t g,uint64_t tx,uint64_t decoded,uint64_t enqueued,BOOL terminal){
            R(g==binding.generation && tx<=1 && !decoded && enqueued<=1);readerTerminal=terminal;}];R(reader!=nil);
    bindPipe(reader,binding);
    awaitSocket(^BOOL{return writer.transferredUnits==1 && reader.transferredUnits==1 && sink.acceptedUnits==1 && acknowledgements==1;});
    R(sink.acceptedBytes==annex.length && sink.acceptedPts==90000 && !sink.acceptedGap);
    R(writer.partialOperations>0 && reader.shortReadOperations>0);
    R(writer.bufferedBytes==0 && reader.bufferedBytes==0 && !readerTerminal);
    [writer close];awaitSocket(^BOOL{return readerTerminal && writerRevoked && readerRevoked;});
    R(sink.closed && writer.bufferedBytes==0 && reader.bufferedBytes==0);
    [stream close];[reader close];[layer removeFromSuperlayer];
    puts("RECEIVER_FOREGROUND_PARTIAL_IO_OK=1;SHORT_WRITE=1;WRITE_READY_RESUMED=1;SHORT_READ=1;FRAMING=1;MOCK_RECEIPT_ACK=1;NO_BUFFER_RETAINED=1;DECODE_NOT_CLAIMED=1");
}

static void foregroundMediaDeadlineRevocation(CALayer *parent) {
    int fd[2];R(!socketpair(AF_UNIX,SOCK_STREAM,0,fd));
    ohc_video_binding binding={.generation=981,.deadline=socketNow()+150};
    binding.instance[0]=1;binding.peer[0]=2;binding.profile[0]=3;
    __block BOOL revoked=NO,terminal=NO;
    AVSampleBufferDisplayLayer *layer=[AVSampleBufferDisplayLayer new];layer.frame=CGRectMake(0,0,32,32);[parent addSublayer:layer];
    OHCAppleVideoSink *sink=[[OHCAppleVideoSink alloc] initWithLayer:layer maximumWidth:32 maximumHeight:32];R(sink!=nil);
    OHCForegroundVideoPipe *reader=[[OHCForegroundVideoPipe alloc] initWithDescriptor:fd[1] binding:binding
        writer:NO sink:sink authorize:^BOOL(uint64_t g,int64_t d){return
            g==binding.generation && d==binding.deadline && socketNow()<binding.deadline;}
        revoke:^(uint64_t g){dispatch_async(dispatch_get_main_queue(),^{R(g==binding.generation);revoked=YES;});}
        ownerQueue:dispatch_get_main_queue() result:^(uint64_t g,uint64_t tx,uint64_t decoded,uint64_t enqueued,BOOL done){
            R(g==binding.generation && !tx && !decoded && !enqueued);terminal=done;}];R(reader!=nil);
    bindPipe(reader,binding);
    awaitSocket(^BOOL{return socketNow()>=binding.deadline;});
    uint8_t trigger=0x55;R(send(fd[0],&trigger,1,MSG_DONTWAIT)==1);
    awaitSocket(^BOOL{return terminal && revoked;});
    R(reader.transferredUnits==0 && reader.bufferedBytes==0 && sink.closed && !sink.decodedFrames && !sink.enqueuedFrames);
    close(fd[0]);[reader close];[layer removeFromSuperlayer];
    puts("RECEIVER_FOREGROUND_DEADLINE_REVOKE_OK=1;SAME_GENERATION=1;NO_READ_AFTER_EXPIRY=1;NO_BUFFER_RETAINED=1");
}
static void foregroundMedia(CALayer *parent) {
    NSData *annex=OHCAppleVideoTestAnnexB();
    for(unsigned scenario=0;scenario<2;scenario++) {
        int fd[2];R(!socketpair(AF_UNIX,SOCK_STREAM,0,fd));
        ohc_video_binding binding={.generation=900+scenario,.deadline=socketNow()+10000};
        binding.instance[0]=1;binding.peer[0]=2;binding.profile[0]=3;
        __block BOOL writerAllowed=YES,readerAllowed=YES,writerRevoked=NO,readerRevoked=NO,readerTerminal=NO;
        __block uint64_t writerAckCount=0,writerAckSequence=0,writerAckDecoded=0,writerAckEnqueued=0,writerAckDisplayed=0;
        __block uint64_t writerResultDecoded=0,writerResultEnqueued=0;
        __block uint64_t readerResultDecoded=0,readerResultEnqueued=0;
        __block BOOL writerTerminal=NO;
        OHCVideoPumpAuthorization writerAuth=^BOOL(uint64_t g,int64_t d){__block BOOL ok=NO;
            dispatch_sync(dispatch_get_main_queue(),^{ok=writerAllowed && g==binding.generation && d==binding.deadline && socketNow()<d;});return ok;};
        OHCVideoPumpAuthorization readerAuth=^BOOL(uint64_t g,int64_t d){__block BOOL ok=NO;
            dispatch_sync(dispatch_get_main_queue(),^{ok=readerAllowed && g==binding.generation && d==binding.deadline && socketNow()<d;});return ok;};
        OHCVideoPumpRevocation writerRevoke=^(uint64_t g){dispatch_async(dispatch_get_main_queue(),^{R(g==binding.generation);writerAllowed=NO;writerRevoked=YES;});};
        OHCVideoPumpRevocation readerRevoke=^(uint64_t g){dispatch_async(dispatch_get_main_queue(),^{R(g==binding.generation);readerAllowed=NO;readerRevoked=YES;});};
        OHCVideoPumpResult writerUpdate=^(uint64_t g,uint64_t transferred,uint64_t decoded,uint64_t enqueued,BOOL terminal){
            R(g==binding.generation);
            if(scenario) R(transferred<=1 && !decoded && !enqueued);
            else R(transferred<=2 && transferred>=decoded && decoded==enqueued && decoded<=2 && decoded>=writerResultDecoded);
            writerResultDecoded=decoded;writerResultEnqueued=enqueued;writerTerminal=terminal;};
        OHCVideoPumpResult readerUpdate=^(uint64_t g,uint64_t transferred,uint64_t decoded,uint64_t enqueued,BOOL terminal){
            R(g==binding.generation && transferred<=2);readerResultDecoded=decoded;readerResultEnqueued=enqueued;readerTerminal=terminal;};
        OHCForegroundVideoPipe *writer=[[OHCForegroundVideoPipe alloc] initWithDescriptor:fd[0] binding:binding
            writer:YES sink:nil authorize:writerAuth revoke:writerRevoke ownerQueue:dispatch_get_main_queue() result:writerUpdate];R(writer!=nil);
        bindPipe(writer,binding);
        AVSampleBufferDisplayLayer *layer=[AVSampleBufferDisplayLayer new];layer.frame=CGRectMake(0,0,32,32);[parent addSublayer:layer];
        OHCAppleVideoSink *sink=[[OHCAppleVideoSink alloc] initWithLayer:layer maximumWidth:32 maximumHeight:32];R(sink!=nil);
        if(scenario)binding.peer[31]^=1; /* wrong original-peer commitment */
        OHCForegroundVideoPipe *reader=[[OHCForegroundVideoPipe alloc] initWithDescriptor:fd[1] binding:binding
            writer:NO sink:sink authorize:readerAuth revoke:readerRevoke ownerQueue:dispatch_get_main_queue() result:readerUpdate];R(reader!=nil);
        bindPipe(reader,binding);
        OHCBKotlinByteArray *key=[OHCBKotlinByteArray arrayWithSize:16];for(int i=0;i<16;i++)[key setIndex:i value:(int8_t)i];
        OHCBHiSightVideoStream *stream=[[OHCBHiSightVideoStream alloc] initWithSessionKey:key consumer:writer];
        for(int i=0;i<16;i++)[key setIndex:i value:0];
        NSData *nextWire=scenario?nil:OHCAppleVideoTestPacket(annex,101);
        __weak OHCBHiSightVideoStream *weakStream=stream;
        __weak OHCForegroundVideoPipe *weakWriter=writer;
        [writer setOwnerResultHandler:^(uint64_t g,uint64_t sequence,uint64_t decoded,uint64_t enqueued,uint64_t displayed,BOOL terminal){
            dispatch_sync(dispatch_get_main_queue(),^{
                R(!scenario && g==binding.generation && sequence==writerAckCount+1 && decoded==enqueued && decoded==sequence);
                R(displayed==0 && !terminal);writerAckSequence=sequence;writerAckDecoded=decoded;
                writerAckEnqueued=enqueued;writerAckDisplayed=displayed;++writerAckCount;
                if(sequence==1) {
                    R(!readerTerminal && reader.transferredUnits==1 && weakWriter.transferredUnits==1);
                    R(sink.decodedFrames==1 && sink.enqueuedFrames==1); /* NOT visible-frame evidence */
                    R(writerAckSequence==1 && writerAckDecoded==1 && writerAckEnqueued==1 && writerAckDisplayed==0);
                    /* Submit before returning to the writer pump. Previously
                     * the first AU's slot stayed occupied until that return. */
                    OHCBHiSightVideoStream *nextStream=weakStream;
                    const uint8_t *nextBytes=nextWire.bytes;
                    R(nextStream && nextWire.length);
                    for(NSUInteger at=0;at<nextWire.length;at++)R([nextStream feedData:pipeBytes([NSData dataWithBytes:nextBytes+at length:1])]);
                }
            });
        }];
        NSData *wire=OHCAppleVideoTestPacket(annex,100);
        const uint8_t *p=wire.bytes;
        /* Encrypted fixture enters existing depacketizer; only compressed AUs
         * cross the actual private socket. No key or raw image crosses it. */
        for(NSUInteger at=0;at<wire.length;at++)R([stream feedData:pipeBytes([NSData dataWithBytes:p+at length:1])]);
        awaitSocket(^BOOL{return scenario?readerTerminal:sink.enqueuedFrames==2 && writerAckCount==2;});
        if(!scenario) {
            R(reader.transferredUnits==2 && writer.transferredUnits==2);
            R(writerAckSequence==2 && writerAckDecoded==2 && writerAckEnqueued==2 && writerAckDisplayed==0);
            [writer close];
            awaitSocket(^BOOL{return readerTerminal && writerRevoked && readerRevoked && writerTerminal;});
            R(writerResultDecoded==2 && writerResultEnqueued==2 && sink.closed);
        } else {
            R(readerTerminal && readerRevoked && sink.closed && sink.decodedFrames==0 && reader.transferredUnits==0);
            R(writerAckCount==0 && writerResultDecoded==0 && writerResultEnqueued==0);
        }
        R(readerResultDecoded==sink.decodedFrames && readerResultEnqueued==sink.enqueuedFrames);
        [stream close];[writer close];[reader close];[layer removeFromSuperlayer];
    }
    puts("RECEIVER_FOREGROUND_PRIVATE_AU_CASES_OK=2;EXPECTED_DECODE_ENQUEUE=1;VISIBLE_FRAME_NOT_PROVEN");
}
static void foregroundOneSlotBackpressure(void) {
    int fd[2];R(!socketpair(AF_UNIX,SOCK_STREAM,0,fd));int flags=fcntl(fd[0],F_GETFL);R(flags>=0 && !fcntl(fd[0],F_SETFL,flags|O_NONBLOCK));
    int small=1024;R(!setsockopt(fd[0],SOL_SOCKET,SO_SNDBUF,&small,sizeof(small)));
    static uint8_t filler[65536];memset(filler,0x5a,sizeof(filler));size_t filled=0;BOOL blocked=NO;
    while(filled<4*1024*1024) {ssize_t n=send(fd[0],filler,sizeof(filler),0);
        if(n<0){R(errno==EAGAIN || errno==EWOULDBLOCK);blocked=YES;break;}R(n>0);filled+=(size_t)n;}
    R(blocked && filled>0);
    ohc_video_binding binding={.generation=955,.deadline=socketNow()+10000};
    binding.instance[0]=1;binding.peer[0]=2;binding.profile[0]=3;
    __block BOOL revoked=NO,terminal=NO;
    OHCForegroundVideoPipe *writer=[[OHCForegroundVideoPipe alloc] initWithDescriptor:fd[0] binding:binding
        writer:YES sink:nil authorize:^BOOL(uint64_t g,int64_t d){return g==binding.generation && d==binding.deadline && socketNow()<d;}
        revoke:^(uint64_t g){dispatch_async(dispatch_get_main_queue(),^{R(g==binding.generation);revoked=YES;});}
        ownerQueue:dispatch_get_main_queue() result:^(uint64_t g,uint64_t tx,uint64_t decoded,uint64_t enqueued,BOOL done){
            R(g==binding.generation && !tx && !decoded && !enqueued);terminal=done;}];
    R(writer!=nil);
    bindPipe(writer,binding);
    NSData *annex=OHCAppleVideoTestAnnexB();OHCBKotlinByteArray *key=[OHCBKotlinByteArray arrayWithSize:16];
    OHCBHiSightVideoStream *stream=[[OHCBHiSightVideoStream alloc] initWithSessionKey:key consumer:writer];
    NSData *one=OHCAppleVideoTestPacket(annex,110),*two=OHCAppleVideoTestPacket(annex,111);
    R([stream feedData:pipeBytes(one)]);R(![stream feedData:pipeBytes(two)]);
    awaitSocket(^BOOL{return terminal && revoked && writer.bufferedBytes==0;});[stream close];R(writer.bufferedBytes==0);
    const int peerFD=fd[1];
    R(!fcntl(peerFD,F_SETFL,fcntl(peerFD,F_GETFL)|O_NONBLOCK));__block size_t drained=0;__block BOOL eof=NO;
    awaitSocket(^BOOL{uint8_t bytes[65536];ssize_t n=recv(peerFD,bytes,sizeof(bytes),0);
        if(n==0){eof=YES;return YES;}
        if(n<0){R(errno==EAGAIN || errno==EWOULDBLOCK || errno==EINTR);return NO;}
        R(n>0 && drained+(size_t)n<=filled);for(ssize_t i=0;i<n;i++)R(bytes[i]==0x5a);drained+=(size_t)n;return NO;});
    R(eof && drained==filled);close(peerFD);[writer close];
    puts("RECEIVER_FOREGROUND_PUMP_BACKPRESSURE_OK=1;ONE_SLOT_REJECTED=1;EOF=1;NO_BUFFER_RETAINED=1");
}
static void hotspotReadiness(void) {
    struct ifaddrs down={0}, other={0}, up={0};
    other.ifa_name="bridge1000";other.ifa_flags=IFF_UP;
    down.ifa_name="bridge100";down.ifa_flags=0;
    up.ifa_name="bridge100";up.ifa_flags=IFF_UP;
    R(ohc_platform_bridge_state_from_ifaddrs(NULL)==OHC_PLATFORM_BRIDGE_ABSENT);
    R(ohc_platform_bridge_state_from_ifaddrs(&other)==OHC_PLATFORM_BRIDGE_ABSENT);
    R(ohc_platform_bridge_state_from_ifaddrs(&down)==OHC_PLATFORM_BRIDGE_DOWN);
    down.ifa_next=&other;
    R(ohc_platform_bridge_state_from_ifaddrs(&down)==OHC_PLATFORM_BRIDGE_DOWN);
    other.ifa_next=&up;
    R(ohc_platform_bridge_state_from_ifaddrs(&down)==OHC_PLATFORM_BRIDGE_UP);
    ohc_platform_status_snapshot snapshot={0};
    memset(&snapshot,0xff,sizeof(snapshot));
    R(ohc_platform_status_read_from_path("/openhc-definitely-missing-plugin.dylib",&snapshot)==OHC_PLATFORM_PLUGIN_MISSING);
    R(snapshot.abi_version==0 && snapshot.bridge100_state==OHC_PLATFORM_BRIDGE_UNKNOWN);
    /* Info.plist exists but is not a library: an installed-but-unloadable path
     * must not be reported as absent, nor preserve an old successful result. */
    NSString *unloadable=[[NSBundle mainBundle].bundlePath stringByAppendingPathComponent:@"Info.plist"];
    memset(&snapshot,0xff,sizeof(snapshot));
    R(ohc_platform_status_read_from_path(unloadable.fileSystemRepresentation,&snapshot)==OHC_PLATFORM_PLUGIN_LOAD_FAILED);
    R(snapshot.abi_version==0 && snapshot.bridge100_state==OHC_PLATFORM_BRIDGE_UNKNOWN);
    NSString *plugin=[[NSBundle mainBundle] pathForResource:@"libopenhcplatformstatus" ofType:@"dylib" inDirectory:@"Frameworks"];
    R(plugin.length>0);
    R(ohc_platform_status_read_from_path(plugin.fileSystemRepresentation,&snapshot)==OHC_PLATFORM_PLUGIN_LOADED);
    R(snapshot.hotspot_availability==OHC_PLATFORM_VALUE_UNKNOWN);
    R(snapshot.device_capability==OHC_PLATFORM_VALUE_UNKNOWN);
    R(snapshot.phone_connectability==OHC_PLATFORM_VALUE_UNKNOWN);
    R(snapshot.bridge100_state>=OHC_PLATFORM_BRIDGE_UNKNOWN && snapshot.bridge100_state<=OHC_PLATFORM_BRIDGE_UP);
    puts("OPENHC_PLATFORM_PLUGIN_LINK_OK=1;MISSING_EXPLICIT=1;DEVICE_CAPABILITY_UNKNOWN=1;PHONE_REACHABILITY_UNKNOWN=1");
}
void OHCCheckReceiverCandidateUI(void) {
    R(NSThread.isMainThread);
    hotspotReadiness();
    productionConnectionDenied();
    OHCReceiverController *c=[OHCReceiverController new];[c loadViewIfNeeded];
    R(c.qrView.hidden && !c.qrView.image && !c.pinLabel.text);
    [c refreshHotspotReadiness];
    R([c.hotspotStatusLabel.text containsString:@"bridge100"] && [c.hotspotStatusLabel.text containsString:@"device capability: UNKNOWN"] && [c.hotspotStatusLabel.text containsString:@"phone reachability: UNKNOWN"]);
    [c refreshHotspotReadinessForTestingAtPluginPath:@"/openhc-definitely-missing-plugin.dylib"];
    R([c.hotspotStatusLabel.text containsString:@"plugin missing"] && [c.hotspotStatusLabel.text containsString:@"Hotspot: UNKNOWN"]);
    [c refreshHotspotReadinessForTestingAtPluginPath:[[NSBundle mainBundle].bundlePath stringByAppendingPathComponent:@"Info.plist"]];
    R([c.hotspotStatusLabel.text containsString:@"plugin could not be loaded"]);
    R(c.refreshHotspotButton.enabled && !c.startButton.enabled);
    [c.refreshHotspotButton sendActionsForControlEvents:UIControlEventTouchUpInside];
    R(![c.hotspotStatusLabel.text containsString:@"plugin"] && [c.hotspotStatusLabel.text containsString:@"phone reachability: UNKNOWN"]);
    R(!c.startButton.enabled && c.qrView.hidden);
#ifdef OPENHC_RECEIVER_PROJECTION_CONSUMER
    R(CGRectIsNull([c projectedVideoRect]));
#endif
    [c startReceiver];
    R([c.statusLabel.text containsString:@"TRUSTED_LAUNCH_FD_CALLER_RECOVERY_UNVERIFIED"]);
    R(!c.startButton.enabled && !c.stopButton.enabled);
    R(c.qrView.hidden && !c.qrView.image && !c.pinLabel.text);
    [c stopReceiver];[c stopReceiver];R(!c.stopButton.enabled && c.qrView.hidden && !c.startButton.enabled);
    [c invalidateForBackground];[c startReceiver];R(!c.startButton.enabled && !c.refreshHotspotButton.enabled && c.qrView.hidden);
    [c resumeForeground];[c startReceiver];R(!c.startButton.enabled && !c.stopButton.enabled && c.refreshHotspotButton.enabled && c.qrView.hidden);
    printf("RECEIVER_CANDIDATE_UI_DENY_ASSERTIONS_OK=%u\n",checks);
    foregroundSockets();
#ifdef OPENHC_RECEIVER_OWNER_SIM_FIXTURE
    receiverControllerPendingCancellation();
    receiverControllerTermination();
#ifdef OPENHC_RECEIVER_PROJECTION_CONSUMER
#ifdef OPENHC_MACH_OWNER_FIXTURE
    originalMachDelivery();
#endif
    originalStartGrantTerminatesBeforePairing();
    receiverControllerProjection();
    projectionResponderInput();
#endif
#endif
    foregroundMedia(c.view.layer);
    foregroundMediaPartialIo(c.view.layer);
    foregroundMediaDeadlineRevocation(c.view.layer);
    foregroundOneSlotBackpressure();
    printf("RECEIVER_FOREGROUND_SOCKET_ASSERTIONS_OK=%u\n",checks);
}
