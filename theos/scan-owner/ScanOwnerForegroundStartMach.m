#import "ScanOwnerForegroundMach.h"
#include "ScanPrivateStackPeerIdentity.h"
#include "../mach-receipt-candidate/StartIngressMach.h"
#include "../mach-receipt-candidate/Rendezvous.h"
#include <os/log.h>
#include <stdatomic.h>
#include <string.h>

/* The audited first reply pins the exact launcher process and the final
 * transaction. The second Owner grant cannot substitute another launcher,
 * deadline, Guard, or media binding, even with a matching image CDHash. */
@interface OHCStartMachPin : NSObject {
@public
    audit_token_t launcher;
    uint8_t hash[OHC_START_CDHASH_SIZE],guard[16];
    uint64_t attempt,deadlineNS;
    ohc_video_binding video;
}
@end
@implementation OHCStartMachPin
@end

static bool startMachLauncher(const audit_token_t *token,void *context) {
    OHCStartMachPin *p=(__bridge OHCStartMachPin *)context;
    ohc_private_stack_peer_identity live={0};
    return token && p && !memcmp(token->val,p->launcher.val,sizeof(p->launcher.val)) &&
        ohc_private_stack_identity_from_token(token->val,&live) && !memcmp(live.code_hash,p->hash,sizeof(p->hash));
}
static bool startMachBound(const audit_token_t *token,uint64_t attempt,uint64_t deadlineNS,
    const uint8_t guard[16],const ohc_video_binding *video,void *context) {
    OHCStartMachPin *p=(__bridge OHCStartMachPin *)context;
    return startMachLauncher(token,context) && guard && video && attempt==p->attempt && deadlineNS==p->deadlineNS &&
        !memcmp(guard,p->guard,sizeof(p->guard)) && video->generation==p->video.generation &&
        video->deadline==p->video.deadline && !memcmp(video->instance,p->video.instance,sizeof(p->video.instance)) &&
        !memcmp(video->peer,p->video.peer,sizeof(p->video.peer)) && !memcmp(video->profile,p->video.profile,sizeof(p->video.profile));
}

@interface OHCStartMachSource : NSObject {
    dispatch_queue_t _io;
    dispatch_source_t _poll;
    OHCOriginalStartOffer _delivery;
    ohc_start_trust_policy _policy;
    ohc_start_pending _request;
    ohc_start_offer _offered;
    atomic_bool _cancelled;
}
- (instancetype)initWithOffer:(OHCOriginalStartOffer)offer;
- (void)begin;
- (void)cancel;
@end

@implementation OHCStartMachSource
- (instancetype)initWithOffer:(OHCOriginalStartOffer)offer {
    if((self=[super init])) {
        _delivery=[offer copy];
        _io=dispatch_queue_create("org.openhc.scan-start.ingress",DISPATCH_QUEUE_SERIAL);
        atomic_init(&_cancelled,false);
    }
    return self;
}
- (void)dealloc {
    ohc_start_mach_abandon(&_request);
    ohc_start_offer_close(&_offered);
}
- (void)finish:(BOOL)accepted failure:(ohc_start_error)failure {
    ohc_start_mach_abandon(&_request);
    if(_poll){dispatch_source_cancel(_poll);_poll=nil;}
    OHCOriginalStartOffer delivery=_delivery;
    _delivery=nil;
    if(!delivery || atomic_load(&_cancelled))return;
    if(!accepted){delivery(MACH_PORT_NULL,0,0,0,0,NULL,NULL,nil,failure);return;}
    OHCStartMachPin *context=[OHCStartMachPin new];
    context->launcher=_offered.launcher;context->attempt=_offered.attempt;
    context->deadlineNS=_offered.deadline_ns;context->video=_offered.video;
    memcpy(context->hash,_policy.hash[OHC_START_LAUNCHER],sizeof(context->hash));
    memcpy(context->guard,_offered.guard,sizeof(context->guard));
    const mach_port_t grant=_offered.grant;_offered.grant=MACH_PORT_NULL;
    delivery(grant,_offered.attempt,_offered.deadline_ns,(int)_offered.width,(int)_offered.height,
        startMachLauncher,startMachBound,context,OHC_START_ERROR_NONE);
}
- (void)begin {
    dispatch_async(_io,^{
        mach_port_t service=MACH_PORT_NULL;
        ohc_private_stack_peer_identity app={0};
        if(atomic_load(&self->_cancelled)){[self finish:NO failure:OHC_START_ERROR_GENERIC];return;}
        const ohc_start_policy_load_result policy=ohc_start_trust_policy_load_checked(&self->_policy);
        if(policy!=OHC_START_POLICY_LOADED) {
            if(policy==OHC_START_POLICY_MISSING)
                os_log_error(OS_LOG_DEFAULT,"OPENHC_START_POLICY_MISSING");
            else if(policy==OHC_START_POLICY_UNREADABLE)
                os_log_error(OS_LOG_DEFAULT,"OPENHC_START_POLICY_UNREADABLE");
            else os_log_error(OS_LOG_DEFAULT,"OPENHC_START_POLICY_INVALID");
            [self finish:NO failure:policy==OHC_START_POLICY_MISSING ?
                OHC_START_ERROR_POLICY_MISSING : OHC_START_ERROR_GENERIC];return;
        }
        if(!ohc_start_trust_policy_has_receiver_config(&self->_policy)) {
            os_log_error(OS_LOG_DEFAULT,"OPENHC_START_RECEIVER_CONFIG_NOT_AUTHORIZED");
            [self finish:NO failure:OHC_START_ERROR_CONFIGURATION_REJECTED];return;
        }
        if(!self->_policy.has_media_parameters) {
            os_log_error(OS_LOG_DEFAULT,"OPENHC_START_SIGNED_PRESENTATION_MISSING");
            [self finish:NO failure:OHC_START_ERROR_CONFIGURATION_REJECTED];return;
        }
        if(!ohc_private_stack_identity_self(&app) ||
           memcmp(app.code_hash,self->_policy.hash[OHC_START_UI],sizeof(app.code_hash))) {
            os_log_error(OS_LOG_DEFAULT,"OPENHC_START_APP_IDENTITY_MISMATCH");
            [self finish:NO failure:OHC_START_ERROR_GENERIC];return;
        }
        if(bootstrap_look_up(bootstrap_port,OHC_START_SERVICE,&service)!=KERN_SUCCESS) {
            os_log_error(OS_LOG_DEFAULT,"OPENHC_START_LAUNCHER_LOOKUP_FAILED");
            [self finish:NO failure:OHC_START_ERROR_GENERIC];return;
        }
        const BOOL sent=!atomic_load(&self->_cancelled) && ohc_start_mach_begin(service,&self->_request);
        if(MACH_PORT_VALID(service))mach_port_deallocate(mach_task_self(),service);
        if(!sent){[self finish:NO failure:OHC_START_ERROR_GENERIC];return;}
        self->_poll=dispatch_source_create(DISPATCH_SOURCE_TYPE_TIMER,0,0,self->_io);
        if(!self->_poll){[self finish:NO failure:OHC_START_ERROR_GENERIC];return;}
        dispatch_source_set_timer(self->_poll,DISPATCH_TIME_NOW,10*NSEC_PER_MSEC,1*NSEC_PER_MSEC);
        dispatch_source_set_event_handler(self->_poll,^{
            if(atomic_load(&self->_cancelled)){[self finish:NO failure:OHC_START_ERROR_GENERIC];return;}
            ohc_start_error failure=OHC_START_ERROR_GENERIC;
            const ohc_start_result state=ohc_start_mach_poll(&self->_request,&self->_policy,&self->_offered,&failure);
            if(state!=OHC_START_WAIT)[self finish:state==OHC_START_ACCEPTED failure:failure];
        });
        dispatch_resume(self->_poll);
    });
}
- (void)cancel {
    if(atomic_exchange(&_cancelled,true))return;
    dispatch_async(_io,^{
        (void)ohc_start_mach_cancel(&self->_offered);
        ohc_start_offer_close(&self->_offered);
        [self finish:NO failure:OHC_START_ERROR_GENERIC];
    });
}
@end

dispatch_block_t ohc_foreground_request_original_start(OHCOriginalStartOffer offer) {
    NSCAssert(NSThread.isMainThread,@"Start source called on main");
    OHCStartMachSource *source=[[OHCStartMachSource alloc] initWithOffer:offer];
    [source begin];
    return ^{[source cancel];};
}
