#import "ScanOwnerForegroundMach.h"
#include <stdatomic.h>
#include <time.h>

/* The transport and its reply receive right are exclusively owned by _io;
 * settlement (including foreground FD adoption) belongs to main. Cancellation
 * is marked before queueing cleanup, so a queued grant cannot reach UIKit. */
@interface OHCOriginalMachTurn : NSObject {
@public
    mach_port_t service;
    uint64_t attempt,deadlineNS;
    int width,height;
    ohc_receipt_peer_policy issuer;
    ohc_owner_admission admission;
    id context;
    OHCScanOwnerConnectionCompletion completion;
@private
    dispatch_queue_t _io;
    dispatch_source_t _poll;
    ohc_owner_attempt _request;
    atomic_bool _cancelled;
}
- (void)begin;
- (void)cancel;
@end

@implementation OHCOriginalMachTurn
- (instancetype)init {
    if((self=[super init])) {
        atomic_init(&_cancelled,false);
        _io=dispatch_queue_create("org.openhc.scan-owner.mach",DISPATCH_QUEUE_SERIAL);
    }
    return self;
}
- (void)closeRequest {
    ohc_owner_cancel(&_request);
    if(_poll){dispatch_source_cancel(_poll);_poll=nil;}
    if(MACH_PORT_VALID(service))mach_port_deallocate(mach_task_self(),service);
    service=MACH_PORT_NULL;
    context=nil;
}
- (void)complete:(ohc_owner_session)session {
    [self closeRequest];
    if(atomic_load(&_cancelled)){ohc_owner_session_close(&session);return;}
    dispatch_async(dispatch_get_main_queue(),^{
        ohc_owner_session owned=session;
        OHCScanOwnerConnectionCompletion deliver=self->completion;self->completion=nil;
        if(!deliver){ohc_owner_session_close(&owned);return;}
        OHCScanOwnerForeground *client=nil;
        /* Recheck the exact ns cutoff on main; time queued for UIKit is not
         * a renewal. Adoption also checks the bound floor-ms media cutoff. */
        struct timespec now;
        uint64_t limit=self->deadlineNS;
        if(owned.control>=0 && owned.media>=0 && !clock_gettime(CLOCK_MONOTONIC,&now) && now.tv_sec>=0 &&
           ((uint64_t)now.tv_sec<limit/UINT64_C(1000000000) ||
            ((uint64_t)now.tv_sec==limit/UINT64_C(1000000000) &&
             (uint64_t)now.tv_nsec<limit%UINT64_C(1000000000)))) {
            client=[OHCScanOwnerForeground adoptOriginalControlDescriptor:owned.control mediaDescriptor:owned.media
                binding:owned.video maximumWidth:self->width maximumHeight:self->height];
            owned.control=owned.media=-1;
        }
        ohc_owner_session_close(&owned);
        deliver(client);
    });
}
- (void)begin {
    dispatch_async(_io,^{
        OHCOriginalMachTurn *turn=self;
        if(atomic_load(&turn->_cancelled) || turn->width<=0 || turn->width>4096 ||
           turn->height<=0 || turn->height>4096 || !turn->context ||
           !ohc_owner_begin(&turn->_request,turn->service,turn->attempt,turn->deadlineNS,true,
                turn->issuer,turn->admission,(__bridge void *)turn->context)) {
            [turn complete:(ohc_owner_session)OHC_OWNER_SESSION_EMPTY];
            return;
        }
        /* Once the request has been sent only the reply capability is needed. */
        mach_port_deallocate(mach_task_self(),turn->service);turn->service=MACH_PORT_NULL;
        turn->_poll=dispatch_source_create(DISPATCH_SOURCE_TYPE_TIMER,0,0,turn->_io);
        if(!turn->_poll){[turn complete:(ohc_owner_session)OHC_OWNER_SESSION_EMPTY];return;}
        dispatch_source_set_timer(turn->_poll,DISPATCH_TIME_NOW,10*NSEC_PER_MSEC,1*NSEC_PER_MSEC);
        dispatch_source_set_event_handler(turn->_poll,^{
            if(atomic_load(&turn->_cancelled)){[turn closeRequest];return;}
            ohc_owner_session session=OHC_OWNER_SESSION_EMPTY;
            const ohc_owner_result result=ohc_owner_poll(&turn->_request,turn->attempt,true,&session);
            if(result!=OHC_OWNER_PENDING)[turn complete:session];
        });
        dispatch_resume(turn->_poll);
    });
}
- (void)cancel {
    atomic_store(&_cancelled,true);
    completion=nil;
    dispatch_async(_io,^{[self closeRequest];});
}
@end

dispatch_block_t ohc_foreground_connect_original_mach(mach_port_t service,
    uint64_t attempt,uint64_t deadlineNS,int width,int height,
    ohc_receipt_peer_policy issuer,ohc_owner_admission admission,id context,
    OHCScanOwnerConnectionCompletion completion) {
    NSCAssert(NSThread.isMainThread,@"original Mach connection request on main");
    OHCOriginalMachTurn *turn=[OHCOriginalMachTurn new];
    turn->service=service;turn->attempt=attempt;turn->deadlineNS=deadlineNS;
    turn->width=width;turn->height=height;turn->issuer=issuer;turn->admission=admission;
    turn->context=context;turn->completion=[completion copy];
    [turn begin];
    return ^{NSCAssert(NSThread.isMainThread,@"original Mach connection cancellation on main");[turn cancel];};
}
