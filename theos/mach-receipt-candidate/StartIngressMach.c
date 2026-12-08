#define _DARWIN_C_SOURCE 1
#include "StartIngressMach.h"
#include "../scan-owner/ScanPrivateStackPeerIdentity.h"
#include "../scan-owner/ScanLeaseProtocol.h"
#include <stddef.h>
#include <string.h>
#include <time.h>

#define OHC_START_UI_WAIT_MS 5000
#define NS_PER_MS UINT64_C(1000000)
#define NS_PER_S UINT64_C(1000000000)
enum {request_id=0x4f484321,offer_id=0x4f484322,cancel_id=0x4f484323,refusal_id=0x4f484324};

typedef struct {
    mach_msg_header_t header;
    mach_msg_body_t body;
    mach_msg_port_descriptor_t grant,cancel;
    uint32_t reserved;
    uint64_t attempt,deadline_ns;
    uint8_t guard[16];
    ohc_video_binding video;
    uint32_t width,height;
} wire_offer;
typedef struct {mach_msg_header_t header;uint64_t attempt,deadline_ns;} wire_cancel;
typedef struct {mach_msg_header_t header;uint32_t error,reserved;} wire_refusal;
typedef union {
    mach_msg_header_t header;
    struct {mach_msg_header_t frame;mach_msg_audit_trailer_t audit;} r;
    struct {wire_offer frame;mach_msg_audit_trailer_t audit;} o;
    struct {wire_cancel frame;mach_msg_audit_trailer_t audit;} c;
    struct {wire_refusal frame;mach_msg_audit_trailer_t audit;} e;
} message;
_Static_assert(sizeof(mach_msg_header_t)==24 && sizeof(wire_cancel)==40,"Mach inline Start ABI");
_Static_assert(offsetof(wire_offer,grant)==28 && offsetof(wire_offer,attempt)==56 &&
    offsetof(wire_offer,video)==88 && sizeof(wire_offer)==192,"Mach offer ABI");
_Static_assert(offsetof(message,r.audit)==24 && offsetof(message,c.audit)==40 &&
    offsetof(message,o.audit)==192,"Mach trailer alignment");
_Static_assert(sizeof(wire_refusal)==32 && offsetof(message,e.audit)==32,"Mach refusal ABI");

static uint64_t now_ns(void) {
    struct timespec t;
    if(clock_gettime(CLOCK_MONOTONIC,&t) || t.tv_sec<0 || (uint64_t)t.tv_sec>=UINT64_MAX/NS_PER_S)return 0;
    return (uint64_t)t.tv_sec*NS_PER_S+(uint64_t)t.tv_nsec;
}
static bool live(uint64_t deadline) {
    const uint64_t n=now_ns();
    return n && n<deadline && deadline-n<=(uint64_t)OHC_LEASE_MAX_MS*NS_PER_MS;
}
static bool right(mach_port_t port,mach_port_type_t kind) {
    mach_port_type_t actual=0;
    return MACH_PORT_VALID(port) && !mach_port_type(mach_task_self(),port,&actual) && (actual&kind);
}
static void deallocate(mach_port_t port) {
    if(MACH_PORT_VALID(port))(void)mach_port_deallocate(mach_task_self(),port);
}
static bool authenticated(const audit_token_t *token,const ohc_start_trust_policy *p,ohc_start_image_role role) {
    ohc_private_stack_peer_identity live_role={0};
    return p && p->epoch && token && ohc_private_stack_identity_from_token(token->val,&live_role) &&
        !memcmp(live_role.code_hash,p->hash[role],sizeof(live_role.code_hash));
}
bool ohc_start_app_live(const audit_token_t *token,const ohc_start_trust_policy *policy) {
    return authenticated(token,policy,OHC_START_UI);
}
static bool audit(const mach_msg_audit_trailer_t *t) {
    return t->msgh_trailer_size==sizeof(*t) && t->msgh_trailer_type==MACH_MSG_TRAILER_FORMAT_0;
}
static bool framed(const mach_msg_header_t *h,mach_port_t local,mach_msg_id_t id,size_t size,mach_msg_bits_t bits) {
    return h->msgh_local_port==local && h->msgh_id==id && h->msgh_size==size && h->msgh_bits==bits &&
        h->msgh_voucher_port==MACH_PORT_NULL;
}
static mach_msg_return_t receive(mach_port_t port,message *m) {
    const mach_msg_return_t r=mach_msg(&m->header,MACH_RCV_MSG|MACH_RCV_TIMEOUT|
        MACH_RCV_TRAILER_TYPE(MACH_MSG_TRAILER_FORMAT_0)|MACH_RCV_TRAILER_ELEMENTS(MACH_RCV_TRAILER_AUDIT),
        0,sizeof(*m),port,0,MACH_PORT_NULL);
    if((r&~MACH_MSG_MASK)==MACH_RCV_BODY_ERROR)mach_msg_destroy(&m->header);
    return r;
}
static bool nonzero(const uint8_t *bytes,size_t size) {
    uint8_t v=0;for(size_t i=0;i<size;i++)v|=bytes[i];return v!=0;
}
static bool binding(const ohc_start_offer *o) {
    return o->attempt && live(o->deadline_ns) && o->width && o->height && o->width<=4096 && o->height<=4096 &&
        nonzero(o->guard,sizeof(o->guard)) && o->video.generation && o->video.generation<=INT64_MAX &&
        o->video.deadline>0 && (uint64_t)o->video.deadline==o->deadline_ns/NS_PER_MS &&
        nonzero(o->video.instance,sizeof(o->video.instance)) && nonzero(o->video.peer,sizeof(o->video.peer)) &&
        nonzero(o->video.profile,sizeof(o->video.profile));
}
static bool signed_presentation_matches(const ohc_start_trust_policy *policy,const ohc_start_offer *offer) {
    return policy && offer->width==policy->video_width && offer->height==policy->video_height &&
        !memcmp(offer->video.peer,policy->media_peer,sizeof(offer->video.peer)) &&
        !memcmp(offer->video.profile,policy->media_profile,sizeof(offer->video.profile));
}
void ohc_start_mach_abandon(ohc_start_pending *p) {
    if(!p)return;
    if(MACH_PORT_VALID(p->reply))(void)mach_port_mod_refs(mach_task_self(),p->reply,MACH_PORT_RIGHT_RECEIVE,-1);
    *p=(ohc_start_pending){0};
}
bool ohc_start_mach_begin(mach_port_t service,ohc_start_pending *p) {
    const uint64_t now=now_ns();
    if(!p || p->reply || !now || now/NS_PER_MS>INT64_MAX-OHC_START_UI_WAIT_MS ||
       !right(service,MACH_PORT_TYPE_SEND))return false;
    if(mach_port_allocate(mach_task_self(),MACH_PORT_RIGHT_RECEIVE,&p->reply)!=KERN_SUCCESS)return false;
    p->not_after=(int64_t)(now/NS_PER_MS)+OHC_START_UI_WAIT_MS;
    mach_msg_header_t request={.msgh_bits=MACH_MSGH_BITS(MACH_MSG_TYPE_COPY_SEND,MACH_MSG_TYPE_MAKE_SEND_ONCE),
        .msgh_size=sizeof(request),.msgh_remote_port=service,.msgh_local_port=p->reply,.msgh_id=request_id};
    if(mach_msg(&request,MACH_SEND_MSG|MACH_SEND_TIMEOUT,sizeof(request),0,MACH_PORT_NULL,0,MACH_PORT_NULL)==MACH_MSG_SUCCESS)
        return true;
    ohc_start_mach_abandon(p);
    return false;
}
void ohc_start_request_close(ohc_start_request *r) {
    if(!r)return;
    deallocate(r->reply);*r=(ohc_start_request){0};
}
bool ohc_start_mach_take_checked(mach_port_t service,const ohc_start_trust_policy *policy,
    ohc_start_request *out,ohc_start_mach_diagnostic *diag) {
    if(!out || out->reply || !policy || !right(service,MACH_PORT_TYPE_RECEIVE)) {
        if(diag)*diag=(ohc_start_mach_diagnostic){"receive_right",0};
        return false;
    }
    message m={0};
    const mach_msg_return_t status=receive(service,&m);
    if(status!=MACH_MSG_SUCCESS) {
        if(diag && (status!=MACH_RCV_TIMED_OUT || !diag->reason))
            *diag=(ohc_start_mach_diagnostic){status==MACH_RCV_TIMED_OUT?"receive_timeout":"receive_error",status};
        return false;
    }
    const char *reason=NULL;
    if(!framed(&m.header,service,request_id,sizeof(m.r.frame),
            MACH_MSGH_BITS(MACH_MSG_TYPE_PORT_SEND_ONCE,MACH_MSG_TYPE_PORT_SEND)))reason="frame";
    else if(!right(m.header.msgh_remote_port,MACH_PORT_TYPE_SEND_ONCE))reason="reply_right";
    else if(!audit(&m.r.audit))reason="audit_trailer";
    else if(!authenticated(&m.r.audit.msgh_audit,policy,OHC_START_UI))reason="ui_identity";
    if(reason) {
        if(diag)*diag=(ohc_start_mach_diagnostic){reason,0};
        mach_msg_destroy(&m.header);return false;
    }
    *out=(ohc_start_request){.reply=m.header.msgh_remote_port,.ui=m.r.audit.msgh_audit};
    m.header.msgh_remote_port=MACH_PORT_NULL;
    mach_msg_destroy(&m.header);
    return true;
}
bool ohc_start_mach_take(mach_port_t service,const ohc_start_trust_policy *policy,ohc_start_request *out) {
    return ohc_start_mach_take_checked(service,policy,out,NULL);
}
bool ohc_start_request_can_reply(const ohc_start_request *r) {
    return r && right(r->reply,MACH_PORT_TYPE_SEND_ONCE);
}
bool ohc_start_mach_reply(ohc_start_request *r,const ohc_start_trust_policy *policy,const ohc_start_offer *o) {
    if(!r)return false;
    const ohc_start_request original=*r;
    *r=(ohc_start_request){0};
    if(!o || !binding(o) || !signed_presentation_matches(policy,o) || o->grant==o->cancel || !right(o->grant,MACH_PORT_TYPE_SEND) ||
       !right(o->cancel,MACH_PORT_TYPE_SEND) || !ohc_start_request_can_reply(&original) ||
       !authenticated(&original.ui,policy,OHC_START_UI) || !live(o->deadline_ns)) {
        deallocate(original.reply);return false;
    }
    /* MOVE only dedicated send urefs. The caller retains its originals even
     * on a pseudo-received failed send. */
    if(mach_port_mod_refs(mach_task_self(),o->grant,MACH_PORT_RIGHT_SEND,1)) {
        deallocate(original.reply);return false;
    }
    if(mach_port_mod_refs(mach_task_self(),o->cancel,MACH_PORT_RIGHT_SEND,1)) {
        deallocate(o->grant);deallocate(original.reply);return false;
    }
    wire_offer f={.header={.msgh_bits=MACH_MSGH_BITS(MACH_MSG_TYPE_MOVE_SEND_ONCE,0)|MACH_MSGH_BITS_COMPLEX,
            .msgh_size=sizeof(f),.msgh_remote_port=original.reply,.msgh_id=offer_id},.body={.msgh_descriptor_count=2},
        .grant={.name=o->grant,.disposition=MACH_MSG_TYPE_MOVE_SEND,.type=MACH_MSG_PORT_DESCRIPTOR},
        .cancel={.name=o->cancel,.disposition=MACH_MSG_TYPE_MOVE_SEND,.type=MACH_MSG_PORT_DESCRIPTOR},
        .attempt=o->attempt,.deadline_ns=o->deadline_ns,.video=o->video,.width=o->width,.height=o->height};
    memcpy(f.guard,o->guard,sizeof(f.guard));
    const mach_msg_return_t kr=mach_msg(&f.header,MACH_SEND_MSG|MACH_SEND_TIMEOUT,sizeof(f),0,MACH_PORT_NULL,0,MACH_PORT_NULL);
    switch(kr&~MACH_MSG_MASK) {
        case MACH_SEND_INVALID_DEST:case MACH_SEND_TIMED_OUT:case MACH_SEND_INTERRUPTED:
            mach_msg_destroy(&f.header);break;
        default:break;
    }
    return kr==MACH_MSG_SUCCESS;
}
bool ohc_start_mach_refuse(ohc_start_request *r,const ohc_start_trust_policy *policy,ohc_start_error error) {
    if(!r)return false;
    const ohc_start_request original=*r;
    *r=(ohc_start_request){0};
    const bool allowed=error==OHC_START_ERROR_CONFIGURATION_REJECTED ||
        error==OHC_START_ERROR_RECOVERY_BACKEND_UNAVAILABLE;
    if(!allowed || !ohc_start_request_can_reply(&original) ||
       !authenticated(&original.ui,policy,OHC_START_UI)) {
        deallocate(original.reply);return false;
    }
    /* Keep the signed Launcher alive while App checks the kernel audit token.
     * This one-shot disposal witness is not a grant or restoration evidence. */
    mach_port_t witness=MACH_PORT_NULL;
    if(mach_port_allocate(mach_task_self(),MACH_PORT_RIGHT_RECEIVE,&witness)) {
        deallocate(original.reply);return false;
    }
    wire_refusal f={.header={.msgh_bits=MACH_MSGH_BITS(MACH_MSG_TYPE_MOVE_SEND_ONCE,MACH_MSG_TYPE_MAKE_SEND_ONCE),
        .msgh_size=sizeof(f),.msgh_remote_port=original.reply,.msgh_local_port=witness,
        .msgh_id=refusal_id},.error=(uint32_t)error};
    const mach_msg_return_t kr=mach_msg(&f.header,MACH_SEND_MSG|MACH_SEND_TIMEOUT,sizeof(f),0,
        MACH_PORT_NULL,0,MACH_PORT_NULL);
    switch(kr&~MACH_MSG_MASK) {
        case MACH_MSG_SUCCESS: {
            /* Disposing the received send-once right produces a kernel
             * notice. Any reply only ends this bounded, effect-free wait. */
            message m={0};
            const mach_msg_return_t rr=mach_msg(&m.header,MACH_RCV_MSG|MACH_RCV_TIMEOUT,0,
                sizeof(m),witness,1000,MACH_PORT_NULL);
            if(rr==MACH_MSG_SUCCESS || (rr&~MACH_MSG_MASK)==MACH_RCV_BODY_ERROR)mach_msg_destroy(&m.header);
            break;
        }
        case MACH_SEND_INVALID_DEST:case MACH_SEND_TIMED_OUT:case MACH_SEND_INTERRUPTED:
            mach_msg_destroy(&f.header);break;
        default:break;
    }
    (void)mach_port_mod_refs(mach_task_self(),witness,MACH_PORT_RIGHT_RECEIVE,-1);
    return kr==MACH_MSG_SUCCESS;
}
void ohc_start_offer_close(ohc_start_offer *o) {
    if(!o)return;
    /* Every descriptor transfers its own send uref, even if names coalesced. */
    deallocate(o->grant);deallocate(o->cancel);*o=(ohc_start_offer){0};
}
ohc_start_result ohc_start_mach_poll(ohc_start_pending *p,const ohc_start_trust_policy *policy,
    ohc_start_offer *out,ohc_start_error *failure) {
    if(!p || !p->reply)return OHC_START_REJECTED;
    if(failure)*failure=OHC_START_ERROR_GENERIC;
    uint64_t now=now_ns();
    if(!out || out->grant || out->cancel || !policy || !now || now/NS_PER_MS>=(uint64_t)p->not_after) {
        ohc_start_mach_abandon(p);return OHC_START_REJECTED;
    }
    message m={0};
    const mach_msg_return_t kr=receive(p->reply,&m);
    now=now_ns();
    if(kr==MACH_RCV_TIMED_OUT && now && now/NS_PER_MS<(uint64_t)p->not_after)return OHC_START_WAIT;
    bool ok=false;
    ohc_start_result result=OHC_START_REJECTED;
    if(kr==MACH_MSG_SUCCESS) {
        wire_offer *f=&m.o.frame;
        if(framed(&m.header,p->reply,offer_id,sizeof(*f),MACH_MSGH_BITS(0,MACH_MSG_TYPE_PORT_SEND_ONCE)|MACH_MSGH_BITS_COMPLEX) &&
           !m.header.msgh_remote_port && f->body.msgh_descriptor_count==2 && !f->reserved &&
           f->grant.type==MACH_MSG_PORT_DESCRIPTOR && f->cancel.type==MACH_MSG_PORT_DESCRIPTOR &&
           f->grant.disposition==MACH_MSG_TYPE_PORT_SEND && f->cancel.disposition==MACH_MSG_TYPE_PORT_SEND &&
           f->grant.name!=f->cancel.name && right(f->grant.name,MACH_PORT_TYPE_SEND) &&
           right(f->cancel.name,MACH_PORT_TYPE_SEND) && audit(&m.o.audit) &&
           authenticated(&m.o.audit.msgh_audit,policy,OHC_START_LAUNCHER)) {
            ohc_start_offer offer={.grant=f->grant.name,.cancel=f->cancel.name,.launcher=m.o.audit.msgh_audit,
                .attempt=f->attempt,.deadline_ns=f->deadline_ns,.video=f->video,.width=f->width,.height=f->height};
            memcpy(offer.guard,f->guard,sizeof(offer.guard));
            now=now_ns();
            if(binding(&offer) && signed_presentation_matches(policy,&offer) &&
               now && now/NS_PER_MS<(uint64_t)p->not_after) {
                *out=offer;f->grant.name=f->cancel.name=MACH_PORT_NULL;ok=true;
            }
        }
        if(ok)result=OHC_START_ACCEPTED;
        else {
            const wire_refusal *e=&m.e.frame;
            const bool valid_error=e->error==OHC_START_ERROR_CONFIGURATION_REJECTED ||
                e->error==OHC_START_ERROR_RECOVERY_BACKEND_UNAVAILABLE;
            if(framed(&m.header,p->reply,refusal_id,sizeof(*e),
                      MACH_MSGH_BITS(MACH_MSG_TYPE_PORT_SEND_ONCE,MACH_MSG_TYPE_PORT_SEND_ONCE)) &&
               right(m.header.msgh_remote_port,MACH_PORT_TYPE_SEND_ONCE) && e->reserved==0 && valid_error &&
               audit(&m.e.audit) && authenticated(&m.e.audit.msgh_audit,policy,OHC_START_LAUNCHER) &&
               (now=now_ns()) && now/NS_PER_MS<(uint64_t)p->not_after) {
                if(failure)*failure=(ohc_start_error)e->error;
                result=OHC_START_REFUSED;
            }
        }
        mach_msg_destroy(&m.header);
    }
    ohc_start_mach_abandon(p);
    return result;
}
bool ohc_start_mach_cancel(const ohc_start_offer *offer) {
    if(!offer || !offer->attempt || !live(offer->deadline_ns) || !right(offer->cancel,MACH_PORT_TYPE_SEND))return false;
    wire_cancel f={.header={.msgh_bits=MACH_MSGH_BITS(MACH_MSG_TYPE_COPY_SEND,0),.msgh_size=sizeof(f),
            .msgh_remote_port=offer->cancel,.msgh_id=cancel_id},.attempt=offer->attempt,.deadline_ns=offer->deadline_ns};
    return mach_msg(&f.header,MACH_SEND_MSG|MACH_SEND_TIMEOUT,sizeof(f),0,MACH_PORT_NULL,0,MACH_PORT_NULL)==MACH_MSG_SUCCESS;
}
bool ohc_start_mach_cancelled(mach_port_t port,const ohc_start_trust_policy *policy,const audit_token_t *ui,
    uint64_t attempt,uint64_t deadline) {
    if(!ui || !attempt || !live(deadline) || !right(port,MACH_PORT_TYPE_RECEIVE))return false;
    message m={0};
    if(receive(port,&m)!=MACH_MSG_SUCCESS)return false;
    const bool ok=framed(&m.header,port,cancel_id,sizeof(m.c.frame),MACH_MSGH_BITS(0,MACH_MSG_TYPE_PORT_SEND)) &&
        !m.header.msgh_remote_port && m.c.frame.attempt==attempt && m.c.frame.deadline_ns==deadline && audit(&m.c.audit) &&
        !memcmp(ui->val,m.c.audit.msgh_audit.val,sizeof(ui->val)) && authenticated(ui,policy,OHC_START_UI) && live(deadline);
    mach_msg_destroy(&m.header);
    return ok;
}
