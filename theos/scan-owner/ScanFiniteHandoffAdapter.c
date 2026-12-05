#include "ScanFiniteHandoffAdapter.h"
#include <string.h>

static void close_unique(ohc_handoff_transaction *t,ohc_start_handoff *h) {
    int fds[]={h->control,h->media,h->lease};
    h->control=h->media=h->lease=-1;
    for(unsigned i=0;i<3;i++)if(fds[i]>=0) {
        bool prior=false;for(unsigned j=0;j<i;j++)if(fds[j]==fds[i])prior=true;
        if(!prior)t->close_descriptor(t->issue_context,fds[i]);
    }
}
static bool same(const ohc_native_binding *a,const ohc_native_binding *b) {
    return a && b && ohc_native_bindings_equal(a,b);
}
static bool clock_valid(ohc_handoff_transaction *t,int64_t *now) {
    *now=t->clock(t->clock_context);
    return *now>=t->last_now && *now<t->deadline;
}
void ohc_handoff_revoke(ohc_handoff_transaction *t,ohc_handoff_state why) {
    if(!t)return;
    if(why!=OHC_HANDOFF_REVOKED && why!=OHC_HANDOFF_EXPIRED && why!=OHC_HANDOFF_FAILED)return;
    int expected=atomic_load(&t->state);
    while(expected==OHC_HANDOFF_PENDING || expected==OHC_HANDOFF_CONSUMED || expected==OHC_HANDOFF_ASSEMBLED) {
        if(atomic_compare_exchange_weak(&t->state,&expected,why))return;
    }
}
bool ohc_handoff_init(ohc_handoff_transaction *t,ohc_native_authority *a,uint64_t attempt,
    const ohc_native_binding *b,const uint8_t guard[16],ohc_handoff_clock clock,void *clockContext,
    ohc_handoff_issue issue,void *issueContext,ohc_handoff_close closeDescriptor) {
    if(!t || t->authority || !a || !attempt || !b || !ohc_guard_incarnation_valid(guard) || !clock || !issue || !closeDescriptor)return false;
    ohc_native_binding fresh;
    if(!ohc_native_authority_binding(a,&fresh) || !same(b,&fresh))return false;
    int64_t now=clock(clockContext);
    if(now<0 || b->launch.deadline<=now || b->launch.deadline-now>OHC_LEASE_MAX_MS)return false;
    *t=(ohc_handoff_transaction){.authority=a,.clock=clock,.clock_context=clockContext,
        .issue=issue,.issue_context=issueContext,.close_descriptor=closeDescriptor,.binding=*b,.attempt=attempt,
        .deadline=b->launch.deadline,.last_now=now};
    memcpy(t->guard,guard,16);
    atomic_init(&t->state,OHC_HANDOFF_PENDING);return true;
}
bool ohc_handoff_take(ohc_handoff_transaction *t,uint64_t attempt,uint64_t nonce,
    const ohc_native_binding *b,ohc_start_handoff *out) {
    if(out)*out=(ohc_start_handoff){.control=-1,.media=-1,.lease=-1};
    if(!t || !out || !nonce || atomic_load(&t->state)!=OHC_HANDOFF_PENDING)return false;
    int64_t now;if(!clock_valid(t,&now)) {ohc_handoff_revoke(t,OHC_HANDOFF_EXPIRED);return false;}
    t->last_now=now;
    if(attempt!=t->attempt || !same(b,&t->binding)) {ohc_handoff_revoke(t,OHC_HANDOFF_FAILED);return false;}
    int expected=OHC_HANDOFF_PENDING;
    if(!atomic_compare_exchange_strong(&t->state,&expected,OHC_HANDOFF_CONSUMED))return false;
    ohc_start_handoff h={.control=-1,.media=-1,.lease=-1};
    t->nonce=nonce;
    ohc_start_handoff_request req={.binding=t->binding,.attempt=attempt,.nonce=nonce,.deadline=t->deadline};
    memcpy(req.guard,t->guard,16);
    if(!t->issue(t->issue_context,&req,&h))goto reject;
    int64_t issued=t->clock(t->clock_context);ohc_native_binding fresh;
    if(h.attempt!=attempt || h.nonce!=nonce || memcmp(h.guard,t->guard,16) || h.deadline!=t->deadline || !same(&h.binding,&t->binding) ||
       h.issued_at<now || h.issued_at>issued || issued<h.issued_at || issued>=t->deadline || atomic_load(&t->state)!=OHC_HANDOFF_CONSUMED ||
       !ohc_native_authority_binding(t->authority,&fresh) || !same(&fresh,&t->binding) ||
       h.control<0 || h.media<0 || h.lease<0 || h.control==h.media || h.control==h.lease || h.media==h.lease ||
       !ohc_private_connected_stream(h.control) || !ohc_private_connected_stream(h.media) ||
       !ohc_private_connected_stream(h.lease))goto reject;
    if(atomic_load(&t->state)!=OHC_HANDOFF_CONSUMED)goto reject;
    t->last_now=issued;t->issued_at=h.issued_at;
    t->control=h.control;t->media=h.media;t->lease=h.lease;
    *out=h;return true;
reject:
    close_unique(t,&h);ohc_handoff_revoke(t,OHC_HANDOFF_FAILED);return false;
}
bool ohc_handoff_validated_fence(const ohc_handoff_fence *f,uint64_t attempt) {
    return f && f->started && !f->stopped && !f->backgrounded && attempt && f->attempt==attempt;
}

bool ohc_handoff_claim_assembly(ohc_handoff_transaction *t,const ohc_start_handoff *h,
    const ohc_recovery_observer *observer,const ohc_handoff_fence *f) {
    if(!t || !h || !observer || !f || atomic_load(&t->state)!=OHC_HANDOFF_CONSUMED ||
       h->attempt!=t->attempt || h->deadline!=t->deadline || !h->nonce || h->nonce!=t->nonce ||
       h->issued_at!=t->issued_at || h->control!=t->control || h->media!=t->media || h->lease!=t->lease ||
       memcmp(h->guard,t->guard,16) || !same(&h->binding,&t->binding) ||
       !ohc_handoff_validated_fence(f,t->attempt))return false;
    ohc_native_binding fresh;
    int64_t now;
    if(!ohc_native_authority_binding(t->authority,&fresh) || !same(&fresh,&t->binding) ||
       !clock_valid(t,&now) || !ohc_recovery_observer_admits(observer,&t->binding,t->guard,now))return false;
    int64_t verified;
    if(!clock_valid(t,&verified) || verified<now ||
       verified-observer->baseline_at>=OHC_OBSERVER_WINDOW_MS)return false;
    int expected=OHC_HANDOFF_CONSUMED;
    return atomic_compare_exchange_strong(&t->state,&expected,OHC_HANDOFF_ASSEMBLED);
}
