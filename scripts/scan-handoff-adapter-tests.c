#define _GNU_SOURCE
#include "../theos/scan-owner/ScanFiniteHandoffAdapter.h"
#include <assert.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>
struct ohc_native_authority { ohc_native_binding binding; };
static struct ohc_native_authority authority;
static int64_t now;
static unsigned issue_count, closed_count;
static ohc_handoff_state revoke_inside;
static bool aliased, malformed, observer_fail, observer_stale, observer_wrong_guard;
static ohc_handoff_transaction *during_issue;
typedef struct { ohc_native_binding binding; uint8_t guard[16]; int64_t now; uint64_t query; ohc_native_sample sample; } ohc_handoff_test_context;
static uint8_t guard_id[16]={9};
static int64_t clock_now(void *p) { (void)p; return now; }
bool ohc_native_authority_binding(ohc_native_authority *a,ohc_native_binding *b) { if(a!=&authority||!b)return false;*b=a->binding;return true; }
bool ohc_private_connected_stream(int fd) { return fd>=10 && fd<100; }
static void fake_close(void *ctx,int fd) { (void)ctx;assert(fd>=10&&fd<100);closed_count++; }
static bool same_binding(const ohc_native_binding *a,const ohc_native_binding *b) { return !memcmp(a,b,sizeof(*a)); }
bool ohc_native_bindings_equal(const ohc_native_binding *a,const ohc_native_binding *b) { return a&&b&&same_binding(a,b); }
bool ohc_native_sample_matches(const ohc_native_sample *s,const ohc_native_binding *b,const uint8_t g[16],uint64_t q) { return s&&b&&g&&s->query==q&&same_binding(&s->binding,b)&&!memcmp(s->guard_incarnation,g,16); }
static void init_binding(void) {
    memset(&authority,0,sizeof(authority));ohc_native_binding *b=&authority.binding;
    b->launch.generation=4;b->launch.policy_epoch=5;b->launch.connection=6;b->launch.deadline=1000;
    memset(b->launch.instance,1,16);memset(b->launch.caller_token,2,32);memset(b->launch.guard_token,3,32);
    b->video.generation=4;b->video.deadline=1000;memset(b->video.instance,1,16);
    memset(b->video.peer,4,32);memset(b->video.profile,5,32);now=100;
}
static bool issue(void *context,const ohc_start_handoff_request *r,ohc_start_handoff *h) {
    (void)context;issue_count++;
    *h=(ohc_start_handoff){.binding=r->binding,.attempt=r->attempt,.nonce=r->nonce,.deadline=r->deadline,.issued_at=now,.control=10,.media=11,.lease=12};
    memcpy(h->guard,r->guard,16);if(malformed)h->attempt++;if(aliased)h->media=h->control;
    if(revoke_inside!=OHC_HANDOFF_PENDING)ohc_handoff_revoke(during_issue,revoke_inside);
    return true;
}
static bool source_matches(void *ctx,const ohc_native_binding *b,const uint8_t g[16]) {
    ohc_handoff_test_context *x=ctx;return x && ohc_native_bindings_equal(&x->binding,b)&&!memcmp(x->guard,g,16)&&!observer_wrong_guard;
}
static bool collect(void *ctx,uint64_t q,ohc_observer_phase phase,int64_t limit,ohc_observer_reply *r) {
    (void)phase;(void)limit;ohc_handoff_test_context *x=ctx;if(observer_fail)return false;
    r->sample=x->sample;r->sample.query=q;r->sampled_at=observer_stale?now-100:now;memcpy(r->sample.guard_incarnation,guard_id,16);r->cleanup_at=now-10;return true;
}
static void fill_sample(ohc_handoff_test_context *x,ohc_native_fence fence,ohc_native_child child) {
    x->binding=authority.binding;memcpy(x->guard,guard_id,16);x->now=now;
    x->sample=(ohc_native_sample){.binding=authority.binding,.fence=fence,.original=child,.apple_jobs=OHC_N_PRESENT,.apple_processes=OHC_N_PRESENT,.apple_btserver_le_job=OHC_N_PRESENT,.stack_job=OHC_N_PRESENT,.stack_process=OHC_N_PRESENT,.recovery_helpers=OHC_N_ABSENT,.off=OHC_N_OFF_OBSERVED};memcpy(x->sample.guard_incarnation,guard_id,16);
}
static void handoffs(void) {
    ohc_handoff_transaction t={0};ohc_start_handoff h;issue_count=0;malformed=false;revoke_inside=OHC_HANDOFF_PENDING;
    assert(ohc_handoff_init(&t,&authority,33,&authority.binding,guard_id,clock_now,NULL,issue,NULL,fake_close));
    assert(ohc_handoff_take(&t,33,77,&authority.binding,&h)&&issue_count==1);
    assert(!ohc_handoff_take(&t,33,77,&authority.binding,&h)&&issue_count==1);fake_close(NULL,10);fake_close(NULL,11);fake_close(NULL,12);
    memset(&t,0,sizeof(t));assert(ohc_handoff_init(&t,&authority,33,&authority.binding,guard_id,clock_now,NULL,issue,NULL,fake_close));
    assert(!ohc_handoff_take(&t,34,77,&authority.binding,&h)&&atomic_load(&t.state)==OHC_HANDOFF_FAILED);
    memset(&t,0,sizeof(t));assert(ohc_handoff_init(&t,&authority,33,&authority.binding,guard_id,clock_now,NULL,issue,NULL,fake_close));ohc_native_binding wrong=authority.binding;wrong.launch.generation++;
    assert(!ohc_handoff_take(&t,33,77,&wrong,&h));
    memset(&t,0,sizeof(t));malformed=true;assert(ohc_handoff_init(&t,&authority,33,&authority.binding,guard_id,clock_now,NULL,issue,NULL,fake_close));
    assert(!ohc_handoff_take(&t,33,77,&authority.binding,&h)&&h.control==-1&&h.media==-1&&h.lease==-1&&closed_count>=3);malformed=false;
    unsigned before=closed_count;
    memset(&t,0,sizeof(t));aliased=true;
    assert(ohc_handoff_init(&t,&authority,33,&authority.binding,guard_id,clock_now,NULL,issue,NULL,fake_close));
    assert(!ohc_handoff_take(&t,33,78,&authority.binding,&h)&&closed_count==before+2);aliased=false;
    memset(&t,0,sizeof(t));assert(ohc_handoff_init(&t,&authority,33,&authority.binding,guard_id,clock_now,NULL,issue,NULL,fake_close));now=1000;
    assert(!ohc_handoff_take(&t,33,77,&authority.binding,&h)&&atomic_load(&t.state)==OHC_HANDOFF_EXPIRED);now=100;
    memset(&t,0,sizeof(t));during_issue=&t;assert(ohc_handoff_init(&t,&authority,33,&authority.binding,guard_id,clock_now,NULL,issue,NULL,fake_close));revoke_inside=OHC_HANDOFF_REVOKED;
    assert(!ohc_handoff_take(&t,33,88,&authority.binding,&h)&&h.control==-1&&atomic_load(&t.state)==OHC_HANDOFF_REVOKED);revoke_inside=OHC_HANDOFF_PENDING;
    ohc_handoff_fence f={.started=true,.attempt=33};assert(ohc_handoff_validated_fence(&f,33));f.stopped=true;assert(!ohc_handoff_validated_fence(&f,33));f.stopped=false;f.backgrounded=true;assert(!ohc_handoff_validated_fence(&f,33));f.backgrounded=false;f.attempt++;assert(!ohc_handoff_validated_fence(&f,33));
    assert(ohc_recovery_production_source()==NULL);ohc_start_handoff denied={.control=20,.media=21,.lease=22};assert(!ohc_handoff_production_issue(NULL,NULL,&denied));assert(denied.control==-1&&denied.media==-1&&denied.lease==-1);
}
static void observers(void) {
    ohc_handoff_test_context x={0};fill_sample(&x,OHC_N_FENCE_PREARM,OHC_N_NOT_STARTED);ohc_recovery_source s={&x,source_matches,collect};ohc_recovery_observer o={0};ohc_native_sample out;
    assert(ohc_recovery_observer_init(&o,&s,&authority.binding,guard_id,clock_now,NULL));assert(ohc_recovery_observer_sample(&o,1,OHC_OBSERVE_PREARM,&out));assert(ohc_recovery_observer_admits(&o,&authority.binding,guard_id,now));assert(!ohc_recovery_observer_sample(&o,1,OHC_OBSERVE_RUNNING,&out));
    now=120;fill_sample(&x,OHC_N_FENCE_PREARM,OHC_N_NOT_STARTED);memset(&o,0,sizeof(o));observer_stale=true;assert(ohc_recovery_observer_init(&o,&s,&authority.binding,guard_id,clock_now,NULL));assert(!ohc_recovery_observer_sample(&o,2,OHC_OBSERVE_PREARM,&out));observer_stale=false;
    fill_sample(&x,OHC_N_FENCE_PREARM,OHC_N_NOT_STARTED);memset(&o,0,sizeof(o));observer_wrong_guard=true;assert(!ohc_recovery_observer_init(&o,&s,&authority.binding,guard_id,clock_now,NULL));observer_wrong_guard=false;
    memset(&o,0,sizeof(o));assert(ohc_recovery_observer_init(&o,&s,&authority.binding,guard_id,clock_now,NULL));observer_fail=true;assert(!ohc_recovery_observer_sample(&o,3,OHC_OBSERVE_PREARM,&out));observer_fail=false;
    memset(&o,0,sizeof(o));assert(ohc_recovery_observer_init(&o,&s,&authority.binding,guard_id,clock_now,NULL));assert(ohc_recovery_observer_sample(&o,4,OHC_OBSERVE_PREARM,&out));now=1000;assert(!ohc_recovery_observer_admits(&o,&authority.binding,guard_id,now));now=140;
    fill_sample(&x,OHC_N_FENCE_FINALIZED,OHC_N_CHILD_EXITED);assert(ohc_recovery_observer_sample(&o,5,OHC_OBSERVE_FINAL,&out));assert(!ohc_recovery_observer_admits(&o,&authority.binding,guard_id,now));
    memset(&o,0,sizeof(o));fill_sample(&x,OHC_N_FENCE_PREARM,OHC_N_NOT_STARTED);assert(ohc_recovery_observer_init(&o,&s,&authority.binding,guard_id,clock_now,NULL));assert(ohc_recovery_observer_sample(&o,6,OHC_OBSERVE_PREARM,&out));fill_sample(&x,OHC_N_FENCE_FINALIZED,OHC_N_CHILD_EXITED);x.sample.binding.video.profile[0]++;assert(!ohc_recovery_observer_sample(&o,7,OHC_OBSERVE_FINAL,&out));
}

static void assembly_gate(void) {
    ohc_handoff_transaction t={0};ohc_start_handoff h;issue_count=0;now=200;
    assert(ohc_handoff_init(&t,&authority,44,&authority.binding,guard_id,clock_now,NULL,issue,NULL,fake_close));
    assert(ohc_handoff_take(&t,44,99,&authority.binding,&h));
    ohc_handoff_test_context x={0};fill_sample(&x,OHC_N_FENCE_PREARM,OHC_N_NOT_STARTED);
    ohc_recovery_source src={&x,source_matches,collect};ohc_recovery_observer obs={0};ohc_native_sample sample;
    assert(ohc_recovery_observer_init(&obs,&src,&authority.binding,guard_id,clock_now,NULL));
    assert(ohc_recovery_observer_sample(&obs,1,OHC_OBSERVE_PREARM,&sample));
    ohc_handoff_fence f={.started=true,.attempt=44};
    ohc_recovery_observer wrong=obs;wrong.guard[0]^=1;
    assert(!ohc_handoff_claim_assembly(&t,&h,&wrong,&f));
    f.backgrounded=true;assert(!ohc_handoff_claim_assembly(&t,&h,&obs,&f));
    f.backgrounded=false;
    ohc_start_handoff substituted=h;substituted.media=13;
    assert(!ohc_handoff_claim_assembly(&t,&substituted,&obs,&f));
    now=1000;assert(!ohc_handoff_claim_assembly(&t,&h,&obs,&f));now=201;
    assert(ohc_handoff_claim_assembly(&t,&h,&obs,&f));
    assert(!ohc_handoff_claim_assembly(&t,&h,&obs,&f));
    fake_close(NULL,h.control);fake_close(NULL,h.media);fake_close(NULL,h.lease);
}
int main(void) { init_binding();handoffs();observers();assembly_gate();puts("SCAN_HANDOFF_ADAPTER_PROTOCOL_OK;PRODUCTION_ISSUER_UNAVAILABLE;NO_TARGET_CLAIM");return 0; }
