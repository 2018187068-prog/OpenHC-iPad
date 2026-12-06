#include "ScanNativeRecoveryCandidate.h"
#include <limits.h>
#include <string.h>
static bool nonzero(const void *v,size_t n) {
    const uint8_t *p=v; uint8_t any=0; for(size_t i=0;i<n;i++)any|=p[i]; return any!=0;
}
bool ohc_native_bindings_equal(const ohc_native_binding *a,const ohc_native_binding *b) {
    return !memcmp(a->launch.instance,b->launch.instance,16) &&
        !memcmp(a->launch.caller_token,b->launch.caller_token,32) &&
        !memcmp(a->launch.guard_token,b->launch.guard_token,32) &&
        a->launch.generation==b->launch.generation && a->launch.deadline==b->launch.deadline &&
        a->launch.connection==b->launch.connection && a->launch.policy_epoch==b->launch.policy_epoch &&
        !memcmp(a->video.instance,b->video.instance,16) && !memcmp(a->video.peer,b->video.peer,32) &&
        !memcmp(a->video.profile,b->video.profile,32) &&
        a->video.generation==b->video.generation && a->video.deadline==b->video.deadline;
}
static bool valid(const ohc_native_binding *b,int64_t now) {
    const ohc_launch_binding *l=&b->launch; const ohc_video_binding *v=&b->video;
    return now>=0 && l->generation && l->connection && l->policy_epoch &&
        l->deadline>now && l->deadline-now<=OHC_LEASE_MAX_MS &&
        nonzero(l->instance,16) && nonzero(l->caller_token,32) && nonzero(l->guard_token,32) &&
        memcmp(l->caller_token,l->guard_token,32) && !memcmp(l->instance,v->instance,16) &&
        l->generation==v->generation && l->deadline==v->deadline &&
        nonzero(v->peer,32) && nonzero(v->profile,32);
}
bool ohc_native_sample_matches(const ohc_native_sample *o,const ohc_native_binding *b,
    const uint8_t incarnation[16],uint64_t query) {
    return o && b && query && o->query==query && ohc_guard_incarnation_valid(incarnation) &&
        !memcmp(incarnation,o->guard_incarnation,16) && ohc_native_bindings_equal(b,&o->binding);
}
bool ohc_native_stop(ohc_native_candidate *s,uint64_t generation) {
    if(!s || !s->authority || !generation || generation!=s->binding.launch.generation)return false;
    if(s->state==OHC_N_RESTORED)return true;
    if(!s->revoked) {
        s->revoked=true;
        if(!ohc_native_fixed_apply(s->authority,OHC_N_REVOKE)) {s->state=OHC_N_UNRESOLVED;return false;}
    }
    if(s->state!=OHC_N_UNRESOLVED && s->state<OHC_N_WAIT_EXIT)s->state=OHC_N_WAIT_EXIT;
    return s->state!=OHC_N_UNRESOLVED;
}
static bool fail(ohc_native_candidate *s) {
    (void)ohc_native_stop(s,s->binding.launch.generation);s->state=OHC_N_UNRESOLVED;return false;
}
static bool apple_restored(const ohc_native_sample *o) {
    return o->apple_jobs==OHC_N_PRESENT && o->apple_processes==OHC_N_PRESENT &&
        o->apple_btserver_le_job==OHC_N_PRESENT;
}
static bool baseline_off(const ohc_native_sample *o) {
    return o->stack_job==OHC_N_PRESENT && o->off==OHC_N_OFF_OBSERVED &&
        o->recovery_helpers==OHC_N_ABSENT;
}
static bool admission_baseline(const ohc_native_sample *o) {
    return o->original==OHC_N_NOT_STARTED && apple_restored(o) && baseline_off(o) &&
        o->stack_process==OHC_N_PRESENT;
}
static bool read_sample(ohc_native_candidate *s,uint64_t q,ohc_native_sample_phase phase,ohc_native_sample *o) {
    if(s->sample)return s->sample(s->sample_context,q,phase,o);
    return ohc_native_authority_sample(s->authority,q,o);
}
static bool begin(ohc_native_candidate *s,ohc_native_authority *a,const ohc_native_binding *binding,
    const uint8_t incarnation[16],int64_t (*monotonic_now)(void),ohc_native_sample_source sample,void *context) {
    if(!s || s->state!=OHC_N_NEW || s->authority || !a || !binding || !monotonic_now)return false;
    s->authority=a;s->state=OHC_N_UNRESOLVED;s->sample=sample;s->sample_context=context;
    s->binding=*binding;
    if(!ohc_guard_incarnation_valid(incarnation))return false;
    memcpy(s->guard_incarnation,incarnation,16);
    ohc_native_binding fresh;
    if(!ohc_native_authority_binding(a,&fresh) || !ohc_native_bindings_equal(&fresh,&s->binding))return false;
    int64_t before=monotonic_now();
    if(!valid(&s->binding,before))return false;
    ohc_native_sample baseline={0};uint64_t q=++s->query;
    if(!read_sample(s,q,OHC_N_SAMPLE_PREARM,&baseline) ||
       !ohc_native_sample_matches(&baseline,&s->binding,s->guard_incarnation,q) ||
       baseline.fence!=OHC_N_FENCE_PREARM || !admission_baseline(&baseline) ||
       ohc_native_fixed_original_state(a)!=OHC_N_NOT_STARTED ||
       !ohc_native_authority_binding(a,&fresh) || !ohc_native_bindings_equal(&fresh,&s->binding))return false;
    int64_t after=monotonic_now();
    if(after<before || !valid(&s->binding,after))return false;
    s->last_now=after;
    /* PREARM evidence is not READY; the guard must durably ARM first. */
    if(!ohc_native_fixed_apply(a,OHC_N_ARM))return false;
    s->state=OHC_N_RELEASE_APPLE;return true;
}
bool ohc_native_begin(ohc_native_candidate *s,ohc_native_authority *a,const ohc_native_binding *b,
    const uint8_t incarnation[16],int64_t (*clock)(void)) {
    return begin(s,a,b,incarnation,clock,NULL,NULL);
}
bool ohc_native_begin_observed(ohc_native_candidate *s,ohc_native_authority *a,const ohc_native_binding *b,
    const uint8_t incarnation[16],int64_t (*clock)(void),ohc_native_sample_source sample,void *context) {
    return sample && begin(s,a,b,incarnation,clock,sample,context);
}
bool ohc_native_tick(ohc_native_candidate *s,int64_t now) {
    if(!s || !s->authority || s->state==OHC_N_NEW || s->state==OHC_N_UNRESOLVED ||
       s->state==OHC_N_RESTORED)return false;
    if(now<0 || now<s->last_now || s->query==UINT64_MAX)return fail(s);
    s->last_now=now;
    if(now>=s->binding.launch.deadline && s->state<OHC_N_WAIT_EXIT &&
       !ohc_native_stop(s,s->binding.launch.generation))return false;
    ohc_native_sample o={0};uint64_t q=++s->query;
    if(!read_sample(s,q,s->state==OHC_N_VERIFY_FINAL?OHC_N_SAMPLE_FINAL:OHC_N_SAMPLE_RUNNING,&o) ||
       !ohc_native_sample_matches(&o,&s->binding,s->guard_incarnation,q))return fail(s);
    ohc_native_child original=ohc_native_fixed_original_state(s->authority);
    if(o.original!=original) {
        /* The local wait can reap our direct child after the independent
         * sample. During ACTIVE, revoke exactly as for a matched EXITED
         * sample. Do not recover from the stale sample: the Guard persists
         * WAIT_EXIT and waits for a new, matching observation. */
        if(o.fence==OHC_N_FENCE_ARMED && o.original==OHC_N_CHILD_RUNNING &&
           original==OHC_N_CHILD_EXITED) {
            if(s->state==OHC_N_ACTIVE)return ohc_native_stop(s,s->binding.launch.generation);
            if(s->state==OHC_N_WAIT_EXIT)return false;
        }
        return fail(s);
    }
    if(s->state==OHC_N_VERIFY_FINAL) {
        if(o.fence!=OHC_N_FENCE_FINALIZED || o.original!=OHC_N_CHILD_EXITED ||
           !apple_restored(&o) || !baseline_off(&o))return fail(s);
        s->state=OHC_N_RESTORED;return true;
    }
    if(o.fence!=OHC_N_FENCE_ARMED)return fail(s);
    switch(s->state) {
        case OHC_N_RELEASE_APPLE:
            /* A pre-ARM sample cannot authorize the first service mutation. */
            if(!admission_baseline(&o))return fail(s);
            if(!ohc_native_fixed_apply(s->authority,OHC_N_UNLOAD_DAEMON) ||
               !ohc_native_fixed_apply(s->authority,OHC_N_UNLOAD_TOOL))return fail(s);
            s->state=OHC_N_RELEASE_STACK;break;
        case OHC_N_RELEASE_STACK:
            if(o.original!=OHC_N_NOT_STARTED || o.apple_jobs!=OHC_N_ABSENT ||
               o.apple_processes!=OHC_N_ABSENT)return fail(s);
            if(!ohc_native_fixed_apply(s->authority,OHC_N_UNLOAD_STACK))return fail(s);
            s->state=OHC_N_START;break;
        case OHC_N_START:
            if(o.original!=OHC_N_NOT_STARTED || o.apple_jobs!=OHC_N_ABSENT ||
               o.apple_processes!=OHC_N_ABSENT || o.stack_job!=OHC_N_ABSENT ||
               o.stack_process!=OHC_N_ABSENT)return fail(s);
            /* No unlink of caller paths; stale socket means issuer cannot
             * establish exact transport and must refuse this fixed launch. */
            if(!ohc_native_fixed_apply(s->authority,OHC_N_LOAD_STACK) ||
               !ohc_native_fixed_apply(s->authority,OHC_N_START_ORIGINAL))return fail(s);
            s->state=OHC_N_ACTIVE;break;
        case OHC_N_ACTIVE:
            if(o.original!=OHC_N_CHILD_RUNNING)return ohc_native_stop(s,s->binding.launch.generation);
            break;
        case OHC_N_WAIT_EXIT:
            /* Only same-incarnation native wait knowledge, never return/PID
             * absence/local worker ACK. No recovery races a running owner. */
            if(o.original!=OHC_N_CHILD_EXITED)return false;
            if(!ohc_native_fixed_apply(s->authority,OHC_N_UNLOAD_STACK))return fail(s);
            s->state=OHC_N_RESTORE_STACK_ABSENT;break;
        case OHC_N_RESTORE_STACK_ABSENT:
            if(o.original!=OHC_N_CHILD_EXITED || o.stack_job!=OHC_N_ABSENT ||
               o.stack_process!=OHC_N_ABSENT)return fail(s);
            if(!ohc_native_fixed_apply(s->authority,OHC_N_LOAD_TOOL) ||
               !ohc_native_fixed_apply(s->authority,OHC_N_LOAD_DAEMON))return fail(s);
            s->state=OHC_N_RESTORE_APPLE;break;
        case OHC_N_RESTORE_APPLE:
            if(o.original!=OHC_N_CHILD_EXITED || !apple_restored(&o))return fail(s);
            if(!ohc_native_fixed_apply(s->authority,OHC_N_LOAD_STACK))return fail(s);
            s->state=OHC_N_VERIFY_BASELINE;break;
        case OHC_N_VERIFY_BASELINE:
            if(o.original!=OHC_N_CHILD_EXITED || !apple_restored(&o) || o.stack_job!=OHC_N_PRESENT)return fail(s);
            s->state=OHC_N_VERIFY_OFF;break;
        case OHC_N_VERIFY_OFF:
            if(o.original!=OHC_N_CHILD_EXITED || !apple_restored(&o) || !baseline_off(&o))return fail(s);
            if(!ohc_native_fixed_apply(s->authority,OHC_N_FINALIZE))return fail(s);
            s->state=OHC_N_VERIFY_FINAL;break;
        default:return fail(s);
    }
    return true;
}
bool ohc_native_recovery_observation(ohc_native_candidate *s,uint64_t query,int64_t now,ohc_launch_observation *o) {
    if(!s || !o || !query || s->state!=OHC_N_RESTORED)return false;
    if(now<s->last_now || s->query==UINT64_MAX)return fail(s);
    s->last_now=now;ohc_native_sample fresh={0};uint64_t q=++s->query;
    if(!read_sample(s,q,OHC_N_SAMPLE_FINAL,&fresh) ||
       !ohc_native_sample_matches(&fresh,&s->binding,s->guard_incarnation,q) || fresh.fence!=OHC_N_FENCE_FINALIZED ||
       fresh.original!=ohc_native_fixed_original_state(s->authority) ||
       fresh.original!=OHC_N_CHILD_EXITED || !apple_restored(&fresh) || !baseline_off(&fresh))return fail(s);
    *o=(ohc_launch_observation){.binding=s->binding.launch,.query=query,.actor_live=true,
        .original_execution_exited=true,.apple_jobs_restored=true,.baseline_registered=true,
        .btstack_off_observed=true,.guard_finalized=true};
    memcpy(o->guard_incarnation,s->guard_incarnation,16);return true;
}
