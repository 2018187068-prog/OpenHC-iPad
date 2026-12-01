#include "ScanLaunchCandidate.h"
#include <limits.h>
#include <string.h>
static bool nonzero(const void *p,size_t n) {
    const uint8_t *b=p;uint8_t any=0;for(size_t i=0;i<n;i++)any|=b[i];return any!=0;
}
static bool valid(const ohc_launch_binding *b,int64_t now,bool resume) {
    return now>=0 && b->generation && b->policy_epoch && b->connection &&
        nonzero(b->instance,sizeof(b->instance)) && nonzero(b->caller_token,sizeof(b->caller_token)) &&
        nonzero(b->guard_token,sizeof(b->guard_token)) &&
        memcmp(b->caller_token,b->guard_token,sizeof(b->guard_token)) &&
        b->deadline>0 && (resume || (b->deadline>now && b->deadline-now<=OHC_LEASE_MAX_MS));
}
static bool same(const ohc_launch_binding *a,const ohc_launch_binding *b) {
    return !memcmp(a->instance,b->instance,16) &&
        !memcmp(a->caller_token,b->caller_token,sizeof(a->caller_token)) &&
        !memcmp(a->guard_token,b->guard_token,sizeof(a->guard_token)) &&
        a->generation==b->generation && a->policy_epoch==b->policy_epoch &&
        a->connection==b->connection && a->deadline==b->deadline;
}
void ohc_launch_init(ohc_launch_candidate *s) {*s=(ohc_launch_candidate){0};}
static bool attach(ohc_launch_candidate *s,int fd,bool resume,int64_t now) {
    if(s->actor || s->status!=OHC_LAUNCH_UNKNOWN)return false;
    /* Fence BEFORE consulting the platform: failure is not proof of no owner. */
    s->status=OHC_LAUNCH_FENCED;
    ohc_launch_binding binding={0};uint8_t incarnation[16]={0};
    ohc_launch_actor *actor=ohc_launch_platform_open(fd,resume,&binding,incarnation);
    if(!actor)return false;
    if(!valid(&binding,now,resume) || !ohc_guard_incarnation_valid(incarnation)) {
        ohc_launch_platform_close(actor);return false;
    }
    s->actor=actor;s->binding=binding;memcpy(s->guard_incarnation,incarnation,16);
    s->last_now=now;
    return true;
}
bool ohc_launch_begin(ohc_launch_candidate *s,int fd,int64_t now) {
    if(!attach(s,fd,false,now))return false;
    if(!ohc_launch_platform_arm(s->actor,&s->binding) ||
       !ohc_launch_platform_start_original(s->actor,&s->binding)) {
        ohc_launch_stop(s);return false;
    }
    s->status=OHC_LAUNCH_ACTIVE;return true;
}
void ohc_launch_stop(ohc_launch_candidate *s) {
    if(s->status==OHC_LAUNCH_RESTORED)return;
    s->status=OHC_LAUNCH_FENCED;
    if(s->actor && !s->stop_requested) {
        s->stop_requested=true;ohc_launch_platform_stop(s->actor,&s->binding);
    }
}
bool ohc_launch_revoke(ohc_launch_candidate *s,uint64_t generation) {
    if(!s || !s->actor || !generation || generation!=s->binding.generation) return false;
    ohc_launch_stop(s); return true;
}
bool ohc_launch_query(ohc_launch_candidate *s,int64_t now,ohc_launch_observation *out) {
    if(!s || !s->actor || !out || s->status==OHC_LAUNCH_RESTORED || s->query==UINT64_MAX ||
       now<0 || now<s->last_now) return false;
    s->last_now=now;
    if(now>=s->binding.deadline) ohc_launch_stop(s);
    uint64_t q=++s->query; ohc_launch_observation o={0};
    if(!ohc_launch_platform_query(s->actor,q,&o) || o.query!=q ||
       !same(&s->binding,&o.binding) || memcmp(s->guard_incarnation,o.guard_incarnation,16) ||
       !o.actor_live) { ohc_launch_stop(s); return false; }
    *out=o; return true;
}
bool ohc_launch_recovery_complete(ohc_launch_candidate *s,int64_t now) {
    ohc_launch_observation o={0};
    if(!ohc_launch_query(s,now,&o) || !o.original_execution_exited || !o.apple_jobs_restored ||
       !o.baseline_registered || !o.btstack_off_observed || !o.guard_finalized) return false;
    s->status=OHC_LAUNCH_RESTORED; return true;
}
bool ohc_launch_refresh(ohc_launch_candidate *s,int64_t now) {
    /* Recovery can complete after expiry; no worker/network lease is renewed.
     * This record is accepted only from the independent actor query. */
    return ohc_launch_recovery_complete(s,now);
}
bool ohc_launch_resume(ohc_launch_candidate *s,int fd,int64_t now) {
    if(!attach(s,fd,true,now))return false;
    /* Remain fenced even when an active owner is found. Only complete trusted
     * recovery observation permits the caller to request another launch. */
    return ohc_launch_refresh(s,now);
}
void ohc_launch_dispose(ohc_launch_candidate *s) {
    if(s->actor) {ohc_launch_stop(s);ohc_launch_platform_close(s->actor);s->actor=NULL;}
    /* Disposal cannot erase an unresolved launch fence. */
}
