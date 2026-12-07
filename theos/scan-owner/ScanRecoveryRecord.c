#include "ScanRecoveryJournal.h"
#include <string.h>
static void put64(uint8_t *p,uint64_t v) { for(unsigned i=0;i<8;i++)p[i]=(uint8_t)(v>>(8*i)); }
static uint64_t get64(const uint8_t *p) { uint64_t v=0;for(unsigned i=0;i<8;i++)v|=(uint64_t)p[i]<<(8*i);return v; }
static uint32_t crc(const uint8_t *p,size_t n) {
    uint32_t c=UINT32_MAX;
    for(size_t i=0;i<n;i++) { c^=p[i];for(unsigned j=0;j<8;j++)c=(c>>1)^((0u-(c&1))&0xedb88320u); }
    return ~c;
}
static bool any(const void *p,size_t n) {
    const uint8_t *b=p;uint8_t v=0;for(size_t i=0;i<n;i++)v|=b[i];return v!=0;
}
static bool valid(const ohc_recovery_record *r) {
    const ohc_launch_binding *l=&r->binding.launch;const ohc_video_binding *v=&r->binding.video;
    return r->sequence && r->sequence<=OHC_RECOVERY_MAX_RECORDS &&
        r->state>=OHC_N_NEW && r->state<=OHC_N_UNRESOLVED &&
        r->child>=OHC_R_NOT_STARTED && r->child<=OHC_R_CHILD_UNKNOWN &&
        r->stack_child>=OHC_R_NOT_STARTED && r->stack_child<=OHC_R_CHILD_UNKNOWN &&
        ((r->stack_child==OHC_R_NOT_STARTED && !r->stack_session_device && !r->stack_session_inode) ||
         (r->stack_child==OHC_R_CHILD_UNKNOWN) ||
         (r->stack_child>=OHC_R_SPAWN_INTENT && r->stack_session_inode)) &&
        (!r->stack_transport_blocked || (r->stack_session_inode && !r->stack_endpoint_inode &&
            (r->stack_child==OHC_R_SPAWN_INTENT || r->stack_child==OHC_R_RUNNING ||
             r->stack_child==OHC_R_CHILD_UNKNOWN) && r->intent==OHC_N_LOAD_STACK+1 &&
            (r->state==OHC_N_RELEASE_STACK || r->state==OHC_N_UNRESOLVED))) &&
        (!r->stack_endpoint_inode || (r->stack_session_inode && r->stack_child>=OHC_R_RUNNING)) &&
        (!r->apple_baseline_absent || (r->absent_baseline_query &&
            r->intent!=OHC_N_UNLOAD_DAEMON+1 && r->intent!=OHC_N_UNLOAD_TOOL+1 &&
            r->intent!=OHC_N_LOAD_TOOL+1 && r->intent!=OHC_N_LOAD_DAEMON+1)) &&
        (!r->absent_baseline_query || r->state!=OHC_N_ACTIVE || r->legacy_stack_unknown ||
         r->legacy_endpoint_unknown || r->stack_endpoint_inode) &&
        r->intent<=OHC_N_EFFECT_COUNT && any(r->guard_incarnation,16) &&
        l->generation && l->policy_epoch && l->connection && l->deadline>0 &&
        any(l->instance,16) && any(l->caller_token,32) && any(l->guard_token,32) &&
        memcmp(l->caller_token,l->guard_token,32) && any(v->peer,32) && any(v->profile,32) &&
        !memcmp(l->instance,v->instance,16) && l->generation==v->generation && l->deadline==v->deadline &&
        (r->state<OHC_N_WAIT_EXIT || r->state>OHC_N_RESTORED || r->revoked) &&
        (!r->absent_baseline_query || (r->sequence>1 &&
            (r->child!=OHC_R_NOT_STARTED || r->intent!=OHC_N_START_ORIGINAL+1) &&
            (r->state!=OHC_N_ACTIVE || r->child==OHC_R_RUNNING || r->child==OHC_R_EXITED))) &&
        (r->state!=OHC_N_RESTORED || (r->revoked && !r->intent &&
            (r->child==OHC_R_EXITED || (r->absent_baseline_query && r->child==OHC_R_NOT_STARTED)) &&
            (r->stack_child==OHC_R_EXITED || r->stack_child==OHC_R_NOT_STARTED ||
             (r->absent_baseline_query && r->legacy_stack_unknown && r->stack_child==OHC_R_CHILD_UNKNOWN))));
}
bool ohc_recovery_record_encode(const ohc_recovery_record *r,uint8_t out[OHC_RECOVERY_RECORD_SIZE]) {
    /* Legacy status exists only while decoding old bytes. Never let a v2
     * unknown be reserialized as v3, which would falsely label it as a new
     * custody failure (or drop the legacy distinction). */
    if(!r || !out || r->legacy_stack_unknown || r->legacy_endpoint_unknown || !valid(r))return false;
    memset(out,0,OHC_RECOVERY_RECORD_SIZE);
    memcpy(out,r->stack_transport_blocked?"OHCRJ006":r->apple_baseline_absent?"OHCRJ005":"OHCRJ004",8);
    if(r->stack_transport_blocked)out[245]=r->apple_baseline_absent?1:0;
    put64(out+8,r->sequence);memcpy(out+16,r->binding.launch.instance,16);
    for(unsigned i=0;i<8;i++) {
        for(unsigned j=0;j<4;j++) {
            out[32+4*i+j]=(uint8_t)(r->binding.launch.caller_token[i]>>(8*j));
            out[64+4*i+j]=(uint8_t)(r->binding.launch.guard_token[i]>>(8*j));
        }
    }
    put64(out+96,r->binding.launch.generation);put64(out+104,r->binding.launch.policy_epoch);
    put64(out+112,r->binding.launch.connection);put64(out+120,(uint64_t)r->binding.launch.deadline);
    memcpy(out+128,r->binding.video.peer,32);memcpy(out+160,r->binding.video.profile,32);
    memcpy(out+192,r->guard_incarnation,16);out[208]=(uint8_t)r->state;
    out[209]=(uint8_t)r->child;out[210]=(uint8_t)r->intent;out[211]=r->revoked?1:0;
    put64(out+212,r->absent_baseline_query);
    out[220]=(uint8_t)r->stack_child;put64(out+221,r->stack_session_device);
    put64(out+229,r->stack_session_inode);put64(out+237,r->stack_endpoint_inode);
    uint32_t c=crc(out,252);for(unsigned i=0;i<4;i++)out[252+i]=(uint8_t)(c>>(8*i));
    return true;
}
bool ohc_recovery_record_decode(ohc_recovery_record *out,const uint8_t in[OHC_RECOVERY_RECORD_SIZE]) {
    if(!out || !in || get64(in+120)>INT64_MAX || in[211]>1)return false;
    const bool v6=!memcmp(in,"OHCRJ006",8);
    const bool v5=!memcmp(in,"OHCRJ005",8);
    const bool v4=!memcmp(in,"OHCRJ004",8);
    const bool v3=!memcmp(in,"OHCRJ003",8);
    const bool v2=!memcmp(in,"OHCRJ002",8);
    const bool v1=!memcmp(in,"OHCRJ001",8);
    if(!v1 && !v2 && !v3 && !v4 && !v5 && !v6)return false;
    const uint64_t baseline=get64(in+212);
    if((v1 && baseline) || (v2 && !baseline))return false;
    uint32_t c=0;for(unsigned i=0;i<4;i++)c|=(uint32_t)in[252+i]<<(8*i);
    if(c!=crc(in,252))return false;
    if(v6){if(in[245]>1)return false;for(unsigned i=246;i<252;i++)if(in[i])return false;}
    else if(v4 || v5){for(unsigned i=245;i<252;i++)if(in[i])return false;}
    else if(v3){for(unsigned i=237;i<252;i++)if(in[i])return false;}
    else for(unsigned i=220;i<252;i++)if(in[i])return false;
    ohc_recovery_record r={0};r.sequence=get64(in+8);memcpy(r.binding.launch.instance,in+16,16);
    for(unsigned i=0;i<8;i++)for(unsigned j=0;j<4;j++) {
        r.binding.launch.caller_token[i]|=(uint32_t)in[32+4*i+j]<<(8*j);
        r.binding.launch.guard_token[i]|=(uint32_t)in[64+4*i+j]<<(8*j);
    }
    r.binding.launch.generation=get64(in+96);r.binding.launch.policy_epoch=get64(in+104);
    r.binding.launch.connection=get64(in+112);r.binding.launch.deadline=(int64_t)get64(in+120);
    memcpy(r.binding.video.instance,r.binding.launch.instance,16);
    r.binding.video.generation=r.binding.launch.generation;r.binding.video.deadline=r.binding.launch.deadline;
    memcpy(r.binding.video.peer,in+128,32);memcpy(r.binding.video.profile,in+160,32);
    memcpy(r.guard_incarnation,in+192,16);r.state=(ohc_native_state)in[208];
    r.child=(ohc_recovery_child)in[209];r.intent=in[210];r.revoked=in[211]!=0;r.absent_baseline_query=baseline;
    r.apple_baseline_absent=v5 || (v6 && in[245]);
    r.stack_transport_blocked=v6;
    if(v6 || v5 || v4 || v3){r.stack_child=(ohc_recovery_child)in[220];r.stack_session_device=get64(in+221);r.stack_session_inode=get64(in+229);
        r.stack_endpoint_inode=(v4 || v5 || v6)?get64(in+237):0;
        r.legacy_endpoint_unknown=v3 && r.stack_child!=OHC_R_NOT_STARTED;
    }
    else { r.stack_child=baseline?OHC_R_CHILD_UNKNOWN:OHC_R_NOT_STARTED;
        r.legacy_stack_unknown=v2 && baseline;
    }
    if(!valid(&r))return false;
    *out=r;return true;
}
bool ohc_recovery_record_follows(const ohc_recovery_record *a,const ohc_recovery_record *b) {
    if(!a || !b || !valid(a) || !valid(b) || b->sequence!=a->sequence+1 ||
       !ohc_native_bindings_equal(&a->binding,&b->binding) ||
       memcmp(a->guard_incarnation,b->guard_incarnation,16) ||
       (a->revoked&&!b->revoked) || a->state==OHC_N_RESTORED ||
       (a->state==OHC_N_UNRESOLVED && b->state!=OHC_N_UNRESOLVED))return false;
    if(a->absent_baseline_query!=b->absent_baseline_query) {
        /* OHCRJ001 -> OHCRJ002 is a valid historical baseline pin. The
         * decoded OHCRJ002 record has legacy_stack_unknown because v2 had no
         * BTstack custody fields; do not route this edge through the v3
         * UNKNOWN/unresolved rule below. */
        return a->sequence==1 && !a->absent_baseline_query && b->absent_baseline_query &&
            a->state==OHC_N_NEW && b->state==OHC_N_NEW && a->child==OHC_R_NOT_STARTED &&
            b->child==OHC_R_NOT_STARTED && !a->intent && !b->intent && !a->revoked && !b->revoked &&
            !a->stack_session_device && !a->stack_session_inode &&
            !b->stack_session_device && !b->stack_session_inode && !b->stack_endpoint_inode &&
            a->stack_child==OHC_R_NOT_STARTED && !a->legacy_stack_unknown &&
            ((b->stack_child==OHC_R_CHILD_UNKNOWN && b->legacy_stack_unknown) ||
             (b->stack_child==OHC_R_NOT_STARTED && !b->legacy_stack_unknown));
    }
    if(a->apple_baseline_absent!=b->apple_baseline_absent)return false;
    if(a->stack_endpoint_inode && a->stack_endpoint_inode!=b->stack_endpoint_inode)return false;
    if(a->legacy_endpoint_unknown!=b->legacy_endpoint_unknown)return false;
    if(!a->stack_endpoint_inode && b->stack_endpoint_inode &&
       (a->state!=b->state || (a->state!=OHC_N_START && a->state!=OHC_N_WAIT_EXIT) ||
        a->intent || b->intent || a->child!=OHC_R_NOT_STARTED || b->child!=a->child ||
        a->stack_child!=OHC_R_RUNNING || b->stack_child!=OHC_R_RUNNING ||
        a->stack_session_device!=b->stack_session_device || a->stack_session_inode!=b->stack_session_inode))return false;
    /* The on-demand direct executor can durably abort START only after
     * proving no spawn was attempted or no release was attempted and waitpid
     * reaped its own child. Never carry this exception into shared recovery. */
    if(a->absent_baseline_query && !a->legacy_stack_unknown && !b->legacy_stack_unknown &&
       a->state==OHC_N_START && a->child==OHC_R_SPAWN_INTENT &&
       a->intent==OHC_N_START_ORIGINAL+1 && !a->revoked &&
       b->state==OHC_N_WAIT_EXIT && b->revoked && !b->intent &&
       (b->child==OHC_R_NOT_STARTED || b->child==OHC_R_EXITED) &&
       a->stack_child==OHC_R_RUNNING && b->stack_child==a->stack_child &&
       !a->legacy_endpoint_unknown && a->stack_endpoint_inode &&
       a->stack_session_device==b->stack_session_device &&
       a->stack_session_inode==b->stack_session_inode)return true;
    /* Do not replace an uncompleted v2 effect with another intent or let a
     * state-only checkpoint erase it. Completion stays at its original state. */
    if(b->absent_baseline_query && a->intent &&
       ((b->intent && b->intent!=a->intent) || (!b->intent && b->state!=a->state)))return false;
    if(a->stack_transport_blocked!=b->stack_transport_blocked &&
       (b->stack_transport_blocked?
        !(a->stack_child==OHC_R_NOT_STARTED && b->stack_child==OHC_R_SPAWN_INTENT &&
          a->state==OHC_N_RELEASE_STACK && a->intent==OHC_N_LOAD_STACK+1):
        !(a->state==OHC_N_RELEASE_STACK && b->state==a->state && !a->revoked && !b->revoked &&
          a->intent==OHC_N_LOAD_STACK+1 && b->intent==a->intent &&
          a->stack_child==OHC_R_RUNNING && b->stack_child==a->stack_child)))return false;
    if(a->stack_child==OHC_R_CHILD_UNKNOWN &&
       (b->stack_child!=OHC_R_CHILD_UNKNOWN ||
        b->stack_session_device!=a->stack_session_device ||
        b->stack_session_inode!=a->stack_session_inode ||
        (a->legacy_stack_unknown ? !b->legacy_stack_unknown : b->state!=OHC_N_UNRESOLVED)))return false;
    if((a->stack_session_device || a->stack_session_inode) &&
       (a->stack_session_device!=b->stack_session_device || a->stack_session_inode!=b->stack_session_inode))return false;
    if(a->stack_child==OHC_R_NOT_STARTED && b->stack_child==OHC_R_SPAWN_INTENT &&
       (!a->absent_baseline_query || !b->stack_session_inode || a->intent!=OHC_N_LOAD_STACK+1 ||
        b->intent!=a->intent || a->state!=OHC_N_RELEASE_STACK || b->state!=a->state || a->revoked || b->revoked))return false;
    if(a->stack_child==OHC_R_SPAWN_INTENT && b->stack_child==OHC_R_RUNNING &&
       (a->intent!=OHC_N_LOAD_STACK+1 || b->intent!=a->intent || a->state!=OHC_N_RELEASE_STACK ||
        b->state!=a->state || a->revoked || b->revoked))return false;
    if(a->stack_child==OHC_R_RUNNING && b->stack_child==OHC_R_EXITED &&
       (a->intent!=OHC_N_UNLOAD_STACK+1 || b->intent!=a->intent || a->state!=OHC_N_WAIT_EXIT ||
        b->state!=a->state || !b->revoked))return false;
    if(a->stack_child==OHC_R_NOT_STARTED && b->stack_child!=OHC_R_NOT_STARTED &&
       b->stack_child!=OHC_R_SPAWN_INTENT && b->stack_child!=OHC_R_CHILD_UNKNOWN)return false;
    if(a->stack_child==OHC_R_SPAWN_INTENT && b->stack_child!=OHC_R_SPAWN_INTENT &&
       b->stack_child!=OHC_R_RUNNING && b->stack_child!=OHC_R_CHILD_UNKNOWN)return false;
    if(a->stack_child==OHC_R_RUNNING && b->stack_child!=OHC_R_RUNNING &&
       b->stack_child!=OHC_R_EXITED && b->stack_child!=OHC_R_CHILD_UNKNOWN)return false;
    if(b->stack_child<a->stack_child && b->stack_child!=OHC_R_CHILD_UNKNOWN)return false;
    if(b->stack_child==OHC_R_CHILD_UNKNOWN && !b->legacy_stack_unknown &&
       b->state!=OHC_N_UNRESOLVED)return false;
    if(b->absent_baseline_query && a->child!=b->child && b->child!=OHC_R_CHILD_UNKNOWN) {
        if(b->child==OHC_R_SPAWN_INTENT && (a->intent || b->intent!=OHC_N_START_ORIGINAL+1 ||
            a->state!=OHC_N_START || b->state!=OHC_N_START || a->revoked || b->revoked))return false;
        if(b->child==OHC_R_RUNNING && (a->intent!=OHC_N_START_ORIGINAL+1 || b->intent ||
            a->state!=OHC_N_START || b->state!=OHC_N_START || a->revoked || b->revoked))return false;
    }
    if(a->child==OHC_R_CHILD_UNKNOWN)return b->child==OHC_R_CHILD_UNKNOWN && b->state==OHC_N_UNRESOLVED;
    if(b->child<a->child || (b->child==OHC_R_EXITED && a->child!=OHC_R_RUNNING && a->child!=OHC_R_EXITED))return false;
    if(a->child==OHC_R_NOT_STARTED && b->child!=OHC_R_NOT_STARTED && b->child!=OHC_R_SPAWN_INTENT &&
       b->child!=OHC_R_CHILD_UNKNOWN)return false;
    if(a->child==OHC_R_SPAWN_INTENT && b->child!=OHC_R_SPAWN_INTENT && b->child!=OHC_R_RUNNING &&
       b->child!=OHC_R_CHILD_UNKNOWN)return false;
    if(b->state==OHC_N_RESTORED && a->state!=OHC_N_VERIFY_FINAL)return false;
    /* State progresses once per checkpoint; effects can add same-state records.
     * Stop may jump to WAIT_EXIT, failures to UNRESOLVED. */
    return b->state==OHC_N_UNRESOLVED || b->state==a->state ||
        b->state==a->state+1 ||
        (a->state<OHC_N_WAIT_EXIT && b->state==OHC_N_WAIT_EXIT && b->revoked);
}
