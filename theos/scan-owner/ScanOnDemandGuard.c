#if defined(__linux__) && !defined(_POSIX_C_SOURCE)
#define _POSIX_C_SOURCE 200809L
#endif
#include "ScanOnDemandGuard.h"
#include "ScanLeaseChannel.h"
#include "ScanStartDiagnostic.h"
#include <limits.h>
#include <string.h>

/* Briefly allow the last HCI power transition to settle after direct reap. */
#define OHC_OFF_SETTLE_MS 1500

static bool append(ohc_on_demand_guard *g,ohc_native_state state,ohc_recovery_child child,
    unsigned intent,bool revoked) {
    ohc_recovery_record r=g->journal->last;
    r.sequence++;r.state=state;r.child=child;r.intent=intent;r.revoked=revoked;
    return ohc_recovery_journal_write(g->journal,&r);
}
static bool fail(ohc_on_demand_guard *g) {
    g->failed=true;
    const ohc_recovery_record *r=&g->journal->last;
    if(r->state!=OHC_N_UNRESOLVED && r->state!=OHC_N_RESTORED) {
        ohc_recovery_record unresolved=*r;
        unresolved.sequence++;unresolved.state=OHC_N_UNRESOLVED;
        if(unresolved.stack_child==OHC_R_SPAWN_INTENT || unresolved.stack_child==OHC_R_RUNNING)
            unresolved.stack_child=OHC_R_CHILD_UNKNOWN;
        (void)ohc_recovery_journal_write(g->journal,&unresolved);
    }
    /* Do not replay a pending service effect. Quiesce only our direct child. */
    (void)ohc_native_fixed_quiesce(g->authority);
    (void)ohc_on_demand_guard_quiesce(g->authority);
    return false;
}
static bool bound(ohc_on_demand_guard *g) {
    ohc_native_binding actual;
    const ohc_recovery_record *r=&g->journal->last;
    return g->journal->writable && !g->journal->failed &&
        ohc_native_authority_binding(g->authority,&actual) && ohc_native_bindings_equal(&actual,&r->binding) &&
        g->observer.matches(g->observer.context,&r->binding,r->guard_incarnation);
}
static bool restore_apple_denied(const ohc_recovery_record *r,const char *reason) {
    if(r->state==OHC_N_RESTORE_APPLE)ohc_start_diagnostic("guard_restore_apple",reason,0);
    return false;
}
static bool observe(ohc_on_demand_guard *g,ohc_observer_phase phase,bool starting,
    ohc_on_demand_facts *f,ohc_observer_reply *details) {
    const ohc_recovery_record *r=&g->journal->last;
    if(g->query==UINT64_MAX || !bound(g))return restore_apple_denied(r,"sample_precheck");
    int64_t now=ohc_lease_now();
    if(now<0 || now>INT64_MAX-OHC_OBSERVER_WINDOW_MS)return restore_apple_denied(r,"sample_clock");
    const int64_t deadline=r->binding.launch.deadline;
    const int64_t cutoff=starting?deadline:deadline>INT64_MAX-60000?INT64_MAX:deadline+60000;
    int64_t end=now+OHC_OBSERVER_WINDOW_MS;
    if(end>cutoff)end=cutoff;
    if(now>=end)return restore_apple_denied(r,"sample_window_closed");
    uint64_t q=++g->query;
    ohc_observer_reply reply={0};
    if(!g->observer.collect(g->observer.context,q,phase,end,&reply))
        return restore_apple_denied(r,"observer_collect");
    if(!bound(g))return restore_apple_denied(r,"sample_post_binding");
    int64_t after=ohc_lease_now();
    if(after<now || after>=end || reply.sampled_at<now || reply.sampled_at>after ||
       (phase==OHC_OBSERVE_FINAL ? reply.cleanup_at<=0 || reply.cleanup_at>now ||
        now-reply.cleanup_at>=OHC_OBSERVER_WINDOW_MS : reply.cleanup_at!=0) ||
       !ohc_native_sample_matches(&reply.sample,&r->binding,r->guard_incarnation,q))
        return restore_apple_denied(r,"sample_freshness_or_binding");
    *f=(ohc_on_demand_facts){.sample=reply.sample,.endpoint=reply.endpoint,
        .session_device=reply.session_device,.session_inode=reply.session_inode,
        .endpoint_inode=reply.endpoint_inode,
        .competing_session=reply.competing_session};
    if(details)*details=reply;
    return true;
}
static bool effect_checked(ohc_on_demand_guard *g,ohc_native_effect e,bool *skipped) {
    if(skipped)*skipped=false;
    const ohc_recovery_record r=g->journal->last;
    const bool starting=r.state<OHC_N_WAIT_EXIT && e!=OHC_N_REVOKE;
    if(r.intent || !bound(g))return false;
    if(starting && !g->start_live(g->start_context)) {
        if(e==OHC_N_LOAD_STACK)ohc_start_diagnostic("guard_load_stack","start_live_before_intent",0);
        return false;
    }
    if(!append(g,r.state,e==OHC_N_START_ORIGINAL?OHC_R_SPAWN_INTENT:r.child,
        (unsigned)e+1,r.revoked || e==OHC_N_REVOKE))return false;
    const int64_t now=ohc_lease_now(),deadline=r.binding.launch.deadline;
    if(now<0 || !bound(g))return false;
    if(starting && (now>=deadline || !g->start_live(g->start_context))) {
        /* The serial Guard has not invoked the backend. Only settle this
         * unattempted intent; never infer it from a backend's failure. */
        if(e==OHC_N_UNLOAD_DAEMON || e==OHC_N_UNLOAD_TOOL ||
           (e==OHC_N_LOAD_STACK && r.stack_child==OHC_R_NOT_STARTED && !r.stack_session_inode)) {
            const bool cleared=append(g,r.state,r.child,0,r.revoked);
            if(skipped)*skipped=cleared;
            if(e==OHC_N_LOAD_STACK)ohc_start_diagnostic("guard_load_stack",
                now>=deadline?"preflight_deadline":"preflight_start_live",cleared?0:1);
        }
        return false;
    }
    if(e!=OHC_N_REVOKE && now>=deadline && now-deadline>=60000)return false;
    const bool direct=g->direct_owner && (e==OHC_N_START_ORIGINAL || e==OHC_N_REVOKE);
    if(!(direct?g->direct_owner(g->authority,g->journal,e):ohc_on_demand_guard_effect(g->authority,g->journal,e))) {
        /* Only the fixed direct executor can finish failed START this way.
         * On ambiguity or a failed checkpoint the intent remains outstanding. */
        const ohc_recovery_record *after=&g->journal->last;
        if(e==OHC_N_LOAD_STACK)ohc_start_diagnostic("guard_load_stack","backend_unconfirmed",0);
        return direct && e==OHC_N_START_ORIGINAL && bound(g) &&
            after->sequence==r.sequence+2 && after->state==OHC_N_WAIT_EXIT &&
            after->revoked && !after->intent &&
            (after->child==OHC_R_NOT_STARTED || after->child==OHC_R_EXITED);
    }
    /* The backend callback is not allowed to claim a stack effect merely by
     * returning success. LOAD_STACK must have pinned the session and recorded
     * RUNNING after its direct child was spawned; UNLOAD_STACK must record
     * EXITED only after this Guard reaped that same child. Otherwise leave the
     * intent outstanding and fail closed. */
    if(e==OHC_N_LOAD_STACK &&
       (g->journal->last.stack_child!=OHC_R_RUNNING || !g->journal->last.stack_session_inode))return false;
    if(e==OHC_N_UNLOAD_STACK && g->journal->last.stack_child!=OHC_R_EXITED)return false;
    /* Completing the journal intent is bookkeeping, not an independent
     * witness that ARM or FINALIZE occurred. The device backend stays gated. */
    return append(g,r.state,e==OHC_N_START_ORIGINAL?OHC_R_RUNNING:r.child,0,r.revoked || e==OHC_N_REVOKE);
}
static bool effect(ohc_on_demand_guard *g,ohc_native_effect e) {
    return effect_checked(g,e,NULL);
}
static bool checkpoint(ohc_on_demand_guard *g,const ohc_on_demand_facts *f,ohc_on_demand_checkpoint c) {
    const ohc_recovery_record *r=&g->journal->last;
    return ohc_on_demand_facts_match(f,&r->binding,r->guard_incarnation,g->query,c);
}
static bool advance(ohc_on_demand_guard *g,ohc_native_state state) {
    const ohc_recovery_record *r=&g->journal->last;
    return !r->intent && append(g,state,r->child,0,r->revoked);
}
static bool begin(ohc_on_demand_guard *g,ohc_recovery_journal *j,
    ohc_observer_channel *channel,ohc_native_authority *a,bool (*start_live)(void *),void *context,
    ohc_on_demand_owner_effect direct_owner,ohc_native_presence expected_baseline) {
    if(!g || g->journal || !j || !channel || !channel->active || !channel->on_demand || !a || !start_live ||
       !j->writable || j->failed || j->last.sequence!=1)return false;
    g->journal=j;g->authority=a;g->start_live=start_live;g->start_context=context;g->direct_owner=direct_owner;
    g->off_pending_since=-1;
    ohc_on_demand_facts f;
    if(!ohc_observer_channel_source(channel,&g->observer) ||
       !observe(g,OHC_OBSERVE_PREARM,true,&f,NULL) ||
       (expected_baseline!=OHC_N_UNKNOWN &&
           ohc_on_demand_apple_services(&f.sample)!=expected_baseline) ||
       ohc_native_fixed_original_state(a)!=OHC_N_NOT_STARTED ||
       !ohc_on_demand_pin_baseline(j,&f,g->query) || !effect(g,OHC_N_ARM) || !advance(g,OHC_N_RELEASE_APPLE))
        return fail(g);
    return true;
}
bool ohc_on_demand_guard_begin(ohc_on_demand_guard *g,ohc_recovery_journal *j,
    ohc_observer_channel *channel,ohc_native_authority *a,bool (*start_live)(void *),void *context) {
    return begin(g,j,channel,a,start_live,context,NULL,OHC_N_UNKNOWN);
}
bool ohc_on_demand_guard_begin_direct(ohc_on_demand_guard *g,ohc_recovery_journal *j,
    ohc_observer_channel *channel,ohc_native_authority *a,bool (*start_live)(void *),void *context,
    ohc_on_demand_owner_effect direct_owner,ohc_native_presence expected_baseline) {
    return direct_owner && begin(g,j,channel,a,start_live,context,direct_owner,expected_baseline);
}
/* Cleanup observes presence separately from controller OFF. Only a positively
 * attributed session endpoint may be removed; never clean a foreign endpoint. */
static bool stack_absent(const ohc_on_demand_guard *g,const ohc_on_demand_facts *f) {
    const ohc_recovery_record *r=&g->journal->last;
    return (r->stack_child==OHC_R_NOT_STARTED || r->stack_child==OHC_R_EXITED) &&
        f->sample.stack_job==OHC_N_ABSENT && f->sample.stack_process==OHC_N_ABSENT &&
        f->endpoint==OHC_OD_ENDPOINT_ABSENT && !f->session_device && !f->session_inode && !f->endpoint_inode &&
        f->sample.off==OHC_N_OFF_UNKNOWN;
}
static bool owned_stack(ohc_on_demand_guard *g,const ohc_on_demand_facts *f) {
    if(!g->journal->last.stack_endpoint_inode &&
       !ohc_on_demand_pin_stack_endpoint(g->journal,f))return false;
    return g->journal->last.stack_child==OHC_R_RUNNING &&
        f->sample.stack_job==OHC_N_ABSENT && f->sample.stack_process==OHC_N_PRESENT &&
        f->endpoint==OHC_OD_ENDPOINT_OWNED &&
        f->session_device==g->journal->last.stack_session_device &&
        f->session_inode==g->journal->last.stack_session_inode &&
        f->endpoint_inode==g->journal->last.stack_endpoint_inode;
}
bool ohc_on_demand_guard_observe_foreground(ohc_on_demand_guard *g,ohc_native_candidate *view,
    ohc_native_sample *sample) {
    if(!view || !sample)return false;
    *view=(ohc_native_candidate){0};*sample=(ohc_native_sample){0};
    if(!g || !g->journal || g->failed)return false;
    const ohc_recovery_record *r=&g->journal->last;
    ohc_on_demand_facts f;
    if(r->state!=OHC_N_ACTIVE || r->revoked || r->intent || r->child!=OHC_R_RUNNING ||
       !r->stack_endpoint_inode || !observe(g,OHC_OBSERVE_RUNNING,true,&f,NULL) ||
       f.sample.fence!=OHC_N_FENCE_ARMED || f.sample.original!=OHC_N_CHILD_RUNNING ||
       f.competing_session!=OHC_N_ABSENT || f.sample.recovery_helpers!=OHC_N_ABSENT ||
       !owned_stack(g,&f) || ohc_native_fixed_original_state(g->authority)!=OHC_N_CHILD_RUNNING)return false;
    view->authority=g->authority;view->state=OHC_N_ACTIVE;view->binding=r->binding;view->query=g->query;
    memcpy(view->guard_incarnation,r->guard_incarnation,sizeof(view->guard_incarnation));
    *sample=f.sample;
    return true;
}
static bool cancel_start(ohc_on_demand_guard *g) {
    return effect(g,OHC_N_REVOKE) && advance(g,OHC_N_WAIT_EXIT);
}
static bool release_apple(ohc_on_demand_guard *g) {
    if(g->journal->last.apple_baseline_absent)return advance(g,OHC_N_RELEASE_STACK);
    if(!effect(g,OHC_N_UNLOAD_DAEMON))return !g->journal->last.intent && cancel_start(g);
    g->daemon_unloaded=true;
    /* A cancellation between the two operations must retain the completed
     * first unload. An outstanding second intent remains fenced. */
    if(!effect(g,OHC_N_UNLOAD_TOOL))return !g->journal->last.intent && cancel_start(g);
    g->tool_unloaded=true;
    return advance(g,OHC_N_RELEASE_STACK);
}
static bool restore_apple(ohc_on_demand_guard *g,const ohc_observer_reply *details) {
    const ohc_recovery_record *record=&g->journal->last;
    if(ohc_on_demand_apple_baseline_matches(record,&details->sample))return true;
    if(record->apple_baseline_absent)return false;
    ohc_native_presence daemon=details->apple_daemon_job,tool=details->apple_tool_job;
    /* Coherent aggregate samples carry the same positive registration result.
     * For mixed samples require both exact job lookups, never UNKNOWN. */
    if(ohc_on_demand_apple_services(&details->sample)==OHC_N_ABSENT)
        daemon=tool=OHC_N_ABSENT;
    if(daemon==OHC_N_UNKNOWN || tool==OHC_N_UNKNOWN ||
       (daemon==OHC_N_ABSENT && !g->daemon_unloaded) || (tool==OHC_N_ABSENT && !g->tool_unloaded))return false;
    return (tool==OHC_N_PRESENT || effect(g,OHC_N_LOAD_TOOL)) &&
        (daemon==OHC_N_PRESENT || effect(g,OHC_N_LOAD_DAEMON));
}
/* Reuse the original states; VERIFY_BASELINE does not reload the old/shared
 * daemon in this branch. Grouped Apple effects still get separate intents. */
bool ohc_on_demand_guard_tick(ohc_on_demand_guard *g,bool stop) {
    if(!g || !g->journal || g->failed)return false;
    const ohc_recovery_record *r=&g->journal->last;
    if(r->state==OHC_N_RESTORED)return true;
    if(!bound(g) || !r->absent_baseline_query || r->intent) {
        (void)restore_apple_denied(r,"tick_journal_or_binding");
        return fail(g);
    }
    const int64_t now=ohc_lease_now();
    if(now<0) {
        (void)restore_apple_denied(r,"tick_clock");
        return fail(g);
    }
    ohc_native_child child=ohc_native_fixed_original_state(g->authority);
    if(r->state==OHC_N_ACTIVE && child!=OHC_N_CHILD_RUNNING)stop=true;
    if(r->state<OHC_N_WAIT_EXIT && (stop || now>=r->binding.launch.deadline)) {
        if(r->state==OHC_N_RELEASE_STACK)ohc_start_diagnostic("guard_load_stack",
            now>=r->binding.launch.deadline?"tick_deadline":"tick_stop",0);
        if(!effect(g,OHC_N_REVOKE) || !advance(g,OHC_N_WAIT_EXIT))return fail(g);
        return true;
    }
    if(r->state==OHC_N_WAIT_EXIT && child==OHC_N_CHILD_RUNNING) {
        if(now>=r->binding.launch.deadline && now-r->binding.launch.deadline>=60000)return fail(g);
        return true;
    }
    const bool final=r->state==OHC_N_VERIFY_FINAL;
    ohc_on_demand_facts f;
    ohc_observer_reply details;
    if(!observe(g,final?OHC_OBSERVE_FINAL:OHC_OBSERVE_RUNNING,r->state<OHC_N_WAIT_EXIT,&f,&details))return fail(g);
    if(r->state<OHC_N_ACTIVE && !g->start_live(g->start_context)) {
        if(r->state==OHC_N_RELEASE_STACK)ohc_start_diagnostic("guard_load_stack","sample_then_start_live",0);
        if(!effect(g,OHC_N_REVOKE) || !advance(g,OHC_N_WAIT_EXIT))return fail(g);
        return true;
    }
    /* The direct executor may durably record EXITED during the second
     * waitpid. Keep the pre-reap journal fact for the stale-sample branch. */
    const bool originally_running=r->child==OHC_R_RUNNING;
    child=ohc_native_fixed_original_state(g->authority);
    const char *sample_denial=NULL;
    if(f.sample.fence!=(final?OHC_N_FENCE_FINALIZED:OHC_N_FENCE_ARMED))sample_denial="sample_fence";
    else if(f.competing_session!=OHC_N_ABSENT)sample_denial="sample_competing_session";
    else if(f.sample.recovery_helpers!=OHC_N_ABSENT)sample_denial="sample_recovery_helpers";
    if(sample_denial) {
        (void)restore_apple_denied(r,sample_denial);
        return fail(g);
    }
    if(child!=f.sample.original) {
        /* The observer can sample RUNNING immediately before this Guard
         * reaps its direct child. Do not recover from that stale observation.
         * Revoke once and require a new independent EXITED observation. */
        if(f.sample.original!=OHC_N_CHILD_RUNNING || child!=OHC_N_CHILD_EXITED ||
           !originally_running) {
            (void)restore_apple_denied(r,"sample_owner_mismatch");
            return fail(g);
        }
        if(r->state==OHC_N_ACTIVE) {
            if(!effect(g,OHC_N_REVOKE) || !advance(g,OHC_N_WAIT_EXIT))return fail(g);
            return true;
        }
        if(r->state==OHC_N_WAIT_EXIT && (now<r->binding.launch.deadline ||
           now-r->binding.launch.deadline<60000))return true;
        return fail(g);
    }
    const bool quiet=(r->child==OHC_R_NOT_STARTED && child==OHC_N_NOT_STARTED) ||
        ((r->child==OHC_R_RUNNING || r->child==OHC_R_EXITED) && child==OHC_N_CHILD_EXITED);
    bool ok=false;
    switch(r->state) {
        case OHC_N_RELEASE_APPLE:
            ok=checkpoint(g,&f,OHC_OD_BEFORE_RELEASE_APPLE) && ohc_on_demand_apple_baseline_matches(r,&f.sample) &&
                release_apple(g);break;
        case OHC_N_RELEASE_STACK: {
            if(!checkpoint(g,&f,OHC_OD_BEFORE_LOAD)) {
                /* Live original Guard, no private daemon or Owner was started.
                 * Recovery will require fresh independent per-job observations. */
                ok=g->daemon_unloaded && f.sample.original==OHC_N_NOT_STARTED && stack_absent(g,&f) && cancel_start(g);
                ohc_start_diagnostic("guard_load_stack","before_load_checkpoint",ok?0:1);
                if(f.sample.apple_jobs!=OHC_N_ABSENT)
                    ohc_start_diagnostic("guard_before_load","apple_jobs",f.sample.apple_jobs);
                if(f.sample.apple_processes!=OHC_N_ABSENT)
                    ohc_start_diagnostic("guard_before_load","apple_processes",f.sample.apple_processes);
                if(f.sample.apple_btserver_le_job!=OHC_N_ABSENT)
                    ohc_start_diagnostic("guard_before_load","btserver_le_job",f.sample.apple_btserver_le_job);
                break;
            }
            bool skipped=false;
            if(effect_checked(g,OHC_N_LOAD_STACK,&skipped))ok=advance(g,OHC_N_START);
            else if(skipped)ok=cancel_start(g); /* Fresh observations still govern all recovery. */
            break;
        }
        case OHC_N_START:
            ok=checkpoint(g,&f,OHC_OD_BEFORE_OWNER) && owned_stack(g,&f) &&
                effect(g,OHC_N_START_ORIGINAL) &&
                (r->state==OHC_N_WAIT_EXIT || advance(g,OHC_N_ACTIVE));break;
        case OHC_N_ACTIVE:
            ok=child==OHC_N_CHILD_RUNNING && owned_stack(g,&f);break;
        case OHC_N_WAIT_EXIT:
            if(!quiet)break;
            if(r->child==OHC_R_RUNNING && !append(g,OHC_N_WAIT_EXIT,OHC_R_EXITED,0,true))break;
            if(stack_absent(g,&f)) {ok=advance(g,OHC_N_RESTORE_STACK_ABSENT);break;}
            if(!owned_stack(g,&f))break;
            /* Do not unload or restore from UNKNOWN. Allow only the SAME
             * authenticated listener, no baseline/intent/revocation changes,
             * with a fixed window that starts on the first quiet observation. */
            {
                const int64_t checked=ohc_lease_now();
                if(checked<now)break;
                if(g->off_pending_since<0)g->off_pending_since=checked;
                if(checked<g->off_pending_since || checked-g->off_pending_since>=OHC_OFF_SETTLE_MS)break;
                if(f.sample.off!=OHC_N_OFF_OBSERVED)return true;
            }
            ok=effect(g,OHC_N_UNLOAD_STACK) && advance(g,OHC_N_RESTORE_STACK_ABSENT);break;
        case OHC_N_RESTORE_STACK_ABSENT:
            /* No restore on unknown or residual stack state. Backend loads only
             * the fixed Apple services, idempotently, under the original fence. */
            ok=quiet && stack_absent(g,&f) && restore_apple(g,&details) &&
                advance(g,OHC_N_RESTORE_APPLE);break;
        case OHC_N_RESTORE_APPLE:
            if(!quiet)(void)restore_apple_denied(r,"owner_not_quiet");
            else if(!stack_absent(g,&f))(void)restore_apple_denied(r,"stack_not_absent");
            else if(!(ok=advance(g,OHC_N_VERIFY_BASELINE)))
                (void)restore_apple_denied(r,"verify_baseline_append");
            break;
        case OHC_N_VERIFY_BASELINE:
            ok=quiet && stack_absent(g,&f) && advance(g,OHC_N_VERIFY_OFF);break;
        case OHC_N_VERIFY_OFF:
            ok=ohc_on_demand_verify_recovery(g->journal,&f,g->query,child,OHC_OD_BEFORE_FINALIZE) &&
                effect(g,OHC_N_FINALIZE) && advance(g,OHC_N_VERIFY_FINAL);break;
        case OHC_N_VERIFY_FINAL:
            ok=ohc_on_demand_verify_recovery(g->journal,&f,g->query,child,OHC_OD_AFTER_FINALIZE) &&
                advance(g,OHC_N_RESTORED);break;
        default:break;
    }
    return ok || fail(g);
}
