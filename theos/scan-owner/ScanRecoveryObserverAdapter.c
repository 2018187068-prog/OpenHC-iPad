#include "ScanRecoveryObserverAdapter.h"
#include "ScanRecoveryJournal.h"
#include <string.h>

bool ohc_recovery_observer_init(ohc_recovery_observer *o, const ohc_recovery_source *source,
    const ohc_native_binding *binding, const uint8_t guard[16], ohc_adapter_clock clock, void *context) {
    if(!o || o->initialized || o->failed)return false;
    o->failed=true;
    if(!source || !source->context || !source->matches || !source->collect ||
       !binding || !ohc_guard_incarnation_valid(guard) || !clock)return false;
    ohc_recovery_record r={.binding=*binding,.sequence=1};
    memcpy(r.guard_incarnation,guard,16);
    uint8_t record[OHC_RECOVERY_RECORD_SIZE];
    if(!ohc_recovery_record_encode(&r,record) || !source->matches(source->context,binding,guard))return false;
    int64_t now=clock(context);
    if(now<0 || binding->launch.deadline<=now || binding->launch.deadline-now>OHC_LEASE_MAX_MS)return false;
    *o=(ohc_recovery_observer){.source=*source,.binding=*binding,.clock=clock,
        .clock_context=context,.last_now=now,.initialized=true};
    memcpy(o->guard,guard,16);return true;
}

static bool baseline(const ohc_native_sample *s) {
    return s->apple_jobs==OHC_N_PRESENT && s->apple_processes==OHC_N_PRESENT &&
        s->apple_btserver_le_job==OHC_N_PRESENT && s->stack_job==OHC_N_PRESENT &&
        s->recovery_helpers==OHC_N_ABSENT && s->off==OHC_N_OFF_OBSERVED;
}

static bool sample(ohc_recovery_observer *o, uint64_t query,
    ohc_observer_phase phase, bool foreground, ohc_native_sample *out) {
    if(out)memset(out,0,sizeof(*out));
    if(!o || !o->initialized || o->failed)return false;
    if(!out || o->collecting || query<=o->last_query ||
       (phase!=OHC_OBSERVE_PREARM && phase!=OHC_OBSERVE_RUNNING && phase!=OHC_OBSERVE_FINAL) ||
       (phase==OHC_OBSERVE_PREARM ? o->has_baseline : !o->has_baseline) ||
       (o->recovering && phase!=OHC_OBSERVE_FINAL))goto fail;
    o->collecting=true;
    if(!o->source.matches(o->source.context,&o->binding,o->guard))goto fail;
    const int64_t before=o->clock(o->clock_context);
    if(before<o->last_now || before>INT64_MAX-OHC_OBSERVER_WINDOW_MS)goto fail;
    int64_t limit=before+OHC_OBSERVER_WINDOW_MS;
    /* Cleanup queries must remain possible after the original lease expires.
     * Only PREARM is admission; RUNNING/FINAL convey facts, not permission. */
    if(phase==OHC_OBSERVE_PREARM && limit>o->binding.launch.deadline)limit=o->binding.launch.deadline;
    if(foreground) {
        const int64_t baseline_end=o->baseline_at>INT64_MAX-OHC_OBSERVER_WINDOW_MS ?
            INT64_MAX : o->baseline_at+OHC_OBSERVER_WINDOW_MS;
        if(limit>baseline_end)limit=baseline_end;
        if(limit>o->binding.launch.deadline)limit=o->binding.launch.deadline;
        /* A closed admission window need not destroy the recovery channel. */
        if(before>=limit) {o->collecting=false;return false;}
    }
    if(before>=limit)goto fail;
    o->last_query=query;
    ohc_observer_reply r={0};
    if(!o->source.collect(o->source.context,query,phase,limit,&r) ||
       !o->source.matches(o->source.context,&o->binding,o->guard))goto fail;
    const int64_t after=o->clock(o->clock_context);
    if(o->failed || after<before || after>=limit || r.sampled_at<before || r.sampled_at>after ||
       !ohc_native_sample_matches(&r.sample,&o->binding,o->guard,query))goto fail;
    if(phase==OHC_OBSERVE_PREARM) {
        if(!baseline(&r.sample) || r.sample.fence!=OHC_N_FENCE_PREARM ||
           r.sample.original!=OHC_N_NOT_STARTED || r.sample.stack_process!=OHC_N_PRESENT)goto fail;
        o->baseline_at=r.sampled_at;o->has_baseline=true;
    } else if(phase==OHC_OBSERVE_FINAL) {
        if(!baseline(&r.sample) || r.sample.fence!=OHC_N_FENCE_FINALIZED ||
           r.sample.original!=OHC_N_CHILD_EXITED || r.cleanup_at<=o->baseline_at ||
           r.cleanup_at>before || before-r.cleanup_at>=OHC_OBSERVER_WINDOW_MS || (o->recovering && r.cleanup_at!=o->cleanup_at))goto fail;
        o->cleanup_at=r.cleanup_at;o->recovering=true;
    } else if(r.sample.fence!=OHC_N_FENCE_ARMED)goto fail;
    o->last_now=after;o->collecting=false;
    if(foreground && r.sample.original!=OHC_N_CHILD_RUNNING)return false;
    *out=r.sample;return true;
fail:
    o->collecting=false;o->failed=true;return false;
}

bool ohc_recovery_observer_sample(ohc_recovery_observer *o, uint64_t query,
    ohc_observer_phase phase, ohc_native_sample *out) {
    return sample(o,query,phase,false,out);
}

bool ohc_recovery_observer_sample_foreground(ohc_recovery_observer *o, uint64_t query,
    ohc_native_sample *out) {
    return sample(o,query,OHC_OBSERVE_RUNNING,true,out);
}

bool ohc_recovery_observer_admits(const ohc_recovery_observer *o, const ohc_native_binding *b,
    const uint8_t guard[16], int64_t now) {
    return o && b && guard && o->initialized && o->has_baseline && !o->failed && !o->collecting &&
        !o->recovering && now>=o->last_now && now<b->launch.deadline &&
        now-o->baseline_at<OHC_OBSERVER_WINDOW_MS && !memcmp(guard,o->guard,16) &&
        ohc_native_bindings_equal(&o->binding,b) && o->source.matches(o->source.context,b,guard);
}
