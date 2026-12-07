#include "ScanRecoveryPreparation.h"
#include "ScanOnDemandJournal.h"
#include "ScanLeaseChannel.h"
#include <limits.h>

static bool sample(const ohc_recovery_source *source,const ohc_recovery_record *record,
    uint64_t query,ohc_on_demand_facts *facts) {
    const int64_t now=ohc_lease_now(),deadline=record->binding.launch.deadline;
    if(now<0 || now>=deadline || now>INT64_MAX-OHC_OBSERVER_WINDOW_MS)return false;
    const int64_t end=deadline-now>OHC_OBSERVER_WINDOW_MS?now+OHC_OBSERVER_WINDOW_MS:deadline;
    ohc_observer_reply reply={0};
    if(!source->matches(source->context,&record->binding,record->guard_incarnation) ||
       !source->collect(source->context,query,OHC_OBSERVE_PREARM,end,&reply) ||
       !source->matches(source->context,&record->binding,record->guard_incarnation))return false;
    const int64_t after=ohc_lease_now();
    if(after<now || after>=end || reply.sampled_at<now || reply.sampled_at>after || reply.cleanup_at)return false;
    const ohc_native_presence apple=ohc_on_demand_apple_services(&reply.sample);
    *facts=(ohc_on_demand_facts){.sample=reply.sample,.endpoint=reply.endpoint,
        .competing_session=reply.competing_session,.session_device=reply.session_device,
        .session_inode=reply.session_inode,.endpoint_inode=reply.endpoint_inode};
    return reply.apple_daemon_job==apple && reply.apple_tool_job==apple &&
        ohc_on_demand_facts_match(facts,&record->binding,record->guard_incarnation,query,OHC_OD_BEFORE_ARM);
}

bool ohc_recovery_prepare_current(int directory,const ohc_native_binding *binding,
    const uint8_t guard[16],ohc_observer_channel *channel) {
    ohc_recovery_source source;
    const int64_t now=ohc_lease_now();
    if(!binding || now<0 || now>=binding->launch.deadline || !channel || channel->last_query ||
       !channel->on_demand || !channel->verify_peer || !ohc_observer_channel_source(channel,&source) ||
       !source.matches(source.context,binding,guard))return false;
    ohc_recovery_journal journal;
    const ohc_recovery_open_result opened=ohc_recovery_journal_open(&journal,directory,binding,guard);
    ohc_on_demand_facts baseline,witness;
    /* The Observer does not receive turn 2 if the append or either fsync
     * fails, even if the failed append is visible to another reader. */
    const bool prepared=opened==OHC_R_FRESH && sample(&source,&journal.last,1,&baseline) &&
        ohc_on_demand_pin_baseline(&journal,&baseline,1) && sample(&source,&journal.last,2,&witness) &&
        ohc_on_demand_apple_baseline_matches(&journal.last,&witness.sample);
    ohc_recovery_journal_close(&journal);
    return prepared;
}
