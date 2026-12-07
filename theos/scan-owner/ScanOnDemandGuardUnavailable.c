#include "ScanOnDemandGuard.h"

#ifdef OHC_GUARD_EXEC_CUSTODY
#include "ScanLeaseChannel.h"
#include <limits.h>
#include <string.h>

static ohc_observer_channel *recovery;
static ohc_native_authority *original;

bool ohc_on_demand_guard_bind_recovery(ohc_native_authority *a,const ohc_native_binding *binding,
    ohc_observer_channel *channel) {
    ohc_native_binding expected;
    const int64_t now=ohc_lease_now();
    if(original || !a || !binding || !channel || !channel->verify_peer || now<0 ||
       !ohc_native_authority_binding(a,&expected) || !ohc_native_bindings_equal(binding,&expected) ||
       !ohc_native_bindings_equal(binding,&channel->binding) || now>=binding->launch.deadline) return false;
    const int64_t end=binding->launch.deadline;
    if(!ohc_observer_recovery_request(channel,OHC_RECOVERY_READY,end-now>1000?now+1000:end))return false;
    original=a;
    recovery=channel;
    return true;
}
#endif

bool ohc_on_demand_guard_recovery_ready(ohc_native_authority *a,const ohc_native_binding *binding) {
#ifdef OHC_GUARD_EXEC_CUSTODY
    return a && a==original && binding && recovery && recovery->active && recovery->verify_peer &&
        ohc_native_bindings_equal(binding,&recovery->binding) &&
        recovery->verify_peer(recovery->fd,recovery->peer_context);
#else
    (void)a;(void)binding;return false;
#endif
}

bool ohc_on_demand_guard_effect(ohc_native_authority *a,ohc_recovery_journal *journal,ohc_native_effect effect) {
#ifdef OHC_GUARD_EXEC_CUSTODY
    if(!journal || !journal->writable || journal->failed || journal->last.intent!=(unsigned)effect+1 ||
       !ohc_on_demand_guard_recovery_ready(a,&journal->last.binding) ||
       memcmp(journal->last.guard_incarnation,recovery->guard,sizeof(recovery->guard)))return false;
    ohc_recovery_turn turn;
    switch(effect) {
        case OHC_N_ARM:turn=OHC_RECOVERY_ARM;break;
        case OHC_N_FINALIZE:turn=OHC_RECOVERY_FINALIZE;break;
        case OHC_N_UNLOAD_DAEMON:turn=OHC_RECOVERY_UNLOAD_DAEMON;break;
        case OHC_N_UNLOAD_TOOL:turn=OHC_RECOVERY_UNLOAD_TOOL;break;
        case OHC_N_LOAD_DAEMON:turn=OHC_RECOVERY_LOAD_DAEMON;break;
        case OHC_N_LOAD_TOOL:turn=OHC_RECOVERY_LOAD_TOOL;break;
        default:return false;
    }
    int64_t end=journal->last.binding.launch.deadline;
    if(effect==OHC_N_FINALIZE || effect==OHC_N_LOAD_TOOL || effect==OHC_N_LOAD_DAEMON) {
        if(end>INT64_MAX-60000)return false;
        end+=60000;
    }
    const int64_t now=ohc_lease_now();
    if(now<0 || now>=end)return false;
    return ohc_observer_recovery_request(recovery,turn,end-now>12000?now+12000:end);
#else
    (void)a;(void)journal;(void)effect;return false;
#endif
}

bool ohc_on_demand_guard_quiesce(ohc_native_authority *a) {(void)a;return false;}
