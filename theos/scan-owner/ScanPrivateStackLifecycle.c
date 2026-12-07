#include "ScanPrivateStackLifecycle.h"
#include "ScanPrivateStackGuardChannel.h"
#include <limits.h>
#include <string.h>

#define OHC_STACK_START_WINDOW_MS 2000
#define OHC_STACK_FAILED_START_CLEANUP_MS 2000

static bool bound(const ohc_recovery_journal *j,const ohc_private_stack_start_pins *pins,
    ohc_recovery_child expected) {
    const ohc_recovery_record *r=&j->last;
    return j->writable && !j->failed && !r->revoked && r->absent_baseline_query &&
        r->state==OHC_N_RELEASE_STACK && r->intent==OHC_N_LOAD_STACK+1 &&
        r->child==OHC_R_NOT_STARTED && r->stack_child==expected && pins->transaction.attempt &&
        !memcmp(pins->transaction.guard,r->guard_incarnation,sizeof(r->guard_incarnation)) &&
        !memcmp(pins->guard.token,r->binding.launch.guard_token,sizeof(pins->guard.token)) &&
        ohc_native_bindings_equal(&pins->transaction.binding,&r->binding);
}

static bool current_since(int64_t start,int64_t cutoff) {
    const int64_t now=ohc_lease_now();return now>=start && now<cutoff;
}

bool ohc_private_stack_start(ohc_private_stack_child *child,ohc_recovery_journal *journal,
    const ohc_private_stack_session *session,const char *executable,
    const ohc_private_stack_start_pins *expected,ohc_private_stack_start_provider provider,
    ohc_private_stack_peer_identity *out) {
    if(!out)return false;
    *out=(ohc_private_stack_peer_identity){0};
    if(!child || child->attempted || !journal || !session || !expected ||
       !provider.live || !provider.provision)return false;
    const ohc_private_stack_start_pins pins=*expected;
    const int64_t start=ohc_lease_now(),work=pins.transaction.binding.launch.deadline;
    if(start<0 || work<=start || !bound(journal,&pins,OHC_R_NOT_STARTED))return false;
    const int64_t cutoff=work-start>OHC_STACK_START_WINDOW_MS?start+OHC_STACK_START_WINDOW_MS:work;
    ohc_private_stack_peer_identity self={0},daemon={0},confirmed={0};
    if(!ohc_private_stack_identity_self(&self) || !ohc_private_stack_peer_identity_equal(&self,&pins.guard) ||
       !provider.live(provider.context,&pins) || !current_since(start,cutoff) ||
#ifdef OHC_GUARD_PRIVATE_STACK_EXEC
       !(provider.fence_transport?
           (provider.pass_issuer && ohc_private_stack_child_spawn_blocked(child,journal,session,executable,provider.issuer_fd,provider.owner_channel_fd)):
           (provider.pass_issuer?ohc_private_stack_child_spawn_with_issuer(child,journal,session,executable,provider.issuer_fd):
               ohc_private_stack_child_spawn(child,journal,session,executable))) ||
#else
       !(provider.pass_issuer?ohc_private_stack_child_spawn_with_issuer(child,journal,session,executable,provider.issuer_fd):
           ohc_private_stack_child_spawn(child,journal,session,executable)) ||
#endif
       !ohc_private_stack_child_ready(child,cutoff) ||
       !ohc_private_stack_child_identity(child,pins.expected_daemon_hash,cutoff,&daemon) ||
       !provider.live(provider.context,&pins) || !current_since(start,cutoff) ||
       !bound(journal,&pins,OHC_R_RUNNING) || !ohc_private_stack_guard_channel_live(child->control) ||
       !provider.provision(provider.context,child->control,&daemon,cutoff) ||
       journal->last.stack_transport_blocked ||
       !provider.live(provider.context,&pins) || !current_since(start,cutoff) ||
       !bound(journal,&pins,OHC_R_RUNNING) || child->journal!=journal ||
       journal->last.stack_session_device!=session->device || journal->last.stack_session_inode!=session->inode ||
       !ohc_private_stack_child_identity(child,pins.expected_daemon_hash,cutoff,&confirmed) ||
       !ohc_private_stack_peer_identity_equal(&daemon,&confirmed) ||
       !ohc_private_stack_guard_channel_live(child->control)) {
        if(child->attempted) {
            const int64_t now=ohc_lease_now();
            const int64_t end=now>=0 && now<=INT64_MAX-OHC_STACK_FAILED_START_CLEANUP_MS?
                now+OHC_STACK_FAILED_START_CLEANUP_MS:now;
            /* Failed readiness/provision must not leave a borrowed control
             * channel open. Only our original direct child may be reaped;
             * the outstanding journal intent remains unresolved. */
            (void)ohc_private_stack_child_quiesce(child,end);
        }
        return false;
    }
    *out=daemon;return true;
}
