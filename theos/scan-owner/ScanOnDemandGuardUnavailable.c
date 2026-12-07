#define _DARWIN_C_SOURCE 1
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

#ifdef OHC_GUARD_PRIVATE_STACK_EXEC
#include "ScanGuardExecCustody.h"
#include "ScanDevicePrivateStackRoot.h"
#include "ScanPrivateStackIssuer.h"
#include "ScanPrivateStackLifecycle.h"
#include "ScanOwnerExecRelease.h"
#include <fcntl.h>
#include <sys/socket.h>
#include <stdlib.h>
#include <sys/stat.h>
#include <unistd.h>

static ohc_private_stack_child stack_child;
static ohc_private_stack_start_pins stack_pins;
static ohc_stack_issuer_offer guard_offer;
static ohc_private_stack_owner_channel owner_publisher;
static int owner_ends[2]={-1,-1};
static uint8_t owner_hash[OHC_START_CDHASH_SIZE];
static int *stack_issuer_fd;
static bool (*stack_start_live)(void *);
static void *stack_start_context;

bool ohc_on_demand_guard_bind_stack(ohc_native_authority *a,ohc_guard_exec_custody *custody,
    bool (*start_live)(void *),void *context) {
    ohc_start_trust_policy policy;
    if(stack_issuer_fd || !custody || !start_live || custody->pins.binding.launch.deadline>INT64_MAX-60000 ||
       !ohc_on_demand_guard_recovery_ready(a,&custody->pins.binding) ||
       !ohc_start_trust_policy_load(&policy) || !ohc_private_stack_identity_self(&stack_pins.guard) ||
       memcmp(stack_pins.guard.code_hash,policy.hash[OHC_START_GUARD],OHC_START_CDHASH_SIZE) ||
       memcmp(stack_pins.guard.token,custody->pins.binding.launch.guard_token,sizeof(stack_pins.guard.token)) ||
       !ohc_private_stack_peer_identity_matches(custody->roles.fd[OHC_EXEC_STACK_ISSUER],&custody->launcher))return false;
    memcpy(owner_hash,policy.hash[OHC_START_OWNER],sizeof(owner_hash));
    stack_pins.transaction=(ohc_start_role_pin){.binding=custody->pins.binding,.attempt=custody->pins.attempt};
    memcpy(stack_pins.transaction.guard,custody->pins.guard_incarnation,16);
    memcpy(stack_pins.expected_daemon_hash,policy.hash[OHC_START_BTDAEMON],OHC_START_CDHASH_SIZE);
    guard_offer=(ohc_stack_issuer_offer){.tag=OHC_STACK_ISSUER_TAG,.session=custody->private_session,
        .roles={.transaction=stack_pins.transaction,.issuer=custody->launcher,.guard=stack_pins.guard,
                .observer=custody->observer,.recovery_not_after=custody->pins.binding.launch.deadline+60000}};
    stack_issuer_fd=&custody->roles.fd[OHC_EXEC_STACK_ISSUER];
    stack_start_live=start_live;
    stack_start_context=context;
    return true;
}
static bool original_stack_live(void *context,const ohc_private_stack_start_pins *pins) {
    const ohc_recovery_journal *journal=context;
    return pins->transaction.attempt==stack_pins.transaction.attempt &&
        !memcmp(pins->transaction.guard,stack_pins.transaction.guard,16) &&
        ohc_native_bindings_equal(&pins->transaction.binding,&stack_pins.transaction.binding) &&
        ohc_on_demand_guard_recovery_ready(original,&journal->last.binding) && stack_start_live(stack_start_context);
}
static void close_stack_issuer_copy(void) {
    if(stack_issuer_fd && *stack_issuer_fd>=0) {
        close(*stack_issuer_fd);
        *stack_issuer_fd=-1;
    }
}
static bool provision_stack(void *context,int fd,const ohc_private_stack_peer_identity *daemon,int64_t end) {
    ohc_recovery_journal *journal=context;
    const char activate=OHC_STACK_ACTIVATE,turn=OHC_STACK_OWNER_CHANNEL_TURN;
    close_stack_issuer_copy();
    guard_offer.roles.daemon=*daemon;
    close(owner_ends[1]);owner_ends[1]=-1;
    if(!ohc_stack_issuer_write(owner_ends[0],&turn,1,end) ||
       !ohc_stack_issuer_write(fd,&guard_offer,sizeof(guard_offer),end) ||
       !ohc_stack_issuer_marker(owner_ends[0],OHC_STACK_OWNER_CHANNEL_READY,end))return false;
    const int owner_fd=owner_ends[0];owner_ends[0]=-1;
    return ohc_private_stack_owner_channel_adopt_guard(&owner_publisher,owner_fd,&guard_offer.roles,owner_hash,true) &&
        ohc_stack_issuer_marker(fd,OHC_STACK_ADMITTED,end) &&
        ohc_private_stack_peer_identity_matches(fd,(void *)daemon) && original_stack_live(journal,&stack_pins) &&
        /* Fsync before any activation byte can reach the daemon. */
        ohc_on_demand_stack_grant_transport(journal) &&
        ohc_stack_issuer_write(fd,&activate,1,end) &&
        ohc_stack_issuer_marker(fd,OHC_STACK_LISTENING,end) &&
        ohc_private_stack_peer_identity_matches(fd,(void *)daemon);
}
static void close_owner_ends(void) {
    for(size_t i=0;i<2;i++)if(owner_ends[i]>=0) {close(owner_ends[i]);owner_ends[i]=-1;}
}
static bool load_stack(ohc_native_authority *a,ohc_recovery_journal *journal) {
    const ohc_private_stack_session *session=ohc_device_guard_private_session(a);
    char executable[PATH_MAX];
    struct stat program;
    if(!stack_issuer_fd || *stack_issuer_fd<0 || !session ||
       !realpath(OHC_DEVICE_STACK_DAEMON,executable) || lstat(executable,&program) ||
       !S_ISREG(program.st_mode) || program.st_uid!=0 || (program.st_mode&0022) || !(program.st_mode&S_IXUSR))return false;
    if(socketpair(AF_UNIX,SOCK_STREAM,0,owner_ends) || fcntl(owner_ends[0],F_SETFD,FD_CLOEXEC) ||
       fcntl(owner_ends[1],F_SETFD,FD_CLOEXEC)) {close_owner_ends();return false;}
    const ohc_private_stack_start_provider provider={.live=original_stack_live,.provision=provision_stack,
        .context=journal,.pass_issuer=true,.fence_transport=true,.issuer_fd=*stack_issuer_fd,.owner_channel_fd=owner_ends[1]};
    ohc_private_stack_peer_identity daemon;
    const bool loaded=ohc_private_stack_start(&stack_child,journal,session,executable,&stack_pins,provider,&daemon);
    close_stack_issuer_copy();
    close_owner_ends();
    if(!loaded)ohc_private_stack_owner_channel_close(&owner_publisher);
    return loaded;
}

bool ohc_native_authority_owner_release_source(ohc_native_authority *a,const ohc_recovery_journal *j,
    ohc_owner_release_source *out) {
    if(!out)return false;
    *out=(ohc_owner_release_source){0};
    if(a!=original || !j || stack_child.journal!=j || !owner_publisher.active ||
       !original_stack_live((void *)j,&stack_pins) ||
       !ohc_private_stack_owner_channel_can_publish(&owner_publisher,&stack_pins.transaction,j))return false;
    *out=(ohc_owner_release_source){.pin=stack_pins.transaction,.channel=&owner_publisher,
        .live=stack_start_live,.context=stack_start_context};
    return true;
}
#endif

bool ohc_on_demand_guard_effect(ohc_native_authority *a,ohc_recovery_journal *journal,ohc_native_effect effect) {
#ifdef OHC_GUARD_EXEC_CUSTODY
    if(!journal || !journal->writable || journal->failed || journal->last.intent!=(unsigned)effect+1 ||
       !ohc_on_demand_guard_recovery_ready(a,&journal->last.binding) ||
       memcmp(journal->last.guard_incarnation,recovery->guard,sizeof(recovery->guard)))return false;
    ohc_recovery_turn turn;
    switch(effect) {
#ifdef OHC_GUARD_PRIVATE_STACK_EXEC
        case OHC_N_LOAD_STACK:return load_stack(a,journal);
        case OHC_N_UNLOAD_STACK: {
            const int64_t now=ohc_lease_now(),deadline=journal->last.binding.launch.deadline;
            if(now<0 || now>INT64_MAX-2000 || deadline>INT64_MAX-60000 || now>=deadline+60000)return false;
            const int64_t end=now+2000<deadline+60000?now+2000:deadline+60000;
            ohc_private_stack_owner_channel_close(&owner_publisher);
            return ohc_private_stack_child_stop(&stack_child,journal,end);
        }
#endif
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

bool ohc_on_demand_guard_quiesce(ohc_native_authority *a) {
#ifdef OHC_GUARD_PRIVATE_STACK_EXEC
    if(a && a==original) {
        close_stack_issuer_copy();
        close_owner_ends();
        ohc_private_stack_owner_channel_close(&owner_publisher);
        const int64_t now=ohc_lease_now();
        if(now>=0 && now<=INT64_MAX-2000 && stack_child.attempted)
            return ohc_private_stack_child_quiesce(&stack_child,now+2000);
    }
#else
    (void)a;
#endif
    return false;
}
