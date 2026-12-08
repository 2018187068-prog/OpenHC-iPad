#define _DARWIN_C_SOURCE 1
#include "ScanFixedLauncherCustody.h"
#include "ScanStartDiagnostic.h"
#include "ScanFixedLauncherForeground.h"
#include "ScanGuardExecCustody.h"
#include "ScanLeaseChannel.h"
#include "ScanPrivateStackIssuer.h"
#include <errno.h>
#include <fcntl.h>
#include <signal.h>
#include <syslog.h>
#include <spawn.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

#define OHC_FIXED_CUSTODY_GUARD "/var/jb/usr/libexec/openhc-owner-candidate/openhc-native-guard"

static bool spawn_guard(int fd,pid_t *child,int64_t deadline) {
    const int source=fcntl(fd,F_DUPFD_CLOEXEC,OHC_GUARD_PINS_FD+1);
    if(source<0)return false;
    posix_spawn_file_actions_t actions;
    posix_spawnattr_t attr;
    const bool own_actions=posix_spawn_file_actions_init(&actions)==0;
    const bool own_attr=posix_spawnattr_init(&attr)==0;
    sigset_t clear,defaults;
    sigemptyset(&clear);sigemptyset(&defaults);
    sigaddset(&defaults,SIGPIPE);sigaddset(&defaults,SIGTERM);sigaddset(&defaults,SIGCHLD);
    bool ok=own_actions && own_attr &&
        !posix_spawnattr_setflags(&attr,POSIX_SPAWN_CLOEXEC_DEFAULT|POSIX_SPAWN_SETSIGDEF|POSIX_SPAWN_SETSIGMASK) &&
        !posix_spawnattr_setsigdefault(&attr,&defaults) && !posix_spawnattr_setsigmask(&attr,&clear) &&
        !posix_spawn_file_actions_adddup2(&actions,source,OHC_GUARD_PINS_FD);
    for(int i=0;ok && i<=2;i++)ok=!posix_spawn_file_actions_addopen(&actions,i,"/dev/null",i?O_WRONLY:O_RDONLY,0);
    char path[]=OHC_FIXED_CUSTODY_GUARD;
    char *const argv[]={path,NULL},*const environment[]={NULL};
    const int64_t now=ohc_lease_now();
    pid_t spawned=-1;
    if(ok)ok=now>=0 && now<deadline && !posix_spawn(&spawned,path,&actions,&attr,argv,environment) && spawned>0;
    if(ok)*child=spawned; /* No wait relation inferred from an error output. */
    if(own_attr)posix_spawnattr_destroy(&attr);
    if(own_actions)posix_spawn_file_actions_destroy(&actions);
    close(source);
    return ok;
}
static bool wait_guard(pid_t child,int64_t deadline,bool ever_offered,bool *guard_reaped) {
    *guard_reaped=false;
    if(child<=0)return false;
    const int64_t begin=ohc_lease_now();
    const struct timespec turn={.tv_nsec=20000000};
    for(;;) {
        int status=0;
        const pid_t reaped=waitpid(child,&status,WNOHANG);
        if(reaped==child) {
            *guard_reaped=true;
            return WIFEXITED(status) && WEXITSTATUS(status)==0;
        }
        if(reaped<0 && errno!=EINTR)return false;
        const int64_t now=ohc_lease_now();
        if(begin<0 || now<begin || (ever_offered?(now>=deadline && now-deadline>=61000):now-begin>=3000))return false;
        (void)nanosleep(&turn,NULL);
    }
}
static bool live(ohc_native_authority *a,ohc_start_role_issuer *issuer,const ohc_start_role_pin *pin) {
    return ohc_start_role_issuer_pinned(issuer,a,pin) && ohc_start_role_issuer_refresh(issuer);
}

/* The signed policy and captured exec already pin both actors. The launcher
 * owns these new endpoints and transfers the publisher only in the original
 * Guard custody offer. This does not create or extend native authority. */
static bool prepare_foreground(const ohc_guard_exec_bootstrap *bootstrap,
    ohc_native_authority *authority,ohc_start_role_issuer *issuer,const ohc_start_role_pin *pin,
    ohc_fixed_launcher_foreground_input *input) {
    if(!bootstrap->captured || !ohc_guard_provision_pins_valid(&bootstrap->final,ohc_lease_now()) ||
       !live(authority,issuer,pin))return false;
    int ends[2];
    if(socketpair(AF_UNIX,SOCK_STREAM,0,ends))return false;
    input->proof.fd=ends[0];
    input->publisher=ends[1];
    if(!ohc_guard_foreground_prepare(ends[0]) || !ohc_guard_foreground_prepare(ends[1]) ||
       mach_port_allocate(mach_task_self(),MACH_PORT_RIGHT_RECEIVE,&input->receive)!=KERN_SUCCESS) {
        ohc_fixed_launcher_input_close(input);
        return false;
    }
    input->proof.pin=(ohc_guard_foreground_pin){.guard=bootstrap->final,.deadline_ns=bootstrap->deadline_ns};
    memcpy(input->sender.val,bootstrap->caller.token,sizeof(input->sender.val));
    memcpy(input->identity.hash,bootstrap->caller.code_hash,sizeof(input->identity.hash));
    input->identity.configured=true;
    if(!ohc_guard_foreground_offer_issuer(input->proof.fd,&input->proof.pin)) {
        ohc_fixed_launcher_input_close(input);
        return false;
    }
    return true;
}
bool ohc_fixed_launcher_run_exec_custody(void) {
    /* The dedicated single-transaction launcher, not a long-lived daemon. */
    static bool attempted;
    if(attempted)return false;
    attempted=true;
    ohc_start_trust_policy policy;
    if(!ohc_start_trust_policy_load(&policy)) {
        syslog(LOG_NOTICE,"OPENHC_START_LAUNCHER_POLICY_DENIED");
        ohc_start_diagnostic("launcher","policy_load",0);
        return false;
    }
    ohc_guard_provision_pins draft={0},sealed={0};
    uint32_t caller[8]={0};uint64_t ns=0;
    ohc_native_presence bluetooth_baseline=OHC_N_UNKNOWN;
    ohc_device_start_ingress *ingress=ohc_device_start_ingress_take(&policy,&draft,caller,&ns,&bluetooth_baseline);
    if(!ingress) {syslog(LOG_NOTICE,"OPENHC_START_LAUNCHER_INGRESS_DENIED");return false;}
    ohc_guard_exec_bootstrap b={0};
    ohc_fixed_launcher_foreground foreground={0};
    ohc_fixed_launcher_foreground_input input=OHC_FIXED_LAUNCHER_INPUT_EMPTY;
    ohc_guard_exec_roles custody=OHC_GUARD_EXEC_ROLES_EMPTY;
    ohc_start_role_issuer *retained=NULL;
    int pair[2]={-1,-1},stack[2]={-1,-1};pid_t child=-1;
    int stack_journal=-1;bool stack_issued=false;
    bool offered=false,consumed=false;
    const char *phase="GUARD_SPAWN";
    if(!ohc_guard_exec_begin(&b,&policy,caller,&draft,ns) || socketpair(AF_UNIX,SOCK_STREAM,0,pair) ||
       fcntl(pair[0],F_SETFD,FD_CLOEXEC)<0 || fcntl(pair[1],F_SETFD,FD_CLOEXEC)<0 ||
       !spawn_guard(pair[1],&child,draft.binding.launch.deadline))goto end;
    close(pair[1]);pair[1]=-1;
    phase="GUARD_CAPTURE";
    if(!ohc_guard_exec_capture(&b,pair[0],child,&sealed))goto end;
    phase="ORIGINAL_ROLE_BIND";
    ohc_private_stack_peer_identity observer={0};
    ohc_native_authority *a=ohc_device_start_ingress_finalize(ingress,&sealed,&b.guard,&observer);
    ohc_start_role_pin pin={.attempt=sealed.attempt,.binding=sealed.binding},issued={0};
    memcpy(pin.guard,sealed.guard_incarnation,sizeof(pin.guard));
    ohc_start_role_issuer *issuer=a?ohc_native_authority_start_roles(a,&issued):NULL;
    if(!live(a,issuer,&pin) || issued.attempt!=pin.attempt || memcmp(issued.guard,pin.guard,sizeof(pin.guard)) ||
       !ohc_native_bindings_equal(&pin.binding,&issued.binding) || !ohc_start_role_issuer_retain(issuer))goto end;
    retained=issuer;
    phase="FOREGROUND_PREPARE";
    if(!prepare_foreground(&b,a,issuer,&pin,&input) ||
       !ohc_fixed_launcher_foreground_adopt(&foreground,a,issuer,&pin,&input))goto end;
    phase="ROLE_TRANSFER_PREPARE";
    ohc_start_guard_roles guard=ohc_start_role_take_guard(issuer,a,&pin);
    if(guard.pins_fd<0) {ohc_start_guard_roles_close(&guard);goto end;}
    custody.fd[OHC_EXEC_OBSERVER]=guard.observer;guard.observer=-1;
    custody.fd[OHC_EXEC_GUARD_LEASE]=guard.lease;guard.lease=-1;
    /* The compatibility issuer copy was created AFTER post-exec binding.
     * Never deliver it through the old Guard entry. */
    ohc_start_guard_roles_close(&guard);
    ohc_start_owner_roles owner=ohc_start_role_take_owner(issuer,a,&pin);
    custody.fd[OHC_EXEC_OWNER_CTL]=owner.control;custody.fd[OHC_EXEC_OWNER_MEDIA]=owner.media;
    custody.fd[OHC_EXEC_OWNER_LEASE]=owner.lease;
    custody.fd[OHC_EXEC_PUBLISHER]=ohc_fixed_launcher_foreground_take_publisher(&foreground);
    if(owner.lease<0 || custody.fd[OHC_EXEC_PUBLISHER]<0 || !live(a,issuer,&pin))goto end;
    ohc_private_stack_session_pin private_session;
    custody.fd[OHC_EXEC_RECOVERY_DIRECTORY]=ohc_device_start_ingress_begin_guard_offer(ingress,&private_session);
    if(custody.fd[OHC_EXEC_RECOVERY_DIRECTORY]<0 ||
       (stack_journal=fcntl(custody.fd[OHC_EXEC_RECOVERY_DIRECTORY],F_DUPFD_CLOEXEC,9))<0 ||
       socketpair(AF_UNIX,SOCK_STREAM,0,stack) || fcntl(stack[0],F_SETFD,FD_CLOEXEC) ||
       fcntl(stack[1],F_SETFD,FD_CLOEXEC) || pin.binding.launch.deadline>INT64_MAX-60000)goto end;
    custody.fd[OHC_EXEC_STACK_ISSUER]=stack[1];stack[1]=-1;
    const ohc_stack_issuer_offer stack_offer={.tag=OHC_STACK_ISSUER_TAG,.session=private_session,
        .roles={.transaction=pin,.issuer=b.launcher,.guard=b.guard,.observer=observer,
                .recovery_not_after=pin.binding.launch.deadline+60000}};
    phase="GUARD_CUSTODY_ACK";
    offered=true; /* A failed send/receipt can still be ambiguous. */
    const ohc_guard_exec_result decision=ohc_guard_exec_offer(&b,&custody,observer,bluetooth_baseline,&private_session);
    if(decision!=OHC_GUARD_EXEC_READY) {
        if(decision==OHC_GUARD_EXEC_CONFIGURATION_REJECTED)
            (void)ohc_device_start_ingress_refuse(ingress,OHC_START_ERROR_CONFIGURATION_REJECTED);
        else if(decision==OHC_GUARD_EXEC_RECOVERY_BACKEND_UNAVAILABLE)
            (void)ohc_device_start_ingress_refuse(ingress,OHC_START_ERROR_RECOVERY_BACKEND_UNAVAILABLE);
        goto end;
    }
    close(pair[0]);pair[0]=-1;
    phase="APP_OFFER";
    if(!ohc_device_start_ingress_offer(ingress,foreground.input.receive))goto end;
    phase="FOREGROUND_GRANT";
    const struct timespec turn={.tv_nsec=20000000};
    while(!ohc_device_start_ingress_cancelled(ingress) && ohc_fixed_launcher_foreground_pump(&foreground)) {
        if(!stack_issued && !ohc_stack_issuer_launch_turn(stack[0],stack_journal,&stack_offer,&policy,a,issuer,&stack_issued))break;
        (void)nanosleep(&turn,NULL);
    }
    consumed=foreground.grant.spent;
end:
    if(!consumed) {
        ohc_start_diagnostic("launcher_custody",phase,0);
        syslog(LOG_NOTICE,"OPENHC_START_LAUNCHER_NOT_CONSUMED phase=%s generation=%llu",
            phase,(unsigned long long)draft.binding.launch.generation);
    }
    if(pair[0]>=0)close(pair[0]);
    if(pair[1]>=0)close(pair[1]);
    if(stack[0]>=0)close(stack[0]);
    if(stack[1]>=0)close(stack[1]);
    if(stack_journal>=0)close(stack_journal);
    ohc_guard_exec_roles_close(&custody);
    ohc_fixed_launcher_input_close(&input);
    ohc_fixed_launcher_foreground_close(&foreground);
    ohc_start_role_issuer_revoke(retained);
    ohc_start_role_issuer_release(retained);
    /* On EOF the same Guard decides recovery. No PID signaling or fabricated
     * restore result. Preserve the ingress until the child finishes. */
    bool guard_reaped;
    const bool finished=wait_guard(child,draft.binding.launch.deadline,offered,&guard_reaped);
    ohc_device_start_ingress_close(ingress,guard_reaped);
    return consumed && finished;
}
