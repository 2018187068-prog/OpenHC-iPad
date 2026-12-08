#define _DARWIN_C_SOURCE 1
#include "ScanStartObserver.h"
#include "ScanStartObserverReap.h"
#include "ScanDevicePrivateStackRoot.h"
#include <syslog.h>
#include "ScanStartDiagnostic.h"
#include "ScanPrivateStackPeerIdentity.h"
#include "ScanLeaseChannel.h"
#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <signal.h>
#include <spawn.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/wait.h>
#include <sys/stat.h>
#include <unistd.h>

static pid_t spawn_observer(int socket_fd) {
    char path[]="/var/jb/usr/libexec/openhc-owner-candidate/openhc-start-observer";
    char *const argv[]={path,NULL}, *const env[]={NULL};
    posix_spawnattr_t attr;
    posix_spawn_file_actions_t actions;
    if(posix_spawnattr_init(&attr))return -1;
    if(posix_spawn_file_actions_init(&actions)) {posix_spawnattr_destroy(&attr);return -1;}
    int source=fcntl(socket_fd,F_DUPFD_CLOEXEC,4);
    pid_t child=-1;
    /* launchd may clean up the Launcher's process group on exit. The signed
     * Observer owns its own group so the original Guard's crash can hand off
     * restoration even if Launcher itself also exits. */
    int error=posix_spawnattr_setpgroup(&attr,0);
    if(!error)error=posix_spawnattr_setflags(&attr,POSIX_SPAWN_CLOEXEC_DEFAULT|POSIX_SPAWN_SETPGROUP);
    for(int fd=0;!error && fd<3;fd++)error=posix_spawn_file_actions_addopen(&actions,fd,"/dev/null",fd?O_WRONLY:O_RDONLY,0);
    if(source>=0 && !error && !posix_spawn_file_actions_adddup2(&actions,source,3)) {
        pid_t spawned;
        if(!posix_spawn(&spawned,path,&actions,&attr,argv,env))child=spawned;
    }
    if(source>=0)close(source);
    posix_spawn_file_actions_destroy(&actions);
    posix_spawnattr_destroy(&attr);
    return child;
}

ohc_native_presence ohc_start_observer_baseline(const ohc_start_trust_policy *policy,int64_t deadline, ohc_start_observer *out) {
    int pair[2], one=1;
    if(!policy || !out || out->child>0 || socketpair(AF_UNIX,SOCK_STREAM,0,pair))return OHC_N_UNKNOWN;
    pid_t child=-1;
    if(!setsockopt(pair[0],SOL_SOCKET,SO_NOSIGPIPE,&one,sizeof(one)))child=spawn_observer(pair[1]);
    close(pair[1]);
    uint8_t value=OHC_N_UNKNOWN;
    bool accepted=false;
    ohc_private_stack_peer_identity peer={0};
    const char *reason="spawn_or_socket";
    if(child>0) {
        if(send(pair[0],&deadline,sizeof(deadline),MSG_DONTWAIT)!=sizeof(deadline))reason="deadline_send";
        else {
            struct pollfd response={.fd=pair[0],.events=POLLIN};
            const int64_t now=ohc_lease_now();
            if(now<0 || deadline<=now || deadline-now>1500)reason="deadline_invalid";
            else if(poll(&response,1,(int)(deadline-now))!=1)reason="response_wait";
            else if(recv(pair[0],&value,1,MSG_DONTWAIT)!=1)reason="response_receive";
            else if(!ohc_private_stack_peer_identity_read(pair[0],&peer) || peer.token[5]!=(uint32_t)child ||
                    memcmp(peer.code_hash,policy->hash[OHC_START_OBSERVER],sizeof(peer.code_hash)))reason="observer_identity";
            else if(value!=OHC_N_ABSENT && value!=OHC_N_PRESENT)reason="response_value";
            else if(ohc_lease_now()>=deadline)reason="ack_deadline";
            else if(send(pair[0],"A",1,MSG_DONTWAIT)!=1)reason="ack_send";
            else accepted=true;
        }
    }
    if(accepted) {
        *out=(ohc_start_observer){.child=child,.control=pair[0],.identity=peer};
        return (ohc_native_presence)value;
    }
    close(pair[0]);
    if(child>0) {
        /* Before binding there is no reservation or device effect to undo.
         * Closing the channel wakes the baseline Observer; do not signal a
         * PID or block Start indefinitely when the handshake was rejected. */
        const int64_t now=ohc_lease_now();
        const int64_t end=now>=0 && now<=INT64_MAX-2000?now+2000:now;
        int status=0;
        const ohc_observer_exit exit_result=ohc_start_observer_reap_status(child,ohc_lease_now,end,&status);
        if(exit_result==OHC_OBSERVER_EXIT_UNCONFIRMED)ohc_start_diagnostic("observer_wait","unconfirmed",0);
        else if(WIFEXITED(status))ohc_start_diagnostic("observer_wait","exit",WEXITSTATUS(status));
        else if(WIFSIGNALED(status))ohc_start_diagnostic("observer_wait","signal",WTERMSIG(status));
        else ohc_start_diagnostic("observer_wait","other",0);
        if(exit_result==OHC_OBSERVER_EXIT_UNCONFIRMED)
            syslog(LOG_NOTICE,"OPENHC_START_OBSERVER_BASELINE_EXIT_UNCONFIRMED");
        else if(exit_result==OHC_OBSERVER_EXIT_ABNORMAL)
            syslog(LOG_NOTICE,"OPENHC_START_OBSERVER_BASELINE_REJECTED");

    }
    ohc_start_diagnostic("observer_parent",reason,0);
    return OHC_N_UNKNOWN;
}

bool ohc_start_observer_bind_guard(ohc_start_observer *observer, const ohc_guard_provision_pins *pins, int recovery_directory,bool maintenance) {
    int64_t now = ohc_lease_now();
    if (!observer || observer->child <= 0 || !ohc_guard_provision_pins_valid(pins, now) ||
        !ohc_private_stack_peer_identity_matches(observer->control, &observer->identity)) return false;
    struct stat directory;
    if (fstat(recovery_directory, &directory) || !S_ISDIR(directory.st_mode)) return false;
    ohc_start_observer_binding binding = {.pins=*pins, .directory_device=(uint64_t)directory.st_dev,
        .directory_inode=(uint64_t)directory.st_ino};
    const int root=ohc_device_stack_open_root(true,maintenance);
    if(root<0) {syslog(LOG_NOTICE,"OPENHC_START_PRIVATE_STACK_NAMESPACE_DENIED");return false;}
    const char *path=maintenance?OHC_DEVICE_STACK_MAINTENANCE_ROOT:OHC_DEVICE_STACK_ROOT;
    const bool reserved=ohc_private_stack_parent_exclusive(root,NULL) &&
        ohc_private_stack_session_create(&observer->private_session,root,path) &&
        ohc_private_stack_session_export(&observer->private_session,&binding.private_session) &&
        ohc_private_stack_parent_exclusive(root,binding.private_session.name);
    close(root);
    if(!reserved) {syslog(LOG_NOTICE,"OPENHC_START_PRIVATE_STACK_RESERVATION_DENIED");return false;}
    if (!ohc_guard_provision_pins_valid(pins,ohc_lease_now()) ||
        send(observer->control, &binding, sizeof(binding), MSG_DONTWAIT) != (ssize_t)sizeof(binding)) return false;
    int64_t remaining = pins->binding.launch.deadline - now;
    struct pollfd response = {.fd=observer->control,.events=POLLIN};
    uint8_t ack = 0;
    return poll(&response, 1, remaining < 1000 ? (int)remaining : 1000) == 1 &&
        recv(observer->control, &ack, 1, MSG_DONTWAIT) == 1 && ack == 'G' &&
        ohc_private_stack_peer_identity_matches(observer->control, &observer->identity) &&
        ohc_guard_provision_pins_valid(pins, ohc_lease_now());
}

bool ohc_start_observer_close(ohc_start_observer *observer,bool clear_reserved_session) {
    if(!observer)return false;
    ohc_observer_exit exit_result=OHC_OBSERVER_EXIT_UNCONFIRMED;
    if(observer->child>0) {
        if(observer->control>=0)close(observer->control);
        const int64_t now=ohc_lease_now();
        const int64_t deadline=now>=0 && now<=INT64_MAX-2000?now+2000:now;
        exit_result=ohc_start_observer_reap_until(observer->child,ohc_lease_now,deadline);
        if(exit_result==OHC_OBSERVER_EXIT_UNCONFIRMED)syslog(LOG_NOTICE,"OPENHC_START_OBSERVER_EXIT_UNCONFIRMED");
        else if(exit_result==OHC_OBSERVER_EXIT_ABNORMAL)syslog(LOG_NOTICE,"OPENHC_START_OBSERVER_EXIT_ABNORMAL");
    }
    const bool disposed=ohc_start_observer_dispose_session(&observer->private_session,clear_reserved_session,exit_result);
    if(!disposed && clear_reserved_session && exit_result==OHC_OBSERVER_EXIT_CLEAN)
        syslog(LOG_NOTICE,"OPENHC_START_PRIVATE_STACK_DISPOSAL_UNCONFIRMED");
    *observer=(ohc_start_observer){.control=-1};
    return disposed;
}
