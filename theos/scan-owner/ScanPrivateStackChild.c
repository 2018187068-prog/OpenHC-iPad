#define _DARWIN_C_SOURCE 1
#define _GNU_SOURCE 1
#define _POSIX_C_SOURCE 200809L
#include "ScanPrivateStackChild.h"
#include "ScanLeaseChannel.h"
#include "ScanPrivateDescriptors.h"
#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <signal.h>
#include <spawn.h>
#include <sys/socket.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

static bool spawn_child(ohc_private_stack_child *child,ohc_recovery_journal *journal,
    const ohc_private_stack_session *session,const char *executable,int issuer,int owner_channel,bool transport_blocked) {
#if defined(__APPLE__) || defined(__GLIBC__)
    if(!child || child->attempted || !journal || !session || !session->active || !executable || executable[0]!='/')return false;
    int64_t now=ohc_lease_now();
    if(now<0 || now>=journal->last.binding.launch.deadline)return false;
    int pair[2];if(socketpair(AF_UNIX,SOCK_STREAM,0,pair))return false;
    /* Keep sources above all destination descriptors before any file actions. */
    int parent=fcntl(pair[0],F_DUPFD_CLOEXEC,8),daemon=fcntl(pair[1],F_DUPFD_CLOEXEC,8);
    close(pair[0]);close(pair[1]);
    if(parent<0 || daemon<0) {
        if(parent>=0)close(parent);
        if(daemon>=0)close(daemon);
        return false;
    }
    const int issuer_copy=issuer>=0?fcntl(issuer,F_DUPFD_CLOEXEC,8):-1;
    const int owner_copy=owner_channel>=0?fcntl(owner_channel,F_DUPFD_CLOEXEC,8):-1;
    if((issuer>=0 && issuer_copy<0) || (owner_channel>=0 && owner_copy<0)) {
        if(issuer_copy>=0)close(issuer_copy);
        if(owner_copy>=0)close(owner_copy);
        close(parent);close(daemon);return false;
    }
    posix_spawn_file_actions_t actions;
    posix_spawnattr_t attributes;
    if(posix_spawn_file_actions_init(&actions)) {
        if(issuer_copy>=0)close(issuer_copy);
        if(owner_copy>=0)close(owner_copy);
        close(parent);close(daemon);return false;
    }
    if(posix_spawnattr_init(&attributes)) {
        posix_spawn_file_actions_destroy(&actions);
        if(issuer_copy>=0)close(issuer_copy);
        if(owner_copy>=0)close(owner_copy);
        close(parent);close(daemon);return false;
    }
    sigset_t defaults,mask;sigemptyset(&defaults);sigemptyset(&mask);
    bool ok=!sigaddset(&defaults,SIGTERM) && !sigaddset(&defaults,SIGINT) &&
        !sigaddset(&defaults,SIGCHLD) && !sigaddset(&defaults,SIGPIPE);
    short flags=POSIX_SPAWN_SETSIGDEF|POSIX_SPAWN_SETSIGMASK;
#ifdef __APPLE__
    flags|=POSIX_SPAWN_CLOEXEC_DEFAULT;
#endif
    ok=ok && !posix_spawnattr_setflags(&attributes,flags) &&
        !posix_spawnattr_setsigdefault(&attributes,&defaults) && !posix_spawnattr_setsigmask(&attributes,&mask);
    for(int fd=0;fd<3;fd++)
        if(posix_spawn_file_actions_addopen(&actions,fd,"/dev/null",fd?O_WRONLY:O_RDONLY,0))ok=false;
    if(posix_spawn_file_actions_adddup2(&actions,daemon,3))ok=false;
    if(issuer_copy>=0 && posix_spawn_file_actions_adddup2(&actions,issuer_copy,4))ok=false;
    if(owner_copy>=0 && posix_spawn_file_actions_adddup2(&actions,owner_copy,5))ok=false;
#ifdef __GLIBC__
    if(posix_spawn_file_actions_addclosefrom_np(&actions,owner_copy>=0?6:issuer_copy>=0?5:4))ok=false;
#endif
    char *const argv[]={(char *)executable,"--session-dir",(char *)session->path,"--guard-fd","3",NULL};
    char *const environment[]={NULL};
    now=ohc_lease_now();
    ok=ok && now>=0 && now<journal->last.binding.launch.deadline &&
        (transport_blocked?ohc_on_demand_pin_stack_session_blocked(journal,session):
                   ohc_on_demand_pin_stack_session(journal,session));
    if(ok) {
        child->attempted=true;child->journal=journal;child->control=parent;
        child->pid=-1;child->state=OHC_R_SPAWN_INTENT;
        ok=!posix_spawn(&child->pid,executable,&actions,&attributes,argv,environment);
        if(ok) {
            child->state=OHC_R_RUNNING;
            ok=ohc_on_demand_stack_spawned(journal);
        } else {
            child->state=OHC_R_CHILD_UNKNOWN;child->pid=-1;
        }
    }
    posix_spawnattr_destroy(&attributes);posix_spawn_file_actions_destroy(&actions);close(daemon);
    if(issuer_copy>=0)close(issuer_copy);
    if(owner_copy>=0)close(owner_copy);
    if(!child->attempted || child->pid<=0) {
        close(parent);
        if(child->attempted)child->control=-1;
    }
    return ok;
#else
    (void)child;(void)journal;(void)session;(void)executable;(void)issuer;(void)owner_channel;(void)transport_blocked;return false;
#endif
}

bool ohc_private_stack_child_spawn(ohc_private_stack_child *child,ohc_recovery_journal *journal,
    const ohc_private_stack_session *session,const char *executable) {
    return spawn_child(child,journal,session,executable,-1,-1,false);
}
bool ohc_private_stack_child_spawn_with_issuer(ohc_private_stack_child *child,ohc_recovery_journal *journal,
    const ohc_private_stack_session *session,const char *executable,int issuer) {
    return issuer>=3 && ohc_private_connected_stream(issuer) && spawn_child(child,journal,session,executable,issuer,-1,false);
}

bool ohc_private_stack_child_spawn_blocked(ohc_private_stack_child *child,ohc_recovery_journal *journal,
    const ohc_private_stack_session *session,const char *executable,int issuer,int owner_channel) {
    return issuer>=3 && owner_channel>=3 && issuer!=owner_channel && ohc_private_connected_stream(issuer) &&
        ohc_private_connected_stream(owner_channel) && spawn_child(child,journal,session,executable,issuer,owner_channel,true);
}

bool ohc_private_stack_child_ready(ohc_private_stack_child *child,int64_t not_after) {
    if(!child || child->readiness_attempted)return false;
    child->readiness_attempted=true;
    if(!child->attempted || child->pid<=0 || child->control<0 || child->state!=OHC_R_RUNNING ||
       !child->journal || !child->journal->writable || child->journal->failed ||
       child->journal->last.revoked || child->journal->last.stack_child!=OHC_R_RUNNING ||
       !child->journal->last.stack_session_inode ||
       not_after>child->journal->last.binding.launch.deadline)return false;
    int64_t previous=ohc_lease_now();
    for(;;) {
        const int64_t now=ohc_lease_now();
        if(previous<0 || now<previous || now>=not_after)return false;
        previous=now;
        char byte;
        const ssize_t received=recv(child->control,&byte,1,MSG_DONTWAIT);
        if(received>=0) {
            const int64_t after=ohc_lease_now();
            child->ready=received==1 && byte=='R' && after>=now && after<not_after;
            return child->ready;
        }
        if(errno==EINTR)continue;
        if(errno!=EAGAIN && errno!=EWOULDBLOCK)return false;
        /* Cap each wait so cancellation/time checks stay bounded even if the
         * original deadline is much farther away than this startup turn. */
        const int wait_ms=not_after-now>100?100:(int)(not_after-now);
        struct pollfd pending={.fd=child->control,.events=POLLIN};
        if(poll(&pending,1,wait_ms)<0 && errno!=EINTR)return false;
    }
}

bool ohc_private_stack_child_quiesce(ohc_private_stack_child *child,int64_t not_after) {
    if(!child || !child->attempted)return false;
    if(child->control>=0) {close(child->control);child->control=-1;}
    if(child->pid<=0)return child->state==OHC_R_EXITED;
    int64_t begin=ohc_lease_now();
    if(begin<0 || not_after<=begin)return false;
    bool terminated=false,killed=false;
    for(;;) {
        int status;
        pid_t result=waitpid(child->pid,&status,WNOHANG);
        if(result==child->pid) {child->pid=-1;child->state=OHC_R_EXITED;return true;}
        if(result<0 && errno!=EINTR) {
            /* ECHILD loses custody. Discard the PID before any signal path. */
            child->pid=-1;child->state=OHC_R_CHILD_UNKNOWN;return false;
        }
        int64_t now=ohc_lease_now();
        if(now<begin || now>=not_after)return false;
        if(result==0 && !terminated && now-begin>=200) {(void)kill(child->pid,SIGTERM);terminated=true;}
        if(result==0 && !killed && now-begin>=500) {(void)kill(child->pid,SIGKILL);killed=true;}
        struct timespec pause={.tv_nsec=1000000};(void)nanosleep(&pause,NULL);
    }
}

bool ohc_private_stack_child_stop(ohc_private_stack_child *child,ohc_recovery_journal *journal,int64_t not_after) {
    if(!child || child->journal!=journal || !journal || !journal->writable || journal->failed ||
       journal->last.state!=OHC_N_WAIT_EXIT || !journal->last.revoked ||
       journal->last.intent!=OHC_N_UNLOAD_STACK+1 || journal->last.stack_child!=OHC_R_RUNNING)return false;
    return ohc_private_stack_child_quiesce(child,not_after) && ohc_on_demand_stack_reaped(journal);
}
