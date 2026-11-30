#include "ScanNativeRecoveryCandidate.h"
/* Trial's fixed rootless effect map, not an arbitrary launcher. Kept separate
 * from installed broker/guard/Makefile. No shell, argv/env/path/PID/UID input.
 * The sealed issuer must reauthorize the exact binding and phase before EACH
 * effect, using its own monotonic deadline. Recovery never extends work. */
static const char *const unloadDaemon[]={"/var/jb/usr/bin/launchctl","unload","/System/Library/LaunchDaemons/com.apple.bluetoothd.plist",NULL};
static const char *const unloadTool[]={"/var/jb/usr/bin/launchctl","unload","/System/Library/LaunchDaemons/com.apple.BlueTool.plist",NULL};
static const char *const unloadStack[]={"/var/jb/usr/bin/launchctl","unload","/var/jb/Library/LaunchDaemons/ch.ringwald.BTstack.plist",NULL};
static const char *const loadStack[]={"/var/jb/usr/bin/launchctl","load","/var/jb/Library/LaunchDaemons/ch.ringwald.BTstack.plist",NULL};
static const char *const loadTool[]={"/var/jb/usr/bin/launchctl","load","/System/Library/LaunchDaemons/com.apple.BlueTool.plist",NULL};
static const char *const loadDaemon[]={"/var/jb/usr/bin/launchctl","load","/System/Library/LaunchDaemons/com.apple.bluetoothd.plist",NULL};
static const char *const original[]={"/var/jb/usr/libexec/openhc-owner-candidate/openhc-scan-owner",NULL};
static const char *const guard[]={"/var/jb/usr/libexec/openhc-owner-candidate/openhc-native-guard",NULL};
const char *const *ohc_native_fixed_argv(ohc_native_effect e) {
    switch(e) {
        case OHC_N_UNLOAD_DAEMON:return unloadDaemon;case OHC_N_UNLOAD_TOOL:return unloadTool;
        case OHC_N_UNLOAD_STACK:return unloadStack;case OHC_N_LOAD_STACK:return loadStack;
        case OHC_N_LOAD_TOOL:return loadTool;case OHC_N_LOAD_DAEMON:return loadDaemon;
        case OHC_N_START_ORIGINAL:return original;default:return NULL;
    }
}
#ifdef __APPLE__
#include <errno.h>
#include <fcntl.h>
#include <signal.h>
#include <spawn.h>
#include <sys/socket.h>
#include <sys/un.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>
static pid_t originalChild=-1;
static ohc_native_authority *originalAuthority;
static ohc_native_child originalState=OHC_N_NOT_STARTED;
static int64_t now(void) {
    struct timespec t;if(clock_gettime(CLOCK_MONOTONIC,&t))return -1;
    return (int64_t)t.tv_sec*1000+t.tv_nsec/1000000;
}
static bool connected(int fd) {
    struct sockaddr_un peer={0};socklen_t n=sizeof(peer);int type=0;socklen_t size=sizeof(type);
    return fcntl(fd,F_GETFD)>=0 && !getsockopt(fd,SOL_SOCKET,SO_TYPE,&type,&size) &&
        type==SOCK_STREAM && !getpeername(fd,(struct sockaddr *)&peer,&n) && peer.sun_family==AF_UNIX;
}
static bool spawnFixed(ohc_native_authority *a,const char *const *args,bool descriptors,pid_t *child) {
    posix_spawn_file_actions_t f;posix_spawnattr_t attr;int control=-1,media=-1;
    if(descriptors && (!ohc_native_authority_descriptors(a,&control,&media) || control<=4 || media<=4 ||
       control==media || !connected(control) || !connected(media)))return false;
    if(posix_spawn_file_actions_init(&f))return false;
    if(posix_spawnattr_init(&attr)) {posix_spawn_file_actions_destroy(&f);return false;}
    bool ok=!posix_spawnattr_setflags(&attr,POSIX_SPAWN_CLOEXEC_DEFAULT);
    for(int fd=0;fd<3;fd++)if(posix_spawn_file_actions_addopen(&f,fd,"/dev/null",fd?O_WRONLY:O_RDONLY,0))ok=false;
    if(descriptors && (posix_spawn_file_actions_adddup2(&f,control,3) ||
                       posix_spawn_file_actions_adddup2(&f,media,4)))ok=false;
    char *const env[]={"PATH=/var/jb/usr/bin:/var/jb/bin:/usr/bin:/bin:/usr/sbin:/sbin",NULL};
    if(ok)ok=posix_spawn(child,args[0],&f,&attr,(char *const *)args,env)==0;
    posix_spawnattr_destroy(&attr);posix_spawn_file_actions_destroy(&f);return ok;
}
static bool command(ohc_native_authority *a,const char *const *args) {
    pid_t child=-1;bool killed=false;int64_t begin=now();if(begin<0 || !spawnFixed(a,args,false,&child))return false;
    for(;;) {
        int status=0;pid_t r=waitpid(child,&status,WNOHANG);
        if(r==child)return !killed&&WIFEXITED(status)&&WEXITSTATUS(status)==0;
        if(r<0 && errno!=EINTR)return false;
        int64_t t=now();if(t<begin || t-begin>=10000)return false;
        if(!killed && t-begin>=8000) {
            /* Only this unreaped direct spawn child, never a peer's PID. Its
             * identity cannot be recycled while owned by this wait relation. */
            killed=true;(void)kill(child,SIGKILL);
        }
        struct timespec pause={0,10000000};(void)nanosleep(&pause,NULL);
    }
}
ohc_native_child ohc_native_fixed_original_state(ohc_native_authority *a) {
    if(!a || (originalAuthority && originalAuthority!=a))return OHC_N_CHILD_UNKNOWN;
    if(originalChild>0) {
        int status;pid_t r=waitpid(originalChild,&status,WNOHANG);
        if(r==originalChild) {originalState=OHC_N_CHILD_EXITED;originalChild=-1;}
        else if(r<0 && errno!=EINTR)originalState=OHC_N_CHILD_UNKNOWN;
    }
    return originalState;
}
bool ohc_native_fixed_apply(ohc_native_authority *a,ohc_native_effect e) {
    if(!a || e<0 || e>=OHC_N_EFFECT_COUNT)return false;
    ohc_native_binding binding;if(!ohc_native_authority_binding(a,&binding))return false;
    int64_t t=now();if(t<0)return false;
    /* The caller's tick time cannot extend native work. Recovery alone may
     * continue after original expiry; original execution must already exit. */
    if(e!=OHC_N_REVOKE && e!=OHC_N_FINALIZE && originalState!=OHC_N_CHILD_EXITED &&
       (binding.launch.deadline<=t || binding.launch.deadline-t>OHC_LEASE_MAX_MS))return false;
    if((e==OHC_N_LOAD_TOOL || e==OHC_N_LOAD_DAEMON || e==OHC_N_FINALIZE) &&
       ohc_native_fixed_original_state(a)!=OHC_N_CHILD_EXITED)return false;
    if(!ohc_native_authority_effect(a,e))return false;
    if(e==OHC_N_ARM || e==OHC_N_REVOKE || e==OHC_N_FINALIZE)return true;
    if(e==OHC_N_START_ORIGINAL) {
        if(originalState!=OHC_N_NOT_STARTED || originalAuthority)return false;
        originalAuthority=a;
        if(!spawnFixed(a,original,true,&originalChild)) {originalState=OHC_N_CHILD_UNKNOWN;return false;}
        originalState=OHC_N_CHILD_RUNNING;return true;
    }
    const char *const *args=ohc_native_fixed_argv(e);return args && command(a,args);
}
bool ohc_native_fixed_launch_guard(ohc_native_authority *a) {
    /* A separate process, owning the original child, can survive launcher/UI
     * exit. Not a launchd installation or a claim of crash/reboot persistence. */
    static bool launched;pid_t child=-1;
    ohc_native_binding binding;
    if(launched || !a || !ohc_native_authority_binding(a,&binding))return false;
    int64_t t=now();if(t<0 || binding.launch.deadline<=t || binding.launch.deadline-t>OHC_LEASE_MAX_MS)return false;
    launched=true;if(!spawnFixed(a,guard,true,&child))return false;
    /* Spawn success is not an armed guard receipt. The sealed issuer must
     * query that exact independent incarnation over its own private channel.
     * A missing ready result remains unresolved, never an IDLE/retry grant. */
    ohc_native_sample ready={0};
    return ohc_native_authority_sample(a,1,&ready) && ready.query==1 &&
        ohc_native_bindings_equal(&binding,&ready.binding) && ready.fence==OHC_N_FENCE_ARMED &&
        ready.original==OHC_N_NOT_STARTED;
}
#else
ohc_native_child ohc_native_fixed_original_state(ohc_native_authority *a) {(void)a;return OHC_N_CHILD_UNKNOWN;}
bool ohc_native_fixed_apply(ohc_native_authority *a,ohc_native_effect e) {(void)a;(void)e;return false;}
bool ohc_native_fixed_launch_guard(ohc_native_authority *a) {(void)a;(void)guard;return false;}
#endif
