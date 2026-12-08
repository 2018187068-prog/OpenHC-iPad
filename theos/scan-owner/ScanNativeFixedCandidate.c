#if defined(__linux__) && !defined(_POSIX_C_SOURCE)
#define _POSIX_C_SOURCE 200809L
#endif
#include "ScanNativeRecoveryCandidate.h"
#include "ScanNativeFixedCandidate.h"
#include "ScanRecoveryJournal.h"
/* Trial's fixed rootless effect map, not an arbitrary launcher. Kept separate
 * from installed broker/guard/Makefile. No shell, argv/env/path/PID/UID input.
 * The sealed issuer must reauthorize the exact binding and phase before EACH
 * effect, using its own monotonic deadline. Recovery never extends work. */
/* Executable substitutions exist only in the standalone POSIX test build.
 * No install target defines this switch; no runtime path override exists. */
#ifdef OHC_FIXED_POSIX_FIXTURE
#define FIXED_SERVICE "/usr/bin/true"
#define FIXED_OWNER OHC_FIXED_FIXTURE_OWNER
#define FIXED_GUARD OHC_FIXED_FIXTURE_GUARD
#else
#define FIXED_SERVICE "/var/jb/usr/bin/launchctl"
#define FIXED_OWNER "/var/jb/usr/libexec/openhc-owner-candidate/openhc-scan-owner"
#define FIXED_GUARD "/var/jb/usr/libexec/openhc-owner-candidate/openhc-native-guard"
#endif
static const char *const unloadDaemon[]={FIXED_SERVICE,"unload","/System/Library/LaunchDaemons/com.apple.bluetoothd.plist",NULL};
static const char *const unloadTool[]={FIXED_SERVICE,"unload","/System/Library/LaunchDaemons/com.apple.BlueTool.plist",NULL};
static const char *const unloadStack[]={FIXED_SERVICE,"unload","/var/jb/Library/LaunchDaemons/ch.ringwald.BTstack.plist",NULL};
static const char *const loadStack[]={FIXED_SERVICE,"load","/var/jb/Library/LaunchDaemons/ch.ringwald.BTstack.plist",NULL};
static const char *const loadTool[]={FIXED_SERVICE,"load","/System/Library/LaunchDaemons/com.apple.BlueTool.plist",NULL};
static const char *const loadDaemon[]={FIXED_SERVICE,"load","/System/Library/LaunchDaemons/com.apple.bluetoothd.plist",NULL};
static const char *const original[]={FIXED_OWNER,NULL};
const char *const *ohc_native_fixed_argv(ohc_native_effect e) {
    switch(e) {
        case OHC_N_UNLOAD_DAEMON:return unloadDaemon;case OHC_N_UNLOAD_TOOL:return unloadTool;
        case OHC_N_UNLOAD_STACK:return unloadStack;case OHC_N_LOAD_STACK:return loadStack;
        case OHC_N_LOAD_TOOL:return loadTool;case OHC_N_LOAD_DAEMON:return loadDaemon;
        case OHC_N_START_ORIGINAL:return original;default:return NULL;
    }
}
#if defined(__APPLE__) || defined(OHC_GUARD_SPAWN_TEST)
#include "ScanPrivateDescriptors.h"
#include "ScanStartRoleIssuer.h"
#include <errno.h>
#include <fcntl.h>
#include <signal.h>
#include <spawn.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/un.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>
#ifdef OHC_FIXED_LAUNCHER_FOREGROUND
#include "ScanFixedLauncherForeground.h"
#endif
static const char *const guard[]={FIXED_GUARD,NULL};
static pid_t originalChild=-1;
static ohc_native_authority *originalAuthority;
static ohc_native_child originalState=OHC_N_NOT_STARTED;
static ohc_recovery_journal *recoveryJournal;
static ohc_native_authority *recoveryAuthority;
static int64_t revokeAt=-1;
/* One serial executor, one original transaction. Neither role loss nor
 * cancellation clears the attempted/authority latch or reacquires roles. */
static ohc_native_authority *startAuthority;
static ohc_start_role_issuer *startIssuer;
static ohc_start_role_pin startPin;
static bool guardReady,ownerAttempted,startCancelled;
static ohc_guard_provision_pins guardPins;
static ohc_start_owner_roles stagedOwner={-1,-1,-1};
#ifdef OHC_FIXED_OWNER_GRANT
static ohc_owner_grant_context foregroundGrant;
static mach_port_t foregroundReceive=MACH_PORT_NULL;
#endif
static void close_owner(ohc_start_owner_roles *owner) {
    if(owner->control>=0)(void)close(owner->control);
    if(owner->media>=0)(void)close(owner->media);
    if(owner->lease>=0)(void)close(owner->lease);
    *owner=(ohc_start_owner_roles){-1,-1,-1};
}
static void drop_start_roles(void) {
#ifdef OHC_FIXED_OWNER_GRANT
    /* Clear borrowed authority/observer before releasing the launcher pin.
     * Destroy only our dedicated receive right, never a sender's right. */
    if(foregroundGrant.issuer)ohc_owner_grant_cancel(&foregroundGrant);
    if(MACH_PORT_VALID(foregroundReceive)) {
        (void)mach_port_mod_refs(mach_task_self(),foregroundReceive,MACH_PORT_RIGHT_RECEIVE,-1);
        foregroundReceive=MACH_PORT_NULL;
    }
#endif
    guardReady=false;close_owner(&stagedOwner);
    ohc_start_role_issuer *issuer=startIssuer;
    startIssuer=NULL;
    ohc_start_role_issuer_revoke(issuer);
    ohc_start_role_issuer_release(issuer);
}
static bool start_roles_live(void) {
    if(startIssuer && ohc_start_role_issuer_refresh(startIssuer))return true;
    drop_start_roles();
    return false;
}
static bool checkpoint(ohc_recovery_record r) {
    if(!recoveryJournal || recoveryJournal->last.sequence==UINT64_MAX)return false;
    r.sequence=recoveryJournal->last.sequence+1;
    return ohc_recovery_journal_write(recoveryJournal,&r);
}
bool ohc_native_fixed_attach_recovery(ohc_native_authority *a,ohc_recovery_journal *j) {
    ohc_native_binding b;
    if(!a || !j || recoveryJournal || originalAuthority || (startAuthority && a!=startAuthority) ||
       !j->writable || j->failed ||
       j->last.sequence!=1 || j->last.state!=OHC_N_NEW ||
       !ohc_native_authority_binding(a,&b) || !ohc_native_bindings_equal(&b,&j->last.binding))return false;
    recoveryJournal=j;recoveryAuthority=a;return true;
}
bool ohc_native_fixed_checkpoint(ohc_native_authority *a,const ohc_native_candidate *s) {
    if(!s || !recoveryJournal || a!=recoveryAuthority || s->authority!=a ||
       !ohc_native_bindings_equal(&s->binding,&recoveryJournal->last.binding) ||
       memcmp(s->guard_incarnation,recoveryJournal->last.guard_incarnation,16))return false;
    ohc_recovery_record r=recoveryJournal->last;
    bool persisted;
    if(r.state==s->state && r.revoked==s->revoked)persisted=!recoveryJournal->failed;
    else {r.state=s->state;r.revoked=s->revoked;persisted=checkpoint(r);}
#ifdef OHC_FIXED_OWNER_GRANT
    if(MACH_PORT_VALID(foregroundReceive)) {
        if(!persisted || !recoveryJournal->writable || s->revoked || s->state>=OHC_N_WAIT_EXIT)drop_start_roles();
        /* At most one nonblocking receive per serial ACTIVE checkpoint. Do
         * not service pre-spawn, unpersisted, exited, or expired work. The
         * responder rechecks the original ns deadline and live admission. */
        else if(s->state==OHC_N_ACTIVE && r.child==OHC_R_RUNNING && !r.intent &&
                ohc_native_fixed_original_state(a)==OHC_N_CHILD_RUNNING &&
                MACH_PORT_VALID(foregroundReceive))
            ohc_owner_grant_receive(foregroundReceive,&foregroundGrant);
    }
#endif
    return persisted;
}
static int64_t now(void) {
    struct timespec t;if(clock_gettime(CLOCK_MONOTONIC,&t))return -1;
    return (int64_t)t.tv_sec*1000+t.tv_nsec/1000000;
}
#ifdef OHC_FIXED_OWNER_GRANT
bool ohc_native_fixed_provision_foreground(ohc_native_authority *a,ohc_fixed_foreground_input *input) {
    /* Guard exec's imported Owner issuer has no foreground roles. The
     * launcher's Guard-ready receipt is not evidence of local admission. */
    if(!a || a!=startAuthority || a!=recoveryAuthority || guardPins.attempt ||
       !input || !guardReady || startCancelled || ownerAttempted || foregroundGrant.sealed ||
       !recoveryJournal || !recoveryJournal->writable || recoveryJournal->failed ||
       recoveryJournal->last.revoked || recoveryJournal->last.intent ||
       recoveryJournal->last.child!=OHC_R_NOT_STARTED ||
       recoveryJournal->last.state<OHC_N_RELEASE_APPLE || recoveryJournal->last.state>OHC_N_START ||
       !MACH_PORT_VALID(input->receive))return false;
    if(!start_roles_live())return false;
    mach_port_type_t type=0;
    if(mach_port_type(mach_task_self(),input->receive,&type)!=KERN_SUCCESS ||
       !(type&MACH_PORT_TYPE_RECEIVE) ||
       !ohc_recovery_observer_admits(input->observer,&startPin.binding,startPin.guard,now()) ||
       !ohc_owner_grant_init(&foregroundGrant,a,startIssuer,&startPin,input->observer,
                            &input->identity,&input->sender,input->original_deadline_ns))return false;
    foregroundReceive=input->receive;input->receive=MACH_PORT_NULL;
    return true;
}
#endif
/* A zero deadline is only for the existing recovery path. Carry the last
 * accepted monotonic observation across authorization and spawn setup. */
static bool refresh_spawn_time(int64_t *checkedAt,int64_t deadline) {
    int64_t t=now();
    if(t<0 || t<*checkedAt || (deadline && t>=deadline))return false;
    *checkedAt=t;return true;
}
static bool spawnFixed(const char *const *args,const ohc_start_owner_roles *owner,pid_t *child,
    int64_t *checkedAt,int64_t deadline,const ohc_start_guard_roles *guard_roles,int publisher,int release) {
    posix_spawn_file_actions_t f;posix_spawnattr_t attr;
    bool actionsReady=false,attrReady=false,ok=true;
    if(owner && (owner->control<=5 || owner->media<=5 || owner->lease<=5 ||
        owner->control==owner->media || owner->control==owner->lease || owner->media==owner->lease ||
        !ohc_private_connected_stream(owner->control) || !ohc_private_connected_stream(owner->media) ||
        !ohc_private_connected_stream(owner->lease)))ok=false;
    if(!ok)goto cleanup;
    if(posix_spawn_file_actions_init(&f)) {ok=false;goto cleanup;}
    actionsReady=true;
    if(posix_spawnattr_init(&attr)) {ok=false;goto cleanup;}
    attrReady=true;
    sigset_t defaults,mask;sigemptyset(&defaults);sigemptyset(&mask);
    if(sigaddset(&defaults,SIGCHLD) || sigaddset(&defaults,SIGTERM) || sigaddset(&defaults,SIGINT))ok=false;
    short flags=POSIX_SPAWN_SETSIGDEF|POSIX_SPAWN_SETSIGMASK;
#ifdef __APPLE__
    flags|=POSIX_SPAWN_CLOEXEC_DEFAULT;
#endif
    if(ok)ok=!posix_spawnattr_setflags(&attr,flags) &&
        !posix_spawnattr_setsigdefault(&attr,&defaults) && !posix_spawnattr_setsigmask(&attr,&mask);
    for(int fd=0;fd<3;fd++)if(posix_spawn_file_actions_addopen(&f,fd,"/dev/null",fd?O_WRONLY:O_RDONLY,0))ok=false;
    if(owner && (posix_spawn_file_actions_adddup2(&f,owner->control,OHC_GUARD_OWNER_CONTROL_FD) ||
                 posix_spawn_file_actions_adddup2(&f,owner->media,OHC_GUARD_OWNER_MEDIA_FD) ||
                 posix_spawn_file_actions_adddup2(&f,owner->lease,OHC_GUARD_OWNER_LEASE_FD)))ok=false;
    if(guard_roles && (posix_spawn_file_actions_adddup2(&f,guard_roles->observer,OHC_GUARD_OBSERVER_FD) ||
                       posix_spawn_file_actions_adddup2(&f,guard_roles->lease,OHC_GUARD_LEASE_FD) ||
                       posix_spawn_file_actions_adddup2(&f,guard_roles->pins_fd,OHC_GUARD_PINS_FD)))ok=false;
    if(publisher>=0 && (!guard_roles || publisher<=OHC_GUARD_FOREGROUND_FD ||
            posix_spawn_file_actions_adddup2(&f,publisher,OHC_GUARD_FOREGROUND_FD)))ok=false;
    if(release>=0 && (!owner || guard_roles || release<=OHC_OWNER_EXEC_RELEASE_FD))ok=false;
    if(release>=0 && ok && posix_spawn_file_actions_adddup2(&f,release,OHC_OWNER_EXEC_RELEASE_FD))ok=false;
    char *const env[]={"PATH=/var/jb/usr/bin:/var/jb/bin:/usr/bin:/bin:/usr/sbin:/sbin",NULL};
    if(ok)ok=(!owner || start_roles_live()) && refresh_spawn_time(checkedAt,deadline) &&
        posix_spawn(child,args[0],&f,&attr,(char *const *)args,env)==0;
cleanup:
    if(attrReady)posix_spawnattr_destroy(&attr);
    if(actionsReady)posix_spawn_file_actions_destroy(&f);
    return ok;
}
static bool command(const char *const *args,int64_t checkedAt,int64_t deadline) {
    if(!refresh_spawn_time(&checkedAt,deadline))return false;
    pid_t child=-1;bool killed=false;int64_t begin=checkedAt;
    if(!spawnFixed(args,NULL,&child,&checkedAt,deadline,NULL,-1,-1))return false;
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
#ifdef OHC_START_RECOVERY_SERVICE
#include "ScanRecoveryObserverChannel.h"
static bool recovery_file(const char *path,mode_t required) {
    struct stat file;
    return !stat(path,&file) && S_ISREG(file.st_mode) && file.st_uid==0 &&
        !(file.st_mode&0022) && (file.st_mode&required)==required;
}
bool ohc_native_fixed_recovery_available(void) {
    return geteuid()==0 && recovery_file(FIXED_SERVICE,S_IXUSR) &&
        recovery_file(loadTool[2],S_IRUSR) && recovery_file(loadDaemon[2],S_IRUSR);
}
bool ohc_native_fixed_recovery_command(ohc_native_effect effect,int64_t end,bool *settled) {
    if(!settled)return false;
    *settled=true;
    if(effect!=OHC_N_UNLOAD_DAEMON && effect!=OHC_N_UNLOAD_TOOL &&
       effect!=OHC_N_LOAD_TOOL && effect!=OHC_N_LOAD_DAEMON)return false;
    if(!ohc_native_fixed_recovery_available())return false;
    int64_t checked=now();
    if(checked<0 || end<=checked || end-checked<OHC_RECOVERY_COMMAND_MS+OHC_RECOVERY_REAP_MS)return false;
    const int64_t run_end=checked+OHC_RECOVERY_COMMAND_MS;
    const int64_t reap_end=run_end+OHC_RECOVERY_REAP_MS;
    pid_t child=-1;
    if(!spawnFixed(ohc_native_fixed_argv(effect),NULL,&child,&checked,run_end,NULL,-1,-1))return false;
    *settled=false;
    bool killed=false;
    for(;;) {
        int status=0;
        const pid_t waited=waitpid(child,&status,WNOHANG);
        const int wait_error=errno;
        const int64_t t=now();
        if(waited==child) {
            *settled=true;
            return !killed && t>=checked && t<run_end && WIFEXITED(status) && WEXITSTATUS(status)==0;
        }
        /* Never signal a PID after losing the wait relation. */
        if(waited<0 && wait_error!=EINTR)return false;
        if(!killed && (t<checked || t>=run_end)) {
            /* The serial Observer is the sole waiter for this direct child. */
            killed=true;
            (void)kill(child,SIGKILL);
        }
        if(t<checked || t>=reap_end)return false;
        checked=t;
        const int64_t next=killed?reap_end:run_end;
        const int64_t pause_ms=next-t>10?10:next-t;
        const struct timespec pause={.tv_nsec=(long)pause_ms*1000000};
        (void)nanosleep(&pause,NULL);
    }
}

#endif
ohc_native_child ohc_native_fixed_original_state(ohc_native_authority *a) {
    if(a && a==startAuthority && guardReady)(void)start_roles_live();
    if(!a || (originalAuthority && originalAuthority!=a))return OHC_N_CHILD_UNKNOWN;
    if(originalChild>0) {
        int status;pid_t r=waitpid(originalChild,&status,WNOHANG);
        if(r==originalChild) {
            originalState=OHC_N_CHILD_EXITED;originalChild=-1;drop_start_roles();
            if(!recoveryJournal)originalState=OHC_N_CHILD_UNKNOWN;
            else {
                ohc_recovery_record record=recoveryJournal->last;record.child=OHC_R_EXITED;
                if(!checkpoint(record))originalState=OHC_N_CHILD_UNKNOWN;
            }
        }
        else if(r<0 && errno!=EINTR) {
            /* Lost wait ownership can never leave a later kill(saved_pid)
             * path. Preserve UNKNOWN and the durable fence, discard the PID. */
            originalState=OHC_N_CHILD_UNKNOWN;originalChild=-1;drop_start_roles();
        }
        else if(r==0 && revokeAt>=0) {
            int64_t t=now();
            if(t>=revokeAt && t-revokeAt>=2000)(void)kill(originalChild,SIGKILL);
        }
    }
    return originalState;
}
bool ohc_native_fixed_quiesce(ohc_native_authority *a) {
    if(!a || a!=recoveryAuthority)return false;
    startCancelled=true;drop_start_roles();
    if(originalChild<=0)return originalState==OHC_N_NOT_STARTED || originalState==OHC_N_CHILD_EXITED;
    /* No effects or recovery receipt here. Even a failed journal must not
     * prevent cancellation of a child we still own by the wait relation. */
    const int64_t begin=now();
    bool terminated=false, escalated=false;
    while(originalChild>0) {
        int status;pid_t r=waitpid(originalChild,&status,WNOHANG);
        if(r==originalChild) {
            originalChild=-1;originalState=OHC_N_CHILD_EXITED;
            if(recoveryJournal && recoveryJournal->writable && !recoveryJournal->failed) {
                ohc_recovery_record record=recoveryJournal->last;record.child=OHC_R_EXITED;
                (void)checkpoint(record);
            }
            return true;
        }
        if(r<0 && errno!=EINTR) {originalState=OHC_N_CHILD_UNKNOWN;originalChild=-1;return false;}
        int64_t t=now();
        if(begin<0 || t<begin || t-begin>=3000)return false;
        /* Only a zero WNOHANG result still identifies a live direct child.
         * EINTR does not establish ownership; ECHILD discards the PID. */
        if(r==0 && !terminated) {terminated=true;(void)kill(originalChild,SIGTERM);}
        if(r==0 && !escalated && t-begin>=2000) {escalated=true;(void)kill(originalChild,SIGKILL);}
        struct timespec pause={0,10000000};(void)nanosleep(&pause,NULL);
    }
    return false;
}
static bool guard_take_start_custody(ohc_native_authority *a,ohc_start_role_issuer *local);
static bool pin_guard(ohc_native_authority *a,const ohc_guard_provision_pins *pins,
    ohc_start_role_issuer *local) {
    if(!a || a!=recoveryAuthority || !recoveryJournal || startAuthority || guardPins.attempt ||
       recoveryJournal->last.sequence!=1 || !ohc_guard_provision_pins_valid(pins,now()) ||
       !ohc_native_bindings_equal(&pins->binding,&recoveryJournal->last.binding) ||
       memcmp(pins->guard_incarnation,recoveryJournal->last.guard_incarnation,16))return false;
    guardPins=*pins;
    if(guard_take_start_custody(a,local))return true;
    drop_start_roles();
    return false;
}
bool ohc_native_fixed_pin_guard(ohc_native_authority *a,const ohc_guard_provision_pins *pins) {
    return pin_guard(a,pins,NULL);
}
bool ohc_native_fixed_pin_guard_with_owner(ohc_native_authority *a,const ohc_guard_provision_pins *pins,
    ohc_start_role_issuer *local) {
    return local && pin_guard(a,pins,local);
}
static bool guard_take_start_custody(ohc_native_authority *a,ohc_start_role_issuer *local) {
    if(startAuthority || startCancelled || ownerAttempted || recoveryJournal->last.revoked ||
       recoveryJournal->last.intent || recoveryJournal->last.child!=OHC_R_NOT_STARTED ||
       originalAuthority || originalState!=OHC_N_NOT_STARTED)return false;
    startAuthority=a; /* Never look up a replacement grant after a denial. */
    ohc_start_role_issuer *issuer=local;
    if(local) {
        startPin=(ohc_start_role_pin){.attempt=guardPins.attempt,.binding=guardPins.binding};
        memcpy(startPin.guard,guardPins.guard_incarnation,sizeof(startPin.guard));
    } else issuer=ohc_native_authority_start_roles(a,&startPin);
    if(!ohc_start_role_issuer_retain(issuer))return false;
    startIssuer=issuer;
    if(startPin.attempt!=guardPins.attempt || memcmp(startPin.guard,guardPins.guard_incarnation,16) ||
       !ohc_native_bindings_equal(&startPin.binding,&guardPins.binding))return false;
    stagedOwner=ohc_start_role_take_owner(issuer,a,&startPin);
    guardReady=stagedOwner.lease>=0;
    return guardReady;
}
static bool spawn_staged_original(ohc_native_authority *a,int64_t *checked_at,int64_t deadline,int release) {
    ohc_start_owner_roles owner=guardPins.attempt?stagedOwner:ohc_start_role_take_owner(startIssuer,a,&startPin);
    stagedOwner=(ohc_start_owner_roles){-1,-1,-1};
    if(owner.lease<0)return false;
    originalAuthority=a;
    pid_t child=-1;
    const bool spawned=spawnFixed(original,&owner,&child,checked_at,deadline,NULL,-1,release);
    close_owner(&owner);
    if(!spawned) {originalState=OHC_N_CHILD_UNKNOWN;return false;}
    originalChild=child;originalState=OHC_N_CHILD_RUNNING;
    return true;
}

static bool owns_on_demand_journal(ohc_native_authority *a,const ohc_recovery_journal *j) {
    return a && a==recoveryAuthority && a==startAuthority && j && j==recoveryJournal &&
        guardPins.attempt && j->writable && !j->failed && j->last.absent_baseline_query &&
        ohc_native_bindings_equal(&startPin.binding,&j->last.binding) &&
        !memcmp(startPin.guard,j->last.guard_incarnation,sizeof(startPin.guard));
}
#ifdef OHC_GUARD_EXEC_CUSTODY
bool ohc_native_fixed_on_demand_apple_effect(ohc_native_authority *a,
    const ohc_recovery_journal *j,ohc_native_effect effect) {
    if(!owns_on_demand_journal(a,j) || j->last.apple_baseline_absent ||
       j->last.intent!=(unsigned)effect+1)return false;
    const ohc_recovery_record *record=&j->last;
    const bool release=effect==OHC_N_UNLOAD_DAEMON || effect==OHC_N_UNLOAD_TOOL;
    const bool restore=effect==OHC_N_LOAD_DAEMON || effect==OHC_N_LOAD_TOOL;
    if(release) {
        if(record->state!=OHC_N_RELEASE_APPLE || record->revoked ||
           record->child!=OHC_R_NOT_STARTED || record->stack_child!=OHC_R_NOT_STARTED ||
           startCancelled || !guardReady || !start_roles_live())return false;
    } else if(!restore || !record->revoked || record->state!=OHC_N_RESTORE_STACK_ABSENT ||
              (record->child!=OHC_R_NOT_STARTED && record->child!=OHC_R_EXITED) ||
              (record->stack_child!=OHC_R_NOT_STARTED && record->stack_child!=OHC_R_EXITED))return false;
    ohc_native_binding binding;
    if(!ohc_native_authority_binding(a,&binding) ||
       !ohc_native_bindings_equal(&binding,&record->binding))return false;
    const int64_t deadline=binding.launch.deadline;
    if(deadline<=0 || (restore && deadline>INT64_MAX-60000))return false;
    const int64_t cutoff=restore?deadline+60000:deadline;
    int64_t checked=now();
    if(checked<0 || checked>=cutoff || (release && deadline-checked>OHC_LEASE_MAX_MS) ||
       !ohc_native_authority_effect(a,effect))return false;
    if(release && (!guardReady || !start_roles_live()))return false;
    return command(ohc_native_fixed_argv(effect),checked,cutoff);
}
#endif
static bool request_original_stop(int64_t requested_at) {
    if(originalChild>0) {
        siginfo_t state={0};
        if(waitid(P_PID,(id_t)originalChild,&state,WEXITED|WNOHANG|WNOWAIT)<0) {
            if(errno==ECHILD) {originalState=OHC_N_CHILD_UNKNOWN;originalChild=-1;}
            return false;
        }
        if(state.si_pid)return state.si_pid==originalChild; /* Let the original waiter reap. */
        revokeAt=requested_at;
        return !kill(originalChild,SIGTERM) || errno==ESRCH;
    }
    return originalState==OHC_N_NOT_STARTED || originalState==OHC_N_CHILD_EXITED;
}
bool ohc_native_fixed_revoke_on_demand_owner(ohc_native_authority *a,const ohc_recovery_journal *j) {
    if(!owns_on_demand_journal(a,j) || !j->last.revoked || j->last.state>=OHC_N_WAIT_EXIT ||
       j->last.intent!=OHC_N_REVOKE+1 || startCancelled ||
       (originalAuthority && originalAuthority!=a))return false;
    startCancelled=true;drop_start_roles();
    const int64_t t=now();
    if(t<0 || !ohc_native_authority_effect(a,OHC_N_REVOKE))return false;
    return request_original_stop(t);
}
static bool start_on_demand_owner(ohc_native_authority *a,const ohc_recovery_journal *j,
    ohc_owner_exec_release release,void *context) {
    if(!owns_on_demand_journal(a,j) || !guardReady || startCancelled || ownerAttempted ||
       originalAuthority || originalState!=OHC_N_NOT_STARTED)return false;
    const ohc_recovery_record *r=&j->last;
    if(r->revoked || r->state!=OHC_N_START || r->child!=OHC_R_SPAWN_INTENT ||
       r->intent!=OHC_N_START_ORIGINAL+1)return false;
    ownerAttempted=true;
    int64_t t=now(),deadline=r->binding.launch.deadline;
    int rendezvous[2]={-1,-1},child_end=-1;
    bool ok=t>=0 && t<deadline && start_roles_live() && ohc_native_authority_effect(a,OHC_N_START_ORIGINAL);
    if(ok && release) {
        ok=socketpair(AF_UNIX,SOCK_STREAM,0,rendezvous)==0;
        if(ok) {
            child_end=fcntl(rendezvous[1],F_DUPFD_CLOEXEC,OHC_GUARD_PINS_FD+1);
            close(rendezvous[1]);
            ok=child_end>=0 && fcntl(rendezvous[0],F_SETFD,FD_CLOEXEC)==0;
        }
    }
    const bool spawn_attempted=ok;
    if(ok)ok=spawn_staged_original(a,&t,deadline,child_end);
    if(child_end>=0)close(child_end);
    bool definitely_unsent=false;
    const bool spawned=ok;
    if(ok && release)ok=release(a,j,originalChild,rendezvous[0],deadline,&definitely_unsent,context);
    if(rendezvous[0]>=0)close(rendezvous[0]);
    if(!ok || !start_roles_live() || !refresh_spawn_time(&t,deadline)) {
        const bool quiet=ohc_native_fixed_quiesce(a);
        if(quiet && owns_on_demand_journal(a,j) &&
           ((!spawn_attempted && originalState==OHC_N_NOT_STARTED) ||
            (spawned && !ok && definitely_unsent && originalState==OHC_N_CHILD_EXITED))) {
            /* A dedicated durable edge, never a successful START or implied
             * platform restore. Quiesce closed the staged roles and, if
             * spawned, reaped this exact child by its original wait relation. */
            ohc_recovery_record failed=j->last;
            failed.state=OHC_N_WAIT_EXIT;failed.revoked=true;failed.intent=0;
            failed.child=spawned?OHC_R_EXITED:OHC_R_NOT_STARTED;
            (void)checkpoint(failed);
        }
        return false;
    }
    /* Unlike the shared effects path, the on-demand Guard owns the matching
     * RUNNING checkpoint and quiesces this same child if that write fails. */
    return true;
}

bool ohc_native_fixed_start_on_demand_owner(ohc_native_authority *a,const ohc_recovery_journal *j) {
    return start_on_demand_owner(a,j,NULL,NULL);
}
bool ohc_native_fixed_start_on_demand_owner_released(ohc_native_authority *a,const ohc_recovery_journal *j,
    ohc_owner_exec_release release,void *context) {
    return release && start_on_demand_owner(a,j,release,context);
}

bool ohc_native_fixed_apply(ohc_native_authority *a,ohc_native_effect e) {
    if(!a || e<0 || e>=OHC_N_EFFECT_COUNT || a!=recoveryAuthority || !recoveryJournal)return false;
    if(recoveryJournal->last.absent_baseline_query)return false;
    if(e==OHC_N_REVOKE) {
        /* Close pending roles even when storage or authority is gone. */
        startCancelled=true;drop_start_roles();
    }
    /* V2 requires a separately sealed private-stack backend. Never dispatch
     * its intent to the shared ch.ringwald.BTstack path. */
    if(!recoveryJournal->writable || recoveryJournal->failed)goto denied;
    /* The original bundle is staged before ARM. Recheck it before every
     * pre-Owner mutation; no new custody lookup can follow a loss. */
    if(guardPins.attempt && recoveryJournal->last.state<OHC_N_ACTIVE &&
       e!=OHC_N_REVOKE && (!guardReady || !start_roles_live()))goto denied;
    if(e==OHC_N_START_ORIGINAL) {
        if(startCancelled || ownerAttempted || originalAuthority || originalState!=OHC_N_NOT_STARTED ||
           a!=startAuthority || !guardReady)return false;
        ownerAttempted=true;
        if(recoveryJournal->last.revoked || recoveryJournal->last.state!=OHC_N_START ||
           recoveryJournal->last.child!=OHC_R_NOT_STARTED || recoveryJournal->last.intent ||
           !ohc_native_bindings_equal(&startPin.binding,&recoveryJournal->last.binding) ||
           memcmp(startPin.guard,recoveryJournal->last.guard_incarnation,sizeof(startPin.guard)) ||
           !start_roles_live()) {drop_start_roles();return false;}
    }
    ohc_native_binding binding;
    if(!ohc_native_authority_binding(a,&binding) ||
       !ohc_native_bindings_equal(&binding,&recoveryJournal->last.binding))goto denied;
    int64_t t=now();if(t<0)goto denied;
    /* The caller's tick time cannot extend native work. Recovery alone may
     * continue after original expiry; original execution must already exit. */
    bool workBudget=e!=OHC_N_REVOKE && e!=OHC_N_FINALIZE && originalState!=OHC_N_CHILD_EXITED;
    if(workBudget && (binding.launch.deadline<=t || binding.launch.deadline-t>OHC_LEASE_MAX_MS))goto denied;
    if((e==OHC_N_LOAD_TOOL || e==OHC_N_LOAD_DAEMON || e==OHC_N_FINALIZE) &&
       ohc_native_fixed_original_state(a)!=OHC_N_CHILD_EXITED)goto denied;
    ohc_recovery_record record=recoveryJournal->last;record.intent=(unsigned)e+1;
    if(e==OHC_N_REVOKE)record.revoked=true;
    if(e==OHC_N_START_ORIGINAL)record.child=OHC_R_SPAWN_INTENT;
    /* A failed/torn write can never precede an effect. Persist spawn intent
     * before posix_spawn, leaving restart fenced even in the return window. */
    if(!checkpoint(record))goto denied;
    /* fsync can outlast the original deadline. Keep the persisted intent on
     * denial; the guard checkpoints UNRESOLVED rather than replaying it.
     * The existing post-exit recovery/revoke/finalize permissions are unchanged. */
    int64_t workDeadline=workBudget?binding.launch.deadline:0;
    if(workBudget && !refresh_spawn_time(&t,workDeadline))goto denied;
    if(!ohc_native_authority_effect(a,e))goto denied;
    bool ok=false;
    if(e==OHC_N_ARM || e==OHC_N_FINALIZE)ok=true;
    else if(e==OHC_N_REVOKE) {
        /* Cancellation targets only the unreaped original direct child.
         * Neither a saved PID nor an issuer/client PID can enter this path. */
        ok=request_original_stop(t);
    }
    else if(e==OHC_N_START_ORIGINAL) {
        if(!spawn_staged_original(a,&t,workDeadline,-1))goto denied;
        record.child=OHC_R_RUNNING;ok=true;
    } else {
        const char *const *args=ohc_native_fixed_argv(e);ok=args && command(args,t,workDeadline);
    }
    if(!ok)return false;
    record.intent=0;
    bool persisted=checkpoint(record);
    /* Successful handoff leaves untaken foreground roles live until revoke,
     * original exit or expiry; closing them now would disconnect the Owner. */
    if(e==OHC_N_START_ORIGINAL && (!persisted || !start_roles_live() || !refresh_spawn_time(&t,workDeadline))) {
        /* If exec or the RUNNING checkpoint overran, never expose success.
         * Quiesce only the returned direct child, never a saved/peer PID. */
        (void)ohc_native_fixed_quiesce(a);
        return false;
    }
    return persisted;
denied:
#ifdef OHC_FIXED_OWNER_GRANT
    if(MACH_PORT_VALID(foregroundReceive) && recoveryJournal->last.state<OHC_N_ACTIVE)drop_start_roles();
#endif
    if(e==OHC_N_START_ORIGINAL || (guardPins.attempt && recoveryJournal->last.state==OHC_N_START))drop_start_roles();
    return false;
}
static bool launch_guard(ohc_native_authority *a
#ifdef OHC_FIXED_LAUNCHER_FOREGROUND
    ,ohc_fixed_launcher_foreground *foreground,pid_t *guard_child
#endif
) {
    /* Ready must come from the separate Guard actor. The serial executor
     * retains local Owner custody and its own later direct wait relation. */
    pid_t child=-1;
    ohc_native_binding binding;int directory=-1;uint8_t incarnation[16]={0};
    if(guardPins.attempt || startAuthority || startCancelled || !a || (recoveryAuthority && a!=recoveryAuthority) ||
       !ohc_native_authority_binding(a,&binding) ||
       !ohc_native_authority_recovery(a,&directory,incarnation) ||
       !ohc_guard_incarnation_valid(incarnation))return false;
    int64_t t=now();if(t<0 || binding.launch.deadline<=t || binding.launch.deadline-t>OHC_LEASE_MAX_MS)return false;
    startAuthority=a;
    ohc_start_role_issuer *issuer=ohc_native_authority_start_roles(a,&startPin);
    if(!ohc_start_role_issuer_retain(issuer))return false;
    startIssuer=issuer;
    if(!ohc_native_bindings_equal(&startPin.binding,&binding) ||
       memcmp(startPin.guard,incarnation,sizeof(incarnation)))goto denied;
#ifdef OHC_FIXED_LAUNCHER_FOREGROUND
    if(foreground) {
        ohc_fixed_launcher_foreground_input input=OHC_FIXED_LAUNCHER_INPUT_EMPTY;
        if(!ohc_native_authority_take_launcher_foreground(a,&startPin,&input))goto denied;
        if(!ohc_fixed_launcher_foreground_adopt(foreground,a,startIssuer,&startPin,&input)) {
            ohc_fixed_launcher_input_close(&input);goto denied;
        }
    }
#endif
    ohc_start_guard_roles roles=ohc_start_role_take_guard(startIssuer,a,&startPin);
    if(roles.pins_fd<0)goto denied;
    ohc_start_owner_roles original_owner={-1,-1,-1};
    const ohc_start_owner_roles *for_guard=NULL;
    int publisher=-1;
#ifdef OHC_FIXED_LAUNCHER_FOREGROUND
    if(foreground) {
        original_owner=ohc_start_role_take_owner(startIssuer,a,&startPin);
        publisher=ohc_fixed_launcher_foreground_take_publisher(foreground);
        if(original_owner.lease>=0 && publisher>=0)for_guard=&original_owner;
        else {
            if(publisher>=0)(void)close(publisher);
            close_owner(&original_owner);ohc_start_guard_roles_close(&roles);goto denied;
        }
    }
#endif
    bool spawned=spawnFixed(guard,for_guard,&child,&t,roles.pins.binding.launch.deadline,&roles,publisher,-1);
    if(publisher>=0)(void)close(publisher);
    close_owner(&original_owner);
    ohc_start_guard_roles_close(&roles);
    if(!spawned)goto denied;
#ifdef OHC_FIXED_LAUNCHER_FOREGROUND
    if(foreground) {
        *guard_child=child;
        /* Admission comes only from the authenticated ACTIVE publication.
         * Spawn success (or the legacy pre-start READY) grants nothing. */
        return true;
    }
#endif
    /* Spawn success is not an armed guard receipt. The sealed issuer must
     * query that exact independent incarnation over its own private channel.
     * A missing ready result remains unresolved, never an IDLE/retry grant. */
    ohc_native_sample ready={0};
    guardReady=ohc_native_authority_sample(a,1,&ready) &&
        ohc_native_sample_matches(&ready,&binding,incarnation,1) && ready.fence==OHC_N_FENCE_ARMED &&
        ready.original==OHC_N_NOT_STARTED && start_roles_live() && refresh_spawn_time(&t,binding.launch.deadline);
    if(guardReady)return true;
denied:
#ifdef OHC_FIXED_LAUNCHER_FOREGROUND
    ohc_fixed_launcher_foreground_close(foreground);
#endif
    drop_start_roles();
    return false;
}
bool ohc_native_fixed_launch_guard(ohc_native_authority *a) {
    return launch_guard(a
#ifdef OHC_FIXED_LAUNCHER_FOREGROUND
        ,NULL,NULL
#endif
    );
}
#ifdef OHC_FIXED_LAUNCHER_FOREGROUND
bool ohc_native_fixed_run_launcher(ohc_native_authority *a) {
    ohc_fixed_launcher_foreground foreground={0};
    pid_t child=-1;
    if(!launch_guard(a,&foreground,&child))return false;
    const int64_t deadline=startPin.binding.launch.deadline;
    const struct timespec turn={.tv_nsec=20000000};
    while(ohc_fixed_launcher_foreground_pump(&foreground))(void)nanosleep(&turn,NULL);
    bool consumed=foreground.grant.spent;
    ohc_fixed_launcher_foreground_close(&foreground);
    drop_start_roles();
    /* On proof loss/expiry, closing its endpoint lets the same Guard do
     * Stop/recovery. Observe only this direct child; never signal it or treat
     * failure/loss of wait custody as restoration. */
    for(;;) {
        int status=0;
        pid_t reaped=waitpid(child,&status,WNOHANG);
        if(reaped==child)return consumed && WIFEXITED(status) && WEXITSTATUS(status)==0;
        if(reaped<0 && errno!=EINTR)return false;
        int64_t t=now();
        if(t<0 || (t>=deadline && t-deadline>=61000))return false;
        (void)nanosleep(&turn,NULL);
    }
}
#endif
#else
#include "ScanStartRoleIssuer.h"
bool ohc_native_fixed_pin_guard(ohc_native_authority *a,const ohc_guard_provision_pins *p) {(void)a;(void)p;return false;}
bool ohc_native_fixed_pin_guard_with_owner(ohc_native_authority *a,const ohc_guard_provision_pins *p,
    ohc_start_role_issuer *local) {(void)a;(void)p;(void)local;return false;}
bool ohc_native_fixed_attach_recovery(ohc_native_authority *a,ohc_recovery_journal *j) {(void)a;(void)j;return false;}
bool ohc_native_fixed_checkpoint(ohc_native_authority *a,const ohc_native_candidate *s) {(void)a;(void)s;return false;}
bool ohc_native_fixed_quiesce(ohc_native_authority *a) {(void)a;return false;}
bool ohc_native_fixed_start_on_demand_owner(ohc_native_authority *a,const ohc_recovery_journal *j) {
    (void)a;(void)j;return false;
}
bool ohc_native_fixed_start_on_demand_owner_released(ohc_native_authority *a,const ohc_recovery_journal *j,
    ohc_owner_exec_release release,void *context) {
    (void)a;(void)j;(void)release;(void)context;return false;
}
bool ohc_native_fixed_revoke_on_demand_owner(ohc_native_authority *a,const ohc_recovery_journal *j) {
    (void)a;(void)j;return false;
}
ohc_native_child ohc_native_fixed_original_state(ohc_native_authority *a) {(void)a;return OHC_N_CHILD_UNKNOWN;}
bool ohc_native_fixed_apply(ohc_native_authority *a,ohc_native_effect e) {(void)a;(void)e;return false;}
bool ohc_native_fixed_launch_guard(ohc_native_authority *a) {(void)a;return false;}
#endif
