#if defined(__linux__) && !defined(_POSIX_C_SOURCE)
#define _POSIX_C_SOURCE 200809L
#endif
#include <assert.h>
#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <signal.h>
#include <spawn.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

/* The real posix_spawn and the real file actions are used in every mode.
 * Only the last Owner dup2 setup boundary is fault-injected; the
 * missing-image modes record the real return from posix_spawn. */
#ifndef OHC_FIXED_TEST_DENY
static int inspect_dup2(posix_spawn_file_actions_t *,int,int);
static int inspect_kill(pid_t,int);
static int inspect_clock(clockid_t,struct timespec *);
static int inspect_spawn(pid_t *,const char *,const posix_spawn_file_actions_t *,
    const posix_spawnattr_t *,char *const [],char *const []);
#define posix_spawn inspect_spawn
#define kill inspect_kill
#define posix_spawn_file_actions_adddup2 inspect_dup2
#define clock_gettime inspect_clock
#endif
#include "../theos/scan-owner/ScanNativeFixedCandidate.c"
#undef posix_spawn_file_actions_adddup2
#undef clock_gettime
#undef posix_spawn
#undef kill

#ifdef OHC_FIXED_TEST_DENY
int main(void) {
    assert(!ohc_native_authority_acquire());
    unsigned char dummy=0;
    ohc_native_authority *unissued=(void *)&dummy;
    assert(!ohc_native_fixed_launch_guard(unissued));
    assert(!ohc_native_fixed_apply(unissued,OHC_N_START_ORIGINAL));
    assert(waitpid(-1,NULL,WNOHANG)<0 && errno==ECHILD);
    puts("PASS unavailable provider (no child)");
    return 0;
}
#else
struct ohc_native_authority {
    ohc_start_role_pin pin;
    ohc_start_role_issuer *issuer;
    int directory;
};
static ohc_native_authority authority;
static unsigned lookups,owner_grants;
static int observer=-1,sources[9];
static pid_t guard_pid=-1;
static int guard_spawn_result=-1,owner_spawn_result=-1;
static bool ready_query,armed,apple=true,stack=true,expire_in_setup,setup_fails,shift_clock;
static const char *mode;
static bool is(const char *test) {return !strcmp(mode,test);}
static bool forbid_signal;
static int inspect_kill(pid_t pid,int sig) {
    assert(!forbid_signal);
    return kill(pid,sig);
}
static bool should_spawn(void) {return is("success") || is("untaken-revoke");}
static int inspect_spawn(pid_t *pid,const char *path,const posix_spawn_file_actions_t *actions,
    const posix_spawnattr_t *attr,char *const argv[],char *const env[]) {
    int r=posix_spawn(pid,path,actions,attr,argv,env);
    if(!strcmp(path,FIXED_GUARD))guard_spawn_result=r;
    if(!strcmp(path,FIXED_OWNER))owner_spawn_result=r;
    return r;
}
static void assert_no_children(void) {
    bool failed_exec=is("guard-spawn-failure") || is("spawn-failure");
    if(failed_exec)assert((is("guard-spawn-failure")?guard_spawn_result:owner_spawn_result)==ENOENT);
    int64_t deadline=now()+2000;
    for(;;) {
        int status=0;
        pid_t r=waitpid(-1,&status,WNOHANG);
        if(r<0 && errno==EINTR)continue;
        if(r<0 && errno==ECHILD)return;
        /* Darwin can briefly retain the failed exec child until its exit
         * completes. Never accept a waitable child or a lasting leak. This
         * all-child check is isolated to the fixture, not the launcher. */
        if(r!=0 || !failed_exec || now()>=deadline) {
            fprintf(stderr,"%s: unexpected waitpid=%ld status=%d errno=%d (spawn guard=%d owner=%d)\n",
                mode,(long)r,status,errno,guard_spawn_result,owner_spawn_result);
            abort();
        }
        assert(poll(NULL,0,5)==0);
    }
}
static unsigned fd_count(void) {
    unsigned n=0;
    for(int fd=3;fd<256;fd++)if(fcntl(fd,F_GETFD)>=0)n++;
    return n;
}
static int inspect_dup2(posix_spawn_file_actions_t *f,int from,int to) {
    assert(to>=3 && to<=8 && from>to && fcntl(from,F_GETFD)==FD_CLOEXEC);
    assert(sources[to]==-1);sources[to]=from;
    if(to==5 && setup_fails)return EINVAL;
    if(to==5 && expire_in_setup)shift_clock=true;
    return posix_spawn_file_actions_adddup2(f,from,to);
}
static int inspect_clock(clockid_t c,struct timespec *t) {
    if(!shift_clock)return clock_gettime(c,t);
    int64_t deadline=authority.pin.binding.launch.deadline;
    *t=(struct timespec){.tv_sec=deadline/1000,.tv_nsec=(deadline%1000)*1000000};
    return 0;
}
static void read_all(int fd,void *bytes,size_t size) {
    char *out=bytes;
    while(size) {
        struct pollfd p={.fd=fd,.events=POLLIN};
        assert(poll(&p,1,5000)==1);
        ssize_t n=read(fd,out,size);
        assert(n>0);out+=n;size-=(size_t)n;
    }
}
static void tag(int fd,char value) {
    char got;
    read_all(fd,&got,1);assert(got==value);
}
static void eof(int fd) {
    struct pollfd p={.fd=fd,.events=POLLIN};
    char byte;
    assert(poll(&p,1,5000)==1 && read(fd,&byte,1)==0);
}
static void put(int fd,char value) {assert(send(fd,&value,1,0)==1);}
static void assert_sources_closed(int first,int last) {
    for(int fd=first;fd<=last;fd++)assert(sources[fd]>=0 && fcntl(sources[fd],F_GETFD)<0 && errno==EBADF);
}
bool ohc_native_authority_binding(ohc_native_authority *a,ohc_native_binding *b) {
    if(a!=&authority)return false;
    *b=a->pin.binding;return true;
}
bool ohc_native_authority_recovery(ohc_native_authority *a,int *d,uint8_t guard[16]) {
    if(a!=&authority)return false;
    *d=a->directory;memcpy(guard,a->pin.guard,16);return true;
}
ohc_start_role_issuer *ohc_native_authority_start_roles(ohc_native_authority *a,ohc_start_role_pin *p) {
    assert(a==&authority && ++lookups==1);
    *p=a->pin;
    if(is("wrong-attempt"))p->attempt++;
    return a->issuer;
}
bool ohc_native_authority_effect(ohc_native_authority *a,ohc_native_effect e) {
    assert(a==&authority);
    switch(e) {
    case OHC_N_ARM:armed=true;return true;
    case OHC_N_UNLOAD_DAEMON:apple=false;return true;
    case OHC_N_UNLOAD_TOOL:return true;
    case OHC_N_UNLOAD_STACK:stack=false;return true;
    case OHC_N_LOAD_STACK:stack=true;return true;
    case OHC_N_START_ORIGINAL:assert(++owner_grants==1);return true;
    case OHC_N_REVOKE:return true;
    default:assert(!"unexpected fixture effect");return false;
    }
}
bool ohc_native_authority_sample(ohc_native_authority *a,uint64_t q,ohc_native_sample *s) {
    assert(a==&authority);
    *s=(ohc_native_sample){.binding=a->pin.binding,.query=q,
        .original=ready_query?OHC_N_NOT_STARTED:ohc_native_fixed_original_state(a),
        .fence=armed||ready_query?OHC_N_FENCE_ARMED:OHC_N_FENCE_PREARM,
        .apple_jobs=apple?OHC_N_PRESENT:OHC_N_ABSENT,.apple_processes=apple?OHC_N_PRESENT:OHC_N_ABSENT,
        .apple_btserver_le_job=apple?OHC_N_PRESENT:OHC_N_ABSENT,
        .stack_job=stack?OHC_N_PRESENT:OHC_N_ABSENT,.stack_process=stack?OHC_N_PRESENT:OHC_N_ABSENT,
        .off=OHC_N_OFF_OBSERVED,.recovery_helpers=OHC_N_ABSENT};
    memcpy(s->guard_incarnation,a->pin.guard,16);
    if(ready_query) {
        assert(q==1);
        read_all(observer,&guard_pid,sizeof(guard_pid));assert(guard_pid>0);
        if(is("not-ready"))s->fence=OHC_N_FENCE_PREARM;
    }
    return true;
}
/* No legacy Owner-descriptor or lease provider is linked: any use by the
 * fixed backend would fail the fixture link. */
static void pair(int ends[2]) {
    assert(socketpair(AF_UNIX,SOCK_STREAM,0,ends)==0);
    for(int i=0;i<2;i++)assert(fcntl(ends[i],F_SETFD,FD_CLOEXEC)==0);
}
static void reap(pid_t pid,int code) {
    int status;
    assert(pid>0 && waitpid(pid,&status,0)==pid && WIFEXITED(status) && WEXITSTATUS(status)==code);
}
static bool gated_mode(void) {return is("on-demand-owner-release") || is("on-demand-owner-release-denied");}
static bool demand_mode(void) {return is("on-demand-owner") || gated_mode() ||
    is("on-demand-owner-lost-wait") || is("on-demand-owner-lost-wait-stop");}
static bool release_owner(ohc_native_authority *a,const ohc_recovery_journal *j,pid_t child,int gate,
    int64_t deadline,bool *definitely_unsent,void *context) {
    assert(definitely_unsent);*definitely_unsent=true;
    assert(a==&authority && j->last.intent==OHC_N_START_ORIGINAL+1 && j->last.child==OHC_R_SPAWN_INTENT);
    assert(child==originalChild && child>0 && now()<deadline && j->last.binding.launch.deadline==deadline);
    int peer=*(int *)context;
    struct pollfd radio={.fd=peer,.events=POLLIN};
    tag(gate,'R');assert(poll(&radio,1,0)==0);
    if(is("on-demand-owner-release-denied"))return false;
    *definitely_unsent=false;put(gate,'G');return true;
}
static void on_demand_owner(ohc_recovery_journal *j,int lease_peer) {
    ohc_start_owner_roles transfer=ohc_start_role_take_owner(authority.issuer,&authority,&authority.pin);
    assert(transfer.lease>=0);
    ohc_start_role_issuer *local=ohc_start_role_issuer_import_owner(&authority,&authority.pin,&transfer);
    assert(local && transfer.control==-1 && transfer.media==-1 && transfer.lease==-1);
    const ohc_guard_provision_pins pins={.version=OHC_GUARD_PROVISION_VERSION,.size=sizeof(pins),
        .attempt=authority.pin.attempt,.binding=authority.pin.binding,.guard_incarnation={9}};
    assert(ohc_native_fixed_pin_guard_with_owner(&authority,&pins,local));
    ohc_start_role_issuer_release(local);
    ohc_recovery_record r=j->last;
    r.absent_baseline_query=1;assert(checkpoint(r));
    r=j->last;r.state=OHC_N_RELEASE_APPLE;assert(checkpoint(r));
    r=j->last;r.state=OHC_N_RELEASE_STACK;assert(checkpoint(r));
    assert(!ohc_native_fixed_apply(&authority,OHC_N_LOAD_STACK) && !owner_grants);
    r=j->last;r.state=OHC_N_START;assert(checkpoint(r));
    assert(!ohc_native_fixed_start_on_demand_owner(&authority,j) && !owner_grants);
    /* The on-demand journal, not the executor, writes the START intent and
     * later moves its directly owned child to RUNNING. */
    r=j->last;r.child=OHC_R_SPAWN_INTENT;r.intent=OHC_N_START_ORIGINAL+1;assert(checkpoint(r));
    const uint64_t before=j->last.sequence;
    if(gated_mode()) {
        const bool released=ohc_native_fixed_start_on_demand_owner_released(&authority,j,release_owner,&lease_peer);
        assert(released!=is("on-demand-owner-release-denied"));
        if(!released) {
            assert(originalChild<0 && j->last.child==OHC_R_SPAWN_INTENT && j->last.sequence==before);
            assert_sources_closed(3,6);
            return;
        }
        assert_sources_closed(6,6);
    } else assert(ohc_native_fixed_start_on_demand_owner(&authority,j));
    assert(j->last.sequence==before && owner_grants==1 && !ohc_native_fixed_start_on_demand_owner(&authority,j));
    r=j->last;r.child=OHC_R_RUNNING;r.intent=0;assert(checkpoint(r));
    tag(lease_peer,'L');
    assert(ohc_native_fixed_original_state(&authority)==OHC_N_CHILD_RUNNING);
    const pid_t child=originalChild;
    if(is("on-demand-owner-lost-wait") || is("on-demand-owner-lost-wait-stop")) {
        /* A competing waiter consumed the test child. Neither cancellation
         * path may signal its old PID, even once. */
        assert(!kill(child,SIGKILL) && waitpid(child,NULL,0)==child);
        forbid_signal=true;
        if(is("on-demand-owner-lost-wait-stop")) {
            assert(!request_original_stop(now()));
            assert(!ohc_native_fixed_quiesce(&authority));
        } else assert(!ohc_native_fixed_quiesce(&authority));
        assert(originalChild<0 && originalState==OHC_N_CHILD_UNKNOWN && j->last.child==OHC_R_RUNNING);
        forbid_signal=false;
        puts("DIRECT_OWNER_LOST_WAIT_DENIED_WITHOUT_SIGNAL");return;
    }
    assert(ohc_native_fixed_quiesce(&authority));
    assert(j->last.child==OHC_R_EXITED && waitpid(child,NULL,WNOHANG)<0 && errno==ECHILD);
    assert_sources_closed(3,5);
}
int main(int argc,char **argv) {
    assert(argc==2);mode=argv[1];alarm(20);umask(077);
    for(size_t i=0;i<sizeof(sources)/sizeof(sources[0]);i++)sources[i]=-1;
    char path[]="/tmp/ohc-fixed-owner-XXXXXX";
    assert(mkdtemp(path));
    int64_t deadline=now()+(is("expired")?2500:12000);
    authority=(ohc_native_authority){.directory=open(path,O_RDONLY|O_CLOEXEC),.pin={.attempt=19,.guard={9},.binding={
        .launch={.instance={1},.caller_token={2},.guard_token={3},.generation=4,
            .policy_epoch=5,.connection=6,.deadline=deadline},
        .video={.instance={1},.peer={7},.profile={8},.generation=4,.deadline=deadline}}}};
    assert(authority.directory>=0);
    ohc_recovery_journal journal;
    assert(ohc_recovery_journal_open(&journal,authority.directory,&authority.pin.binding,authority.pin.guard)==OHC_R_FRESH);
    assert(ohc_native_fixed_attach_recovery(&authority,&journal));
    int lease_pair[2],observer_pair[2];pair(lease_pair);pair(observer_pair);observer=observer_pair[0];
    ohc_lease_channel lease={.fd=lease_pair[0],.generation=4,.deadline=deadline};
    if(demand_mode()) {
        /* The fixture itself is the Guard peer; keep its lease end rather
         * than transferring it to a launcher issuer, which may move the FD. */
        authority.issuer=ohc_start_role_issuer_create(&authority,&authority.pin,&lease);
        assert(!close(observer_pair[1]));
    } else {
        authority.issuer=ohc_start_role_issuer_create_with_guard(&authority,&authority.pin,&lease,lease_pair[1],observer_pair[1]);
    }
    assert(authority.issuer && lease.fd<0);
    ohc_start_foreground_roles foreground={-1,-1};
    if(!should_spawn()) {
        foreground=ohc_start_role_take_foreground(authority.issuer,&authority,&authority.pin);
        assert(foreground.control>=0 && foreground.media>=0);
    }
    if(demand_mode()) {
        on_demand_owner(&journal,lease_pair[1]);
        eof(lease_pair[1]);assert(!close(lease_pair[1]));
        assert_no_children();
        close(observer);close(foreground.control);close(foreground.media);
        ohc_start_role_issuer_destroy(authority.issuer);
        ohc_recovery_journal_close(&journal);
        assert(!unlinkat(authority.directory,"recovery.journal",0) && !unlinkat(authority.directory,"recovery.lock",0));
        assert(!close(authority.directory) && !rmdir(path));
        puts(gated_mode()?"FIXED_ON_DEMAND_OWNER_RELEASE_GATE_OK;BEFORE_ARM;DIRECT_REAP;SYNTHETIC_RELEASE;NO_RADIO":
            "FIXED_ON_DEMAND_OWNER_EXEC_OK;STAGED_ROLES;OWNED_INTENT;DIRECT_REAP;NO_RADIO");
        return 0;
    }
    if(is("cancel-before-guard")) {
        assert(ohc_native_fixed_apply(&authority,OHC_N_REVOKE));
        /* The unclaimed issuer still belongs to the provider, not the fixed
         * executor, which must not look it up after cancellation. */
        assert(!ohc_native_fixed_launch_guard(&authority) && !lookups);
        ohc_start_role_issuer_revoke(authority.issuer);
    } else {
        ready_query=true;
        assert(ohc_native_fixed_launch_guard(&authority)==(!is("not-ready") && !is("wrong-attempt") && !is("guard-spawn-failure")));
        ready_query=false;
        assert(!ohc_native_fixed_launch_guard(&authority) && lookups==1);
        if(guard_pid>0 || is("guard-spawn-failure"))assert_sources_closed(6,8);
    }
    if(is("not-ready") || is("wrong-attempt") || is("cancel-before-guard") || is("guard-spawn-failure")) {
        assert(!ohc_native_fixed_apply(&authority,OHC_N_START_ORIGINAL) && !owner_grants);
    } else {
        ohc_native_candidate candidate={0};
        assert(ohc_native_begin(&candidate,&authority,&authority.pin.binding,authority.pin.guard,now));
        assert(ohc_native_fixed_checkpoint(&authority,&candidate));
        for(int i=0;i<2;i++) {
            assert(ohc_native_tick(&candidate,now()));
            assert(ohc_native_fixed_checkpoint(&authority,&candidate));
        }
        assert(candidate.state==OHC_N_START);
        if(is("cancel")) {
            assert(ohc_native_stop(&candidate,4));
            assert(!ohc_native_fixed_apply(&authority,OHC_N_START_ORIGINAL) && !owner_grants);
        } else if(is("expired")) {
            while(now()<deadline)assert(poll(NULL,0,5)==0);
            assert(!ohc_native_fixed_apply(&authority,OHC_N_START_ORIGINAL) && !owner_grants);
        } else {
            if(is("issuer-lost")) {
                ohc_start_role_issuer_destroy(authority.issuer);authority.issuer=NULL;
            }
            if(is("binding"))authority.pin.binding.launch.connection++;
            expire_in_setup=is("setup-deadline");setup_fails=is("setup-failure");
            bool started=(is("issuer-lost") || is("binding"))?
                ohc_native_fixed_apply(&authority,OHC_N_START_ORIGINAL):ohc_native_tick(&candidate,now());
            assert(started==should_spawn());
            if(should_spawn() || is("spawn-failure") || expire_in_setup || setup_fails) {
                assert(owner_grants==1);
                assert_sources_closed(3,5);
            } else assert(!owner_grants);
            assert(!ohc_native_fixed_apply(&authority,OHC_N_START_ORIGINAL));
            if(started) {
                assert(candidate.state==OHC_N_ACTIVE && journal.last.child==OHC_R_RUNNING);
                tag(observer,'L');
                pid_t owner_pid=originalChild;
                assert(owner_pid>0 && owner_pid!=guard_pid);
                if(is("success")) {
                    /* Untaken foreground survives the successful spawn handoff. */
                    foreground=ohc_start_role_take_foreground(authority.issuer,&authority,&authority.pin);
                    assert(foreground.control>=0 && foreground.media>=0);
                    pid_t actual=-1;read_all(foreground.control,&actual,sizeof(actual));
                    assert(actual==owner_pid);
                    tag(foreground.control,'C');tag(foreground.media,'M');
                    put(foreground.control,'c');put(foreground.media,'m');tag(foreground.control,'R');
                }
                pid_t unrelated=fork();assert(unrelated>=0);
                if(!unrelated)_exit(42);
                unsigned before=fd_count();
                assert(ohc_native_stop(&candidate,4));
                assert(fd_count()+(is("untaken-revoke")?2u:0u)==before);
                int64_t stop=now()+3000;
                while(ohc_native_fixed_original_state(&authority)==OHC_N_CHILD_RUNNING && now()<stop)
                    assert(poll(NULL,0,5)==0);
                assert(ohc_native_fixed_original_state(&authority)==OHC_N_CHILD_EXITED && journal.last.child==OHC_R_EXITED);
                assert(waitpid(owner_pid,NULL,WNOHANG)<0 && errno==ECHILD);
                assert(waitpid(guard_pid,NULL,WNOHANG)==0);
                reap(unrelated,42);
                assert(!ohc_native_fixed_apply(&authority,OHC_N_START_ORIGINAL) && owner_grants==1);
            } else if(owner_grants)assert(journal.last.child==OHC_R_SPAWN_INTENT);
        }
    }
    if(foreground.control>=0) {eof(foreground.control);eof(foreground.media);}
    if(guard_pid>0) {tag(observer,'E');put(observer,'Q');reap(guard_pid,0);}
    else eof(observer);
    assert_no_children();
    close(observer);close(foreground.control);close(foreground.media);
    ohc_start_role_issuer_destroy(authority.issuer);
    ohc_recovery_journal_close(&journal);
    assert(!unlinkat(authority.directory,"recovery.journal",0) && !unlinkat(authority.directory,"recovery.lock",0));
    assert(!close(authority.directory) && !rmdir(path));
    printf("PASS fixed Owner %s (synthetic authority; real POSIX process and FD paths)\n",mode);
    return 0;
}
#endif
