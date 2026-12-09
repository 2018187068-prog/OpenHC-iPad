#if defined(__linux__) && !defined(_GNU_SOURCE)
#define _GNU_SOURCE
#endif
#include "../theos/scan-owner/ScanOnDemandGuard.h"
#include "../theos/scan-owner/ScanLeaseChannel.h"
#include "../theos/scan-owner/ScanPrivateStackEndpoint.h"
#include "../theos/scan-owner/ScanPrivateStackSessionCreate.h"
#include "../theos/scan-owner/ScanPrivateStackChild.h"
#include "../theos/scan-owner/ScanPrivateStackGuardChannel.h"
#include "../theos/scan-owner/ScanPrivateStackObservation.h"
#include <assert.h>
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <poll.h>
#include <stdio.h>
#include <spawn.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/un.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

#if defined(OHC_ON_DEMAND_TARGET_OBSERVER) && defined(__APPLE__)
#include <mach/mach.h>
#include "../theos/scan-owner/ScanPrivateStackDaemonAdmission.h"
#include "../theos/scan-owner/ScanPrivateStackLifecycle.h"
#include "../theos/scan-owner/ScanOwnerExecRelease.h"

static bool fixture_stack_io_until(int fd,void *data,size_t size,bool sending,int64_t end) {
    uint8_t *bytes=data;
    while(size) {
        const int64_t now=ohc_lease_now();
        if(now<0 || now>=end)return false;
        struct pollfd p={.fd=fd,.events=sending?POLLOUT:POLLIN};
        const int ready=poll(&p,1,end-now>100?100:(int)(end-now));
        if(!ready || (ready<0 && errno==EINTR))continue;
        if(ready<0)return false;
        ssize_t n=sending?send(fd,bytes,size,MSG_DONTWAIT):recv(fd,bytes,size,MSG_DONTWAIT);
        if(n<0 && (errno==EINTR || errno==EAGAIN || errno==EWOULDBLOCK))continue;
        if(n<=0)return false;
        bytes+=(size_t)n;size-=(size_t)n;
    }
    return size==0 && ohc_lease_now()<end;
}
bool ohc_fixture_stack_io(int fd,void *data,size_t size,bool sending) {
    return fixture_stack_io_until(fd,data,size,sending,ohc_lease_now()+2000);
}
#endif
static const char *fixture_executable;
struct ohc_native_authority {
    ohc_native_binding binding;
    ohc_on_demand_facts facts;
    pid_t owner;
    ohc_private_stack_child stack_child;
    int owner_release, directory;
    ohc_private_stack_session session;
    int observer_fd, snapshot_fd;
    const char *path;
    ohc_native_presence daemon_job,tool_job;
    int64_t cleanup;
    unsigned effects[OHC_N_EFFECT_COUNT];
    bool reject_spawn;
    bool cancel_after_daemon_unload;
    bool hide_daemon_during_restore, deny_sample, expire_before_stack_intent, cancel_after_stack_sample;
    unsigned stack_start_checks;
    const ohc_recovery_journal *journal;
    const ohc_recovery_journal *cancel_during_tool_intent, *cancel_during_stack_intent;
    bool omit_stack_custody;
    bool missing_executable;
    bool fail_storage_after_spawn;
    bool verify_issuer_fd;
    unsigned reap_on_state_query;
#ifdef OHC_ON_DEMAND_TARGET_OBSERVER
    ohc_private_stack_peer_identity daemon_identity;
#ifdef __APPLE__
    ohc_private_stack_peer_identity role_issuer_identity,role_observer_identity;
    ohc_private_stack_owner_channel owner_sender;
    ohc_start_role_pin owner_pin;
#endif
#endif
};
#ifdef OHC_ON_DEMAND_EXEC_FIXTURE
static void fixture_refresh(ohc_native_authority *);
#endif
bool ohc_native_authority_binding(ohc_native_authority *a,ohc_native_binding *b) {
    if(!a || !b)return false;
    *b=a->binding;
#ifdef OHC_ON_DEMAND_EXEC_FIXTURE
    fixture_refresh(a);
#endif
    return true;
}
bool ohc_native_authority_sample(ohc_native_authority *a,uint64_t q,ohc_native_sample *s) {
    (void)a;(void)q;(void)s;abort(); /* The fixture must use the observer channel. */
}
#ifndef OHC_ON_DEMAND_FIXED_OWNER_EXEC_FIXTURE
bool ohc_native_fixed_apply(ohc_native_authority *a,ohc_native_effect e) {
    (void)a;(void)e;abort(); /* Must not enter the shared BTstack backend. */
}
static bool reap(ohc_native_authority *a);
ohc_native_child ohc_native_fixed_original_state(ohc_native_authority *a) {
    if(a->reap_on_state_query && !--a->reap_on_state_query)assert(reap(a));
    return a->facts.sample.original;
}
static bool reap(ohc_native_authority *a) {
    if(a->owner<=0)return true;
    int status;
    const bool ok=!close(a->owner_release) && waitpid(a->owner,&status,0)==a->owner &&
        WIFEXITED(status) && WEXITSTATUS(status)==0;
    a->owner=-1;a->owner_release=-1;
    a->facts.sample.original=ok?OHC_N_CHILD_EXITED:OHC_N_CHILD_UNKNOWN;
    return ok;
}
bool ohc_native_fixed_quiesce(ohc_native_authority *a) {return reap(a);}
#endif
static bool test_direct_effect(ohc_native_authority *authority,const ohc_recovery_journal *journal,
    ohc_native_effect effect) {
    (void)authority; (void)journal; (void)effect;
    abort();
}
static void apple(ohc_native_authority *a,ohc_native_presence value) {
    a->daemon_job=a->tool_job=value;
    a->facts.sample.apple_jobs=a->facts.sample.apple_processes=a->facts.sample.apple_btserver_le_job=value;
}
static void stack(ohc_native_authority *a,bool own) {
    a->facts.sample.stack_job=OHC_N_ABSENT;
    a->facts.sample.stack_process=own?OHC_N_PRESENT:OHC_N_ABSENT;
    a->facts.sample.off=own?OHC_N_OFF_OBSERVED:OHC_N_OFF_UNKNOWN;
    a->facts.endpoint=own?OHC_OD_ENDPOINT_OWNED:OHC_OD_ENDPOINT_ABSENT;
}
static bool stop_stack(ohc_native_authority *a) {
#if defined(OHC_ON_DEMAND_TARGET_OBSERVER) && defined(__APPLE__)
    ohc_private_stack_owner_channel_close(&a->owner_sender);
#endif
    if(!a->stack_child.attempted)return true;
    const bool ok=ohc_private_stack_child_quiesce(&a->stack_child,ohc_lease_now()+2000);
    if(ok)stack(a,false);
    return ok;
}
bool ohc_on_demand_guard_quiesce(ohc_native_authority *a) {return stop_stack(a);}
#if defined(OHC_ON_DEMAND_TARGET_OBSERVER) && defined(__APPLE__)
typedef struct {
    ohc_native_authority *authority;
    ohc_private_stack_role_pins roles;
    int issuer_fd;
} fixture_stack_start;
static bool fixture_stack_live(void *context,const ohc_private_stack_start_pins *pins) {
    fixture_stack_start *start=context;
    return ohc_native_bindings_equal(&start->authority->binding,&pins->transaction.binding) &&
        start->roles.transaction.attempt==pins->transaction.attempt &&
        ohc_private_stack_peer_identity_equal(&start->roles.guard,&pins->guard) &&
        !memcmp(start->roles.transaction.guard,pins->transaction.guard,sizeof(pins->transaction.guard));
}
static bool fixture_stack_provision(void *context,int fd,const ohc_private_stack_peer_identity *identity,int64_t end) {
    fixture_stack_start *start=context;char byte=0;int enabled=1;
    if(setsockopt(fd,SOL_SOCKET,SO_NOSIGPIPE,&enabled,sizeof(enabled)))return false;
    start->roles.daemon=*identity;
    if(!fixture_stack_io_until(fd,&start->roles,sizeof(start->roles),true,end) ||
       !fixture_stack_io_until(fd,&byte,1,false,end) || byte!='A')return false;
    byte=0;
    if(!fixture_stack_io_until(start->issuer_fd,&byte,1,false,end) || byte!='D')return false;
    int issuer_fd=start->issuer_fd;start->issuer_fd=-1;
    return ohc_private_stack_owner_channel_adopt(&start->authority->owner_sender,issuer_fd,&start->roles,
        start->roles.issuer.code_hash,true);
}
static bool owner_start_live(void *unused) {
    (void)unused;
    struct pollfd original_lease={.fd=7,.events=POLLIN};
    return poll(&original_lease,1,0)==0;
}
bool ohc_native_authority_owner_release_source(ohc_native_authority *a,const ohc_recovery_journal *j,
    ohc_owner_release_source *out) {
    if(!a || !j || !out || !ohc_native_bindings_equal(&a->owner_pin.binding,&j->last.binding))return false;
    *out=(ohc_owner_release_source){.pin=a->owner_pin,.channel=&a->owner_sender,.live=owner_start_live};
    return true;
}
bool ohc_native_authority_owner_release_guard(ohc_native_authority *a,const ohc_native_binding *b,
    ohc_private_stack_peer_identity *out) {
    (void)a;(void)b;(void)out;return false; /* This fixture exercises Guard side. */
}
static bool start_owner(ohc_native_authority *a,ohc_recovery_journal *j) {
    int pair[2];if(socketpair(AF_UNIX,SOCK_STREAM,0,pair))return false;
    const int child=fcntl(pair[1],F_DUPFD_CLOEXEC,16);
    close(pair[1]);
    if(child<0){close(pair[0]);return false;}
    posix_spawn_file_actions_t actions;posix_spawnattr_t attrs;
    const bool fa=!posix_spawn_file_actions_init(&actions),at=!posix_spawnattr_init(&attrs);
    char *const argv[]={(char *)fixture_executable,"--inert-owner",(char *)a->path,NULL};
    char *const env[]={NULL};
    const bool spawned=fa && at && !posix_spawnattr_setflags(&attrs,POSIX_SPAWN_CLOEXEC_DEFAULT) &&
        !posix_spawn_file_actions_adddup2(&actions,child,3) &&
        !posix_spawn(&a->owner,fixture_executable,&actions,&attrs,argv,env);
    if(fa)posix_spawn_file_actions_destroy(&actions);
    if(at)posix_spawnattr_destroy(&attrs);
    close(child);
    if(!spawned){close(pair[0]);return false;}
    a->owner_release=pair[0];
    int64_t end=ohc_lease_now()+2000;if(end>j->last.binding.launch.deadline)end=j->last.binding.launch.deadline;
    char byte=0;
    bool definitely_unsent=false;
    if(!ohc_owner_exec_release_guard(a,j,a->owner,pair[0],j->last.binding.launch.deadline,&definitely_unsent,NULL) ||
       definitely_unsent ||
       !fixture_stack_io_until(pair[0],&byte,1,false,end) || byte!='C')return false;
    a->facts.sample.original=OHC_N_CHILD_RUNNING;return true;
}
static int inert_owner(const char *path) {
    char byte='R';alarm(10);
    if(!ohc_fixture_stack_io(3,&byte,1,true) || !ohc_fixture_stack_io(3,&byte,1,false) || byte!='G')return 2;
    struct sockaddr_un address={.sun_family=AF_UNIX};
    int n=snprintf(address.sun_path,sizeof(address.sun_path),"%s/stack.sock",path);
    if(n<=0 || (size_t)n>=sizeof(address.sun_path))return 2;
    int fd=socket(AF_UNIX,SOCK_STREAM,0);
    if(fd<0 || connect(fd,(struct sockaddr *)&address,sizeof(address)))return 2;
    uint8_t req[]={1,0,0,0,3,0,1,0xf4,0},reply[9]={0};
    const uint8_t expected[]={4,0,0,0,3,0,0x60,1,0};
    const bool ok=ohc_fixture_stack_io(fd,req,sizeof(req),true) &&
        ohc_fixture_stack_io(fd,reply,sizeof(reply),false) && !memcmp(reply,expected,sizeof(reply));
    close(fd);if(!ok)return 2;
    byte='C';if(!ohc_fixture_stack_io(3,&byte,1,true))return 2;
    return read(3,&byte,1)==0?0:2;
}
#endif
static bool start_stack(ohc_native_authority *a,ohc_recovery_journal *j) {
    const char *path=a->missing_executable?"/openhc-fixture-nonexistent/daemon":fixture_executable;
#if defined(OHC_ON_DEMAND_TARGET_OBSERVER) && defined(__APPLE__)
    /* The test issuer pins this exact executable; the deployment link does
     * not delegate identity selection to the daemon or use these fixture pins. */
    ohc_private_stack_start_pins pins={.transaction={.binding=j->last.binding,.attempt=42}};
    if(!ohc_private_stack_identity_self(&pins.guard))return false;
    memcpy(pins.transaction.guard,j->last.guard_incarnation,sizeof(pins.transaction.guard));
    memcpy(pins.expected_daemon_hash,a->role_issuer_identity.code_hash,sizeof(pins.expected_daemon_hash));
    int issuer[2];if(socketpair(AF_UNIX,SOCK_STREAM,0,issuer))return false;
    fixture_stack_start fixture={.authority=a,.issuer_fd=issuer[0],.roles={.transaction=pins.transaction,
        .issuer=pins.guard,.guard=pins.guard,.observer=a->role_observer_identity,
        .recovery_not_after=j->last.binding.launch.deadline+60000}};
    const ohc_private_stack_start_provider provider={.live=fixture_stack_live,.provision=fixture_stack_provision,
        .context=&fixture,.pass_issuer=true,.issuer_fd=issuer[1]};
    ohc_private_stack_peer_identity rejected={0};
    ohc_private_stack_start_pins wrong=pins;wrong.transaction.guard[0]^=1;
    assert(!ohc_private_stack_start(&a->stack_child,j,&a->session,path,&wrong,provider,&rejected));
    assert(!a->stack_child.attempted && j->last.stack_child==OHC_R_NOT_STARTED);
    const bool ok=ohc_private_stack_start(&a->stack_child,j,&a->session,path,&pins,provider,&a->daemon_identity);
    close(issuer[1]);if(fixture.issuer_fd>=0)close(fixture.issuer_fd);
    if(ok) {
        a->owner_pin=pins.transaction;
        uint8_t wrong_hash[20];memcpy(wrong_hash,pins.expected_daemon_hash,sizeof(wrong_hash));wrong_hash[0]^=1;
        assert(!ohc_private_stack_child_identity(&a->stack_child,wrong_hash,j->last.binding.launch.deadline,&rejected));
        assert(!memcmp(&rejected,&(ohc_private_stack_peer_identity){0},sizeof(rejected)));
        assert(!ohc_private_stack_child_identity(&a->stack_child,a->daemon_identity.code_hash,ohc_lease_now(),&rejected));
    }
#else
    int issuer[2]={-1,-1};
    if(a->verify_issuer_fd) {
        int wrong[2];assert(!pipe(wrong));
        assert(!ohc_private_stack_child_spawn_with_issuer(&a->stack_child,j,&a->session,path,wrong[0]));
        assert(!a->stack_child.attempted && j->last.stack_child==OHC_R_NOT_STARTED);
        close(wrong[0]);close(wrong[1]);
        assert(!socketpair(AF_UNIX,SOCK_STREAM,0,issuer));
        assert(write(issuer[0],"I",1)==1);
    }
    const bool spawned=a->verify_issuer_fd?
        ohc_private_stack_child_spawn_with_issuer(&a->stack_child,j,&a->session,path,issuer[1]):
        ohc_private_stack_child_spawn(&a->stack_child,j,&a->session,path);
    if(issuer[1]>=0)close(issuer[1]);
    if(!spawned) {if(issuer[0]>=0)close(issuer[0]);return false;}
    int64_t end=ohc_lease_now()+2000;
    if(end>j->last.binding.launch.deadline)end=j->last.binding.launch.deadline;
    bool ok=ohc_private_stack_child_ready(&a->stack_child,end);
    if(issuer[0]>=0) {
        char byte=0;
        ok=ok && recv(issuer[0],&byte,1,MSG_DONTWAIT)==1 && byte=='Y';
        close(issuer[0]);
    }
#endif
    if(ok)stack(a,true);
    if(ok && a->fail_storage_after_spawn) {
        /* Replace only this fixture's journal descriptor with a read-only
         * handle after exec. Subsequent intent completion must fail on disk. */
        int read_only=openat(j->directory,"recovery.journal",O_RDONLY|O_CLOEXEC|O_NOFOLLOW);
        assert(read_only>=0 && dup2(read_only,j->file)==j->file);
        close(read_only);
    }
    return ok;
}
bool ohc_on_demand_guard_effect(ohc_native_authority *a,ohc_recovery_journal *j,ohc_native_effect e) {
    assert(j->last.absent_baseline_query==1 && j->last.intent==(unsigned)e+1 && j->writable);
    assert(++a->effects[e]==1);
    switch(e) {
        case OHC_N_ARM:a->facts.sample.fence=OHC_N_FENCE_ARMED;return true;
        case OHC_N_UNLOAD_DAEMON:
            if(a->cancel_after_daemon_unload) {
                a->daemon_job=OHC_N_ABSENT;
                a->facts.sample.apple_jobs=a->facts.sample.apple_processes=OHC_N_UNKNOWN;
            }
            return true;
        case OHC_N_UNLOAD_TOOL:apple(a,OHC_N_ABSENT);return true;
        case OHC_N_LOAD_STACK:
            if(a->omit_stack_custody)return true; /* malicious/buggy provider postcondition negative */
            if(!start_stack(a,j))return false;
            return true;
        case OHC_N_START_ORIGINAL: {
            assert(j->last.child==OHC_R_SPAWN_INTENT);
            if(a->reject_spawn)return false;
#if defined(OHC_ON_DEMAND_FIXED_OWNER_EXEC_FIXTURE)
            abort(); /* The fixed direct executor alone may start this Owner. */
#elif defined(OHC_ON_DEMAND_TARGET_OBSERVER) && defined(__APPLE__)
            return start_owner(a,j);
#else
            int p[2];assert(!pipe(p));
            a->owner=fork();assert(a->owner>=0);
            if(!a->owner) {char x;close(p[1]);close(a->stack_child.control);close(a->observer_fd);close(a->snapshot_fd);
                _exit(read(p[0],&x,1)==0?0:1);}
            close(p[0]);a->owner_release=p[1];a->facts.sample.original=OHC_N_CHILD_RUNNING;return true;
#endif
        }
#ifdef OHC_ON_DEMAND_FIXED_OWNER_EXEC_FIXTURE
        case OHC_N_REVOKE:abort();
#else
        case OHC_N_REVOKE:return reap(a);
#endif
        case OHC_N_UNLOAD_STACK:
            if(!ohc_private_stack_child_stop(&a->stack_child,j,ohc_lease_now()+2000))return false;
            stack(a,false);
            return true;
        case OHC_N_LOAD_TOOL:return true;
        case OHC_N_LOAD_DAEMON:apple(a,OHC_N_PRESENT);return true;
        case OHC_N_FINALIZE:a->cleanup=ohc_lease_now();a->facts.sample.fence=OHC_N_FENCE_FINALIZED;return true;
        default:abort();
    }
}
typedef struct {
    ohc_observer_reply reply;pid_t stack_pid;bool deny_sample;
#ifdef OHC_ON_DEMAND_TARGET_OBSERVER
    ohc_private_stack_peer_identity daemon_identity;
#endif
} snapshot;
typedef struct {int input,directory;const char *path;bool wrong_session,wrong_endpoint;uint64_t device,inode;} observer_context;
static bool peer_is(int fd,void *context) {
    const pid_t pid=*(pid_t *)context;
#ifdef __APPLE__
    pid_t actual=0;socklen_t size=sizeof(actual);
    return !getsockopt(fd,SOL_LOCAL,LOCAL_PEERPID,&actual,&size) && size==sizeof(actual) && actual==pid;
#else
    struct ucred actual={0};socklen_t size=sizeof(actual);
    return !getsockopt(fd,SOL_SOCKET,SO_PEERCRED,&actual,&size) && size==sizeof(actual) &&
        actual.pid==pid && actual.uid==geteuid();
#endif
}
static bool collect(void *context,uint64_t q,ohc_observer_phase phase,int64_t end,ohc_observer_reply *reply) {
    const observer_context *c=context;
    snapshot frame;
    const int64_t now=ohc_lease_now();
    if(read(c->input,&frame,sizeof(frame))!=(ssize_t)sizeof(frame) || now<0 || now>=end)return false;
#ifdef OHC_ON_DEMAND_EXEC_FIXTURE
    struct pollfd pending={.fd=c->input,.events=POLLIN};
    while(poll(&pending,1,0)>0 && (pending.revents&POLLIN)) {
        snapshot latest;
        if(read(c->input,&latest,sizeof(latest))!=(ssize_t)sizeof(latest))return false;
        frame=latest;
    }
#endif
    if(frame.deny_sample)return false;
    if((phase==OHC_OBSERVE_FINAL)!=(frame.reply.sample.fence==OHC_N_FENCE_FINALIZED))return false;
    ohc_on_demand_facts observed={0};
    ohc_private_stack_observe_endpoint(&observed,c->directory,c->path,c->device,c->inode,
        peer_is,&frame.stack_pid);
    frame.reply.endpoint=observed.endpoint;frame.reply.session_device=observed.session_device;
    frame.reply.session_inode=observed.session_inode;frame.reply.endpoint_inode=observed.endpoint_inode;
    if(c->wrong_session && frame.reply.endpoint==OHC_OD_ENDPOINT_OWNED)frame.reply.session_inode++;
    if(c->wrong_endpoint && frame.reply.endpoint==OHC_OD_ENDPOINT_OWNED &&
       frame.reply.sample.original==OHC_N_CHILD_EXITED)frame.reply.endpoint_inode++;
    frame.reply.sample.query=q;frame.reply.sampled_at=ohc_lease_now();*reply=frame.reply;
    return true;
}
static void fixture_snapshot(int fd,const ohc_native_authority *a) {
    snapshot data={.reply={.sample=a->facts.sample,.cleanup_at=a->cleanup,
        .competing_session=a->facts.competing_session,
        .apple_daemon_job=a->daemon_job,.apple_tool_job=a->tool_job},
        .stack_pid=a->facts.endpoint==OHC_OD_ENDPOINT_UNKNOWN?getpid():a->stack_child.pid};
#ifdef OHC_ON_DEMAND_TARGET_OBSERVER
    data.daemon_identity=a->daemon_identity;
#endif
    data.deny_sample=a->deny_sample;
    assert(write(fd,&data,sizeof(data))==(ssize_t)sizeof(data));
}
static bool start_live(void *context) {
    ohc_native_authority *a=context;
    if(a && a->expire_before_stack_intent && a->journal->last.state==OHC_N_RELEASE_STACK &&
       ++a->stack_start_checks==2) {
        /* Both prechecks pass. The clock crosses the deadline before Guard
         * rechecks it with LOAD_STACK intent on disk. */
        const struct timespec pause={.tv_nsec=1000000};
        while(ohc_lease_now()<a->binding.launch.deadline)(void)nanosleep(&pause,NULL);
    }
    if(a && a->cancel_after_stack_sample && a->journal->last.state==OHC_N_RELEASE_STACK)return false;
    if(a && a->cancel_during_stack_intent)
        return a->cancel_during_stack_intent->last.intent!=OHC_N_LOAD_STACK+1;
    if(!a || !a->cancel_after_daemon_unload)return a!=NULL;
    if(a->cancel_during_tool_intent)
        return a->cancel_during_tool_intent->last.intent!=OHC_N_UNLOAD_TOOL+1;
    return !a->effects[OHC_N_UNLOAD_DAEMON];
}
static void assert_skipped_stack_journal(const ohc_recovery_journal *j,bool load_intent,bool unresolved) {
    const ohc_native_state states[]={OHC_N_NEW,OHC_N_NEW,OHC_N_NEW,OHC_N_NEW,
        OHC_N_RELEASE_APPLE,OHC_N_RELEASE_APPLE,OHC_N_RELEASE_APPLE,OHC_N_RELEASE_APPLE,OHC_N_RELEASE_APPLE,
        OHC_N_RELEASE_STACK,OHC_N_RELEASE_STACK,OHC_N_RELEASE_STACK,OHC_N_RELEASE_STACK,OHC_N_RELEASE_STACK,
        OHC_N_WAIT_EXIT,OHC_N_RESTORE_STACK_ABSENT,OHC_N_RESTORE_STACK_ABSENT,OHC_N_RESTORE_STACK_ABSENT,
        OHC_N_RESTORE_STACK_ABSENT,OHC_N_RESTORE_STACK_ABSENT,OHC_N_RESTORE_APPLE};
    const unsigned intents[]={0,0,1,0,0,2,0,3,0,0,5,0,7,0,0,0,8,0,9,0,0};
    const int fd=openat(j->directory,"recovery.journal",O_RDONLY|O_NOFOLLOW|O_CLOEXEC);assert(fd>=0);
    size_t offset=0;
    for(size_t i=0;i<sizeof(intents)/sizeof(intents[0]);i++) {
        if(!load_intent && (i==10 || i==11))continue;
        uint8_t bytes[OHC_RECOVERY_RECORD_SIZE];
        ohc_recovery_record r;
        assert(pread(fd,bytes,sizeof(bytes),(off_t)(offset*sizeof(bytes)))==(ssize_t)sizeof(bytes));
        assert(ohc_recovery_record_decode(&r,bytes));
        assert(r.sequence==++offset && r.state==states[i] && r.intent==intents[i] && r.revoked==(i>=12));
        assert(r.child==OHC_R_NOT_STARTED && r.stack_child==OHC_R_NOT_STARTED &&
            !r.stack_session_inode && !r.stack_endpoint_inode);
    }
    assert(!close(fd));
    if(unresolved)assert(j->last.sequence==20 && j->last.sequence==offset+1 &&
        j->last.state==OHC_N_UNRESOLVED && !j->last.intent && j->last.revoked &&
        j->last.child==OHC_R_NOT_STARTED && j->last.stack_child==OHC_R_NOT_STARTED);
}
static void run(unsigned mode) {
#ifdef __APPLE__
    char dir[]="/private/tmp/ohc-guard-inert-XXXXXX";
#else
    char dir[]="/tmp/ohc-guard-inert-XXXXXX";
#endif
    assert(mkdtemp(dir));
    int d=open(dir,O_RDONLY|O_DIRECTORY|O_CLOEXEC);assert(d>=0);
    ohc_native_authority a={.owner=-1,.owner_release=-1,.stack_child={.pid=-1,.control=-1},
        .directory=-1,.path=NULL,.reject_spawn=mode==2,.omit_stack_custody=mode==6,.missing_executable=mode==10,.fail_storage_after_spawn=mode==12,
        .session={.parent_fd=-1,.directory_fd=-1}};
    assert(ohc_private_stack_session_create(&a.session,d,dir));
    a.directory=a.session.directory_fd; /* borrowed; session handle owns it */
    a.verify_issuer_fd=mode==0;
    a.cancel_after_daemon_unload=mode>=21 && mode<=24;
    a.hide_daemon_during_restore=mode==22;
    a.path=a.session.path;
    uint8_t guard[16]={7};
    a.binding.launch.generation=a.binding.video.generation=42;
    a.binding.launch.deadline=a.binding.video.deadline=ohc_lease_now()+5000;
    a.binding.launch.connection=3;a.binding.launch.policy_epoch=4;
    a.binding.launch.instance[0]=a.binding.video.instance[0]=1;
    a.binding.launch.caller_token[0]=2;a.binding.launch.guard_token[0]=3;
    a.binding.video.peer[0]=4;a.binding.video.profile[0]=5;
    a.facts.sample.binding=a.binding;memcpy(a.facts.sample.guard_incarnation,guard,16);
    a.facts.sample.original=OHC_N_NOT_STARTED;a.facts.sample.fence=OHC_N_FENCE_PREARM;
    a.facts.sample.recovery_helpers=a.facts.competing_session=OHC_N_ABSENT;
    const bool absent_at_start=mode==19 || mode==20;
    apple(&a,absent_at_start?OHC_N_ABSENT:OHC_N_PRESENT);stack(&a,false);
    int pair[2],in[2];assert(!socketpair(AF_UNIX,SOCK_STREAM,0,pair) && !pipe(in));
    pid_t pid=fork();assert(pid>=0);
    if(!pid) {
        close(pair[0]);close(in[1]);
        /* The independent observer gets the pinned private-session directory,
         * not the journal directory; it resolves the daemon endpoint there. */
        observer_context context={.input=in[0],.directory=a.directory,.path=a.path,.wrong_session=mode==7,.wrong_endpoint=mode==8,.device=a.session.device,.inode=a.session.inode};
        ohc_observer_channel c={0};
        assert(ohc_observer_channel_adopt_on_demand(&c,pair[1],&a.binding,guard));
        while(ohc_observer_channel_serve(&c,ohc_lease_now()+7000,collect,&context)){}
        _exit(0);
    }
    close(pair[1]);close(in[0]);a.observer_fd=pair[0];a.snapshot_fd=in[1];
    ohc_observer_channel c={0};
    assert(ohc_observer_channel_adopt_on_demand(&c,pair[0],&a.binding,guard));
    ohc_recovery_journal j;assert(ohc_recovery_journal_open(&j,d,&a.binding,guard)==OHC_R_FRESH);
    if(mode==23)a.cancel_during_tool_intent=&j;
    if(mode==25)a.cancel_during_stack_intent=&j;
    a.journal=&j;
    a.expire_before_stack_intent=mode==27;
    a.cancel_after_stack_sample=mode==29;
    ohc_on_demand_guard g={0};fixture_snapshot(in[1],&a);
    if(mode==24) {
        /* The observer sees Apple's services present after Launcher saw them absent. */
        assert(!ohc_on_demand_guard_begin_direct(&g,&j,&c,&a,start_live,&a,
            test_direct_effect,OHC_N_ABSENT));
        assert(g.failed && g.query==1 && !j.last.absent_baseline_query && !j.last.intent);
        for(unsigned i=0;i<sizeof(a.effects)/sizeof(a.effects[0]);i++)assert(!a.effects[i]);
        ohc_observer_channel_close(&c);close(in[1]);
        int status;assert(waitpid(pid,&status,0)==pid && WIFEXITED(status) && !WEXITSTATUS(status));
        ohc_recovery_journal_close(&j);
        assert(!unlinkat(d,"recovery.lock",0) && !unlinkat(d,"recovery.journal",0));
        assert(ohc_private_stack_session_close_empty(&a.session));
        assert(!close(d) && !rmdir(dir));
        return;
    }
    assert(ohc_on_demand_guard_begin(&g,&j,&c,&a,start_live,&a));
    assert(j.last.apple_baseline_absent==absent_at_start);
    if(absent_at_start) {
        ohc_recovery_record changed=j.last,decoded={0};uint8_t bytes[OHC_RECOVERY_RECORD_SIZE];
        assert(ohc_recovery_record_encode(&changed,bytes) && !memcmp(bytes,"OHCRJ005",8));
        assert(ohc_recovery_record_decode(&decoded,bytes) && decoded.apple_baseline_absent);
        changed.sequence++;changed.apple_baseline_absent=false;
        assert(!ohc_recovery_record_follows(&j.last,&changed));
        changed=j.last;changed.intent=OHC_N_LOAD_DAEMON+1;
        assert(!ohc_recovery_record_encode(&changed,bytes));
    }
    bool done=false;
    bool exit_race_observed=false,foreground_checked=false;
    unsigned off_waits=0;
    for(unsigned loop=0;loop<100;loop++) {
        const ohc_native_state state=j.last.state;
        if(g.failed || state==OHC_N_RESTORED || state==OHC_N_UNRESOLVED) {done=true;break;}
        bool stop=(mode==1 && state==OHC_N_RELEASE_APPLE) ||
            (mode==9 && state==OHC_N_START) || (mode==28 && state==OHC_N_RELEASE_STACK) || ((mode<15 || mode>=18) && state==OHC_N_ACTIVE);
        if((mode==16 || mode==17) && state==OHC_N_ACTIVE) {
            ohc_native_candidate view={0};ohc_native_sample sample={0};
            uint64_t before=g.query;
            fixture_snapshot(in[1],&a);
            if(mode==17)a.reap_on_state_query=1;
            assert(ohc_on_demand_guard_observe_foreground(&g,&view,&sample)==(mode==16));
            assert(g.query==before+1 && j.last.state==OHC_N_ACTIVE && !a.effects[OHC_N_REVOKE]);
            if(mode==16) {
                assert(view.authority==&a && view.query==g.query && view.state==OHC_N_ACTIVE &&
                    sample.original==OHC_N_CHILD_RUNNING && ohc_native_sample_matches(&sample,&a.binding,guard,g.query));
            } else assert(!view.authority && !sample.query && a.facts.sample.original==OHC_N_CHILD_EXITED);
            foreground_checked=true;stop=true;
        }
        const bool exit_race=mode==15 && state==OHC_N_ACTIVE;
        if(exit_race)a.reap_on_state_query=2;
        if(mode==11 && state==OHC_N_WAIT_EXIT) {
            /* A competing waiter has consumed the child. The old PID must be
             * discarded on ECHILD before any escalation signal can be sent. */
            assert(a.stack_child.pid>0 && a.stack_child.control>=0);
            close(a.stack_child.control);a.stack_child.control=-1;
            int status;assert(waitpid(a.stack_child.pid,&status,0)==a.stack_child.pid);
        }
        if(mode==3 && state==OHC_N_WAIT_EXIT)a.facts.endpoint=OHC_OD_ENDPOINT_UNKNOWN;
        if(state==OHC_N_WAIT_EXIT && (mode==4 || mode==18)) {
            a.facts.sample.off=mode==18 && off_waits>=2?OHC_N_OFF_OBSERVED:OHC_N_OFF_UNKNOWN;
        }
        if(mode==5 && state==OHC_N_START)a.facts.endpoint=OHC_OD_ENDPOINT_UNKNOWN;
        if((mode==13 || mode==14) && state==OHC_N_START)
            a.facts.sample.stack_job=mode==13?OHC_N_PRESENT:OHC_N_UNKNOWN;
        if(mode==20 && state==OHC_N_VERIFY_FINAL)apple(&a,OHC_N_PRESENT);
        if(state==OHC_N_RESTORE_STACK_ABSENT && a.hide_daemon_during_restore)a.daemon_job=OHC_N_UNKNOWN;
        if(mode==26 && state==OHC_N_RELEASE_STACK)a.facts.sample.apple_processes=OHC_N_UNKNOWN;
        if(mode==28 && state==OHC_N_RESTORE_APPLE)a.facts.competing_session=OHC_N_UNKNOWN;
        if(mode==29 && state==OHC_N_RESTORE_APPLE)a.deny_sample=true;
        if(!stop)fixture_snapshot(in[1],&a);
        bool ok=ohc_on_demand_guard_tick(&g,stop);
        assert(ok==!g.failed);
        if(state==OHC_N_WAIT_EXIT && ok && j.last.state==OHC_N_WAIT_EXIT && (mode==4 || mode==18)) {
            assert(!j.last.intent && j.last.revoked && j.last.child==OHC_R_EXITED &&
                !a.effects[OHC_N_UNLOAD_STACK] && !a.effects[OHC_N_LOAD_DAEMON]);
            off_waits++;
            const struct timespec settling={.tv_nsec=25000000};(void)nanosleep(&settling,NULL);
        }
        if(exit_race) {
            assert(ok && !a.reap_on_state_query && a.facts.sample.original==OHC_N_CHILD_EXITED);
            assert(j.last.state==OHC_N_WAIT_EXIT && j.last.child==OHC_R_RUNNING && j.last.revoked);
            assert(a.effects[OHC_N_REVOKE]==1 && !a.effects[OHC_N_UNLOAD_STACK]);
            exit_race_observed=true;
        }
    }
    assert(done);
    const bool restored=mode<2 || mode==9 || (mode>=15 && mode<20) || mode==21 || mode==23 || (mode>=25 && mode<=27);
    if(a.cancel_after_daemon_unload) {
        assert(a.effects[OHC_N_UNLOAD_DAEMON]==1 && !a.effects[OHC_N_UNLOAD_TOOL] &&
            !a.effects[OHC_N_LOAD_TOOL] && !a.effects[OHC_N_LOAD_STACK] && !a.effects[OHC_N_START_ORIGINAL]);
        assert(j.last.revoked && !j.last.intent && j.last.child==OHC_R_NOT_STARTED && j.last.stack_child==OHC_R_NOT_STARTED);
        assert(j.last.state==(restored?OHC_N_RESTORED:OHC_N_UNRESOLVED));
        assert(a.effects[OHC_N_LOAD_DAEMON]==restored && a.effects[OHC_N_FINALIZE]==restored);
    }
    if(absent_at_start)assert(!a.effects[OHC_N_UNLOAD_DAEMON] && !a.effects[OHC_N_UNLOAD_TOOL] &&
        !a.effects[OHC_N_LOAD_TOOL] && !a.effects[OHC_N_LOAD_DAEMON]);
    assert(exit_race_observed==(mode==15));
    assert(foreground_checked==(mode==16 || mode==17));
    if(mode==4)assert(off_waits>=1 && g.off_pending_since>=0);
    if(mode==18)assert(off_waits==2 && g.off_pending_since>=0);
    if(a.cancel_after_daemon_unload) {
        assert(g.failed==(mode==22));
    } else if(mode>=25) {
        assert(g.failed==!restored && j.last.state==(restored?OHC_N_RESTORED:OHC_N_UNRESOLVED));
        assert(j.last.revoked && !j.last.intent);
        assert(j.last.child==OHC_R_NOT_STARTED && j.last.stack_child==OHC_R_NOT_STARTED && !a.stack_child.attempted);
        assert(!a.effects[OHC_N_LOAD_STACK] && !a.effects[OHC_N_START_ORIGINAL]);
        assert(a.effects[OHC_N_UNLOAD_TOOL]==1 && a.effects[OHC_N_UNLOAD_DAEMON]==1 &&
            a.effects[OHC_N_LOAD_TOOL]==1 && a.effects[OHC_N_LOAD_DAEMON]==1 && a.effects[OHC_N_FINALIZE]==restored);
        assert_skipped_stack_journal(&j,mode==25 || mode==27,!restored);
        if(mode==25)puts("CANCEL_AFTER_LOAD_STACK_INTENT_RESTORES_ORIGINAL_BASELINE;NO_DAEMON_SPAWN;NO_RADIO");
        printf("GUARD_REPRO_CASE=%u;NO_DAEMON_SPAWN;NO_RADIO\n",mode);
    } else if(restored) {
        if(j.last.state!=OHC_N_RESTORED || j.last.child!=((mode==0 || mode>=15)?OHC_R_EXITED:OHC_R_NOT_STARTED))
            fprintf(stderr,"mode %u expected restored: state=%u owner=%u stack=%u intent=%u sequence=%llu\n",
                mode,(unsigned)j.last.state,(unsigned)j.last.child,(unsigned)j.last.stack_child,
                j.last.intent,(unsigned long long)j.last.sequence);
        assert(j.last.state==OHC_N_RESTORED && j.last.child==((mode==0 || mode>=15)?OHC_R_EXITED:OHC_R_NOT_STARTED));
        assert(j.last.stack_child==(mode!=1?OHC_R_EXITED:OHC_R_NOT_STARTED));
        assert(a.effects[OHC_N_LOAD_STACK]==(mode!=1) && a.effects[OHC_N_UNLOAD_STACK]==(mode!=1));
        assert(a.effects[OHC_N_LOAD_DAEMON]==(mode!=1 && !absent_at_start) && a.effects[OHC_N_FINALIZE]==1);
    } else if(mode==20) {
        /* An external change after FINALIZE cannot be called restored and
         * must not trigger ownership of Apple services this run never changed. */
        assert(j.last.state==OHC_N_UNRESOLVED && j.last.stack_child==OHC_R_EXITED &&
            a.effects[OHC_N_FINALIZE]==1);
    } else if(mode==12) {
        assert(g.failed && j.failed && j.last.state==OHC_N_RELEASE_STACK &&
            j.last.stack_child==OHC_R_RUNNING && j.last.intent==OHC_N_LOAD_STACK+1);
        assert(a.stack_child.state==OHC_R_EXITED && a.stack_child.pid<0);
        assert(!a.effects[OHC_N_START_ORIGINAL] && !a.effects[OHC_N_LOAD_DAEMON] &&
            !a.effects[OHC_N_FINALIZE]);
    } else {
        assert(j.last.state==OHC_N_UNRESOLVED && !a.effects[OHC_N_LOAD_DAEMON] && !a.effects[OHC_N_FINALIZE]);
        if(mode==6)assert(j.last.stack_child==OHC_R_NOT_STARTED && !j.last.stack_session_inode);
        else assert(j.last.stack_child==OHC_R_CHILD_UNKNOWN && j.last.stack_session_inode!=0);
        if(mode==2) {
            if(j.last.child!=OHC_R_SPAWN_INTENT || j.last.intent!=OHC_N_START_ORIGINAL+1)
                fprintf(stderr,"mode 2 reached state=%u owner=%u stack=%u intent=%u query=%llu start_calls=%u\n",
                    (unsigned)j.last.state,(unsigned)j.last.child,(unsigned)j.last.stack_child,
                    j.last.intent,(unsigned long long)g.query,a.effects[OHC_N_START_ORIGINAL]);
            assert(j.last.child==OHC_R_SPAWN_INTENT && j.last.intent==OHC_N_START_ORIGINAL+1);
        }
        if(mode==3 || mode==4 || mode==8)assert(j.last.child==OHC_R_EXITED && !a.effects[OHC_N_UNLOAD_STACK]);
        if(mode==5 || mode==7 || mode==10 || mode==13 || mode==14)assert(j.last.child==OHC_R_NOT_STARTED && !a.effects[OHC_N_START_ORIGINAL]);
    }
    assert(a.owner<0);
    /* Fixture disposal (not a Guard effect): only our own test child. */
    if(mode==10 || mode==11) {
        assert(!stop_stack(&a));
        assert(a.stack_child.pid<0 && a.stack_child.control<0 &&
            a.stack_child.state==OHC_R_CHILD_UNKNOWN);
    } else assert(stop_stack(&a));
    ohc_observer_channel_close(&c);close(in[1]);
    int status;assert(waitpid(pid,&status,0)==pid && WIFEXITED(status) && !WEXITSTATUS(status));
    ohc_recovery_journal_close(&j);
    assert(ohc_recovery_journal_open(&j,d,&a.binding,guard)==(restored?OHC_R_FINALIZED:OHC_R_OUTSTANDING));
    assert(j.last.apple_baseline_absent==absent_at_start);
    ohc_recovery_journal_close(&j);
    assert(!unlinkat(d,"recovery.lock",0) && !unlinkat(d,"recovery.journal",0));
    struct stat remaining;
    if(fstatat(a.directory,"stack.sock",&remaining,AT_SYMLINK_NOFOLLOW)==0)
        assert(!unlinkat(a.directory,"stack.sock",0));
    else assert(errno==ENOENT);
    assert(ohc_private_stack_session_close_empty(&a.session));
    assert(!close(d) && !rmdir(dir));
}
static int inert_daemon(const char *path) {
    if(!ohc_private_stack_guard_channel_adopt(3))return 2;
    /* No descriptors beyond the fixed Guard and optional issuer slots. */
    assert(fcntl(5,F_GETFD)<0 && errno==EBADF);
#if !defined(OHC_ON_DEMAND_TARGET_OBSERVER) || !defined(__APPLE__)
    if(fcntl(4,F_GETFD)>=0) {
        char byte=0;
        if(recv(4,&byte,1,MSG_DONTWAIT)!=1 || byte!='I' || write(4,"Y",1)!=1)return 2;
        close(4);
    } else assert(errno==EBADF);
#endif
    int directory=open(path,O_RDONLY|O_DIRECTORY|O_CLOEXEC|O_NOFOLLOW);
    if(directory<0)return 2;
    ohc_private_stack_endpoint endpoint={0};
    if(!ohc_private_stack_endpoint_open(&endpoint,directory,path))return 2;
    if(!ohc_private_stack_guard_channel_ready(3))return 2;
#if defined(OHC_ON_DEMAND_TARGET_OBSERVER) && defined(__APPLE__)
    extern bool ohc_inert_state_provision(void);
    if(!ohc_inert_state_provision())return 2;
    if(write(3,"A",1)!=1)return 2;
#endif
    for(;;) {
        struct pollfd p[]={{.fd=3,.events=POLLIN},{.fd=endpoint.listener,.events=POLLIN}};
#if defined(OHC_ON_DEMAND_TARGET_OBSERVER) && defined(__APPLE__)
        extern bool ohc_inert_state_refresh(void);
        if(!ohc_inert_state_refresh())break;
        int polled=poll(p,2,20);if(polled<0)return 2;if(!polled)continue;
#else
        if(poll(p,2,7000)<=0)return 2;
#endif
        if(p[0].revents) {assert(!ohc_private_stack_guard_channel_live(3));break;}
        if(p[1].revents&POLLIN) {
            int client=accept(endpoint.listener,NULL,NULL);
            if(client<0)return 2;
#ifdef OHC_ON_DEMAND_TARGET_OBSERVER
            extern int ohc_inert_state_client(int);
            if(ohc_inert_state_client(client))return 2;
#else
            close(client);
#endif
        }
    }
    const bool closed=ohc_private_stack_endpoint_close(&endpoint);
    close(directory);return closed?0:2;
}
/* The readiness mechanism uses a synthetic journal binding here. Actual
 * journal persistence and direct exec are exercised by run() below. */
static void readiness_cases(void) {
    for(unsigned mode=0;mode<9;mode++) {
        int pair[2];assert(!socketpair(AF_UNIX,SOCK_STREAM,0,pair));
        const pid_t pid=fork();assert(pid>=0);
        if(!pid) {
            close(pair[0]);
            if(mode!=2 && mode!=3) {
                const char *bytes=mode==1?"X":mode==8?"RA":"R";
                const size_t size=mode==8?2:1;
                if(write(pair[1],bytes,size)!=(ssize_t)size)_exit(2);
            }
            if(mode!=2) {char byte;while(read(pair[1],&byte,1)<0 && errno==EINTR){}}
            close(pair[1]);_exit(0);
        }
        close(pair[1]);
        const int64_t now=ohc_lease_now();
        ohc_recovery_journal journal={.writable=true};
        journal.last.binding.launch.deadline=now+2000;
        journal.last.stack_child=OHC_R_RUNNING;journal.last.stack_session_inode=1;
        journal.last.revoked=mode==5;journal.failed=mode==6;
        ohc_private_stack_child child={.journal=&journal,.pid=pid,.control=pair[0],
            .state=OHC_R_RUNNING,.attempted=true};
        const int64_t end=mode==4?now:mode==7?now+3000:now+80;
        const bool expected=mode==0 || mode==8;
        assert(ohc_private_stack_child_ready(&child,end)==expected);
        assert(child.readiness_attempted && child.ready==expected);
        assert(!ohc_private_stack_child_ready(&child,now+1000));
        if(mode==8) {char byte;assert(recv(pair[0],&byte,1,MSG_DONTWAIT)==1 && byte=='A');}
        assert(ohc_private_stack_child_quiesce(&child,ohc_lease_now()+2000));
        assert(child.pid==-1 && child.control==-1 && child.state==OHC_R_EXITED);
    }
    puts("SCAN_PRIVATE_STACK_READINESS_OK=9;ONE_SHOT;BOUNDED;DIRECT_REAP;NO_RADIO");
}
int main(int argc,char **argv) {
    if(argc==5 && !strcmp(argv[1],"--session-dir") && !strcmp(argv[3],"--guard-fd") &&
       !strcmp(argv[4],"3"))return inert_daemon(argv[2]);
    char executable[PATH_MAX];assert(realpath(argv[0],executable));fixture_executable=executable;
    readiness_cases();
    for(unsigned mode=0;mode<30;mode++)run(mode);
    puts("SCAN_PRIVATE_STACK_ISSUER_FD_EXEC_OK;PRIVATE_STREAM;JOURNAL_CUSTODY;NO_RADIO");
    puts("SCAN_ON_DEMAND_GUARD_OK=30;LAUNCHER_BASELINE_MISMATCH_DENIED;PARTIAL_APPLE_ROLLBACK;UNATTEMPTED_INTENT;APPLE_ABSENT_BASELINE;REAL_IPC_JOURNAL_REAP_PRIVATE_SOCKET;SYNTHETIC_SERVICES;NO_RADIO");
    return 0;
}
