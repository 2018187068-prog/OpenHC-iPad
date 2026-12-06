#if defined(__linux__) && !defined(_POSIX_C_SOURCE)
#define _POSIX_C_SOURCE 200809L
#endif
#include "../theos/scan-owner/ScanOnDemandGuard.h"
#include "../theos/scan-owner/ScanLeaseChannel.h"
#include <assert.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/wait.h>
#include <unistd.h>

struct ohc_native_authority {
    ohc_native_binding binding;
    ohc_on_demand_facts facts;
    pid_t owner;
    int owner_release;
    int64_t cleanup;
    unsigned effects[OHC_N_EFFECT_COUNT];
    bool reject_spawn;
};
bool ohc_native_authority_binding(ohc_native_authority *a,ohc_native_binding *b) {
    if(!a || !b)return false;
    *b=a->binding;return true;
}
bool ohc_native_authority_sample(ohc_native_authority *a,uint64_t q,ohc_native_sample *s) {
    (void)a;(void)q;(void)s;abort(); /* The fixture must use the observer channel. */
}
bool ohc_native_fixed_apply(ohc_native_authority *a,ohc_native_effect e) {
    (void)a;(void)e;abort(); /* Must not enter the shared BTstack backend. */
}
ohc_native_child ohc_native_fixed_original_state(ohc_native_authority *a) {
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
static void apple(ohc_native_authority *a,ohc_native_presence value) {
    a->facts.sample.apple_jobs=a->facts.sample.apple_processes=a->facts.sample.apple_btserver_le_job=value;
}
static void stack(ohc_native_authority *a,bool own) {
    a->facts.sample.stack_job=a->facts.sample.stack_process=own?OHC_N_PRESENT:OHC_N_ABSENT;
    a->facts.sample.off=own?OHC_N_OFF_OBSERVED:OHC_N_OFF_UNKNOWN;
    a->facts.endpoint=own?OHC_OD_ENDPOINT_OWNED:OHC_OD_ENDPOINT_ABSENT;
}
bool ohc_on_demand_guard_effect(ohc_native_authority *a,const ohc_recovery_journal *j,ohc_native_effect e) {
    assert(j->last.absent_baseline_query==1 && j->last.intent==(unsigned)e+1 && j->writable);
    assert(++a->effects[e]==1);
    switch(e) {
        case OHC_N_ARM:a->facts.sample.fence=OHC_N_FENCE_ARMED;return true;
        case OHC_N_UNLOAD_DAEMON:return true;
        case OHC_N_UNLOAD_TOOL:apple(a,OHC_N_ABSENT);return true;
        case OHC_N_LOAD_STACK:stack(a,true);return true;
        case OHC_N_START_ORIGINAL: {
            assert(j->last.child==OHC_R_SPAWN_INTENT);
            if(a->reject_spawn)return false;
            int p[2];assert(!pipe(p));
            a->owner=fork();assert(a->owner>=0);
            if(!a->owner) {char x;close(p[1]);_exit(read(p[0],&x,1)==0?0:1);}
            close(p[0]);a->owner_release=p[1];a->facts.sample.original=OHC_N_CHILD_RUNNING;return true;
        }
        case OHC_N_REVOKE:return reap(a);
        case OHC_N_UNLOAD_STACK:stack(a,false);return true;
        case OHC_N_LOAD_TOOL:return true;
        case OHC_N_LOAD_DAEMON:apple(a,OHC_N_PRESENT);return true;
        case OHC_N_FINALIZE:a->cleanup=ohc_lease_now();a->facts.sample.fence=OHC_N_FENCE_FINALIZED;return true;
        default:abort();
    }
}
static bool collect(void *context,uint64_t q,ohc_observer_phase phase,int64_t end,ohc_observer_reply *reply) {
    int fd=*(int *)context;
    ohc_observer_reply data;
    const int64_t now=ohc_lease_now();
    if(read(fd,&data,sizeof(data))!=(ssize_t)sizeof(data) || now<0 || now>=end ||
       (phase==OHC_OBSERVE_FINAL)!=(data.sample.fence==OHC_N_FENCE_FINALIZED))return false;
    data.sample.query=q;data.sampled_at=ohc_lease_now();*reply=data;
    return true;
}
static void fixture_snapshot(int fd,const ohc_native_authority *a) {
    ohc_observer_reply data={.sample=a->facts.sample,.cleanup_at=a->cleanup,.endpoint=a->facts.endpoint,
        .competing_session=a->facts.competing_session};
    assert(write(fd,&data,sizeof(data))==(ssize_t)sizeof(data));
}
static void run(unsigned mode) {
    char dir[]="/tmp/ohc-guard-inert-XXXXXX";assert(mkdtemp(dir));
    int d=open(dir,O_RDONLY|O_DIRECTORY|O_CLOEXEC);assert(d>=0);
    ohc_native_authority a={.owner=-1,.owner_release=-1,.reject_spawn=mode==2};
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
    apple(&a,OHC_N_PRESENT);stack(&a,false);
    int pair[2],in[2];assert(!socketpair(AF_UNIX,SOCK_STREAM,0,pair) && !pipe(in));
    pid_t pid=fork();assert(pid>=0);
    if(!pid) {
        close(d);close(pair[0]);close(in[1]);
        ohc_observer_channel c={0};
        assert(ohc_observer_channel_adopt_on_demand(&c,pair[1],&a.binding,guard));
        while(ohc_observer_channel_serve(&c,ohc_lease_now()+7000,collect,&in[0])){}
        _exit(0);
    }
    close(pair[1]);close(in[0]);
    ohc_observer_channel c={0};
    assert(ohc_observer_channel_adopt_on_demand(&c,pair[0],&a.binding,guard));
    ohc_recovery_journal j;assert(ohc_recovery_journal_open(&j,d,&a.binding,guard)==OHC_R_FRESH);
    ohc_on_demand_guard g={0};fixture_snapshot(in[1],&a);
    assert(ohc_on_demand_guard_begin(&g,&j,&c,&a));
    bool done=false;
    for(unsigned loop=0;loop<16;loop++) {
        const ohc_native_state state=j.last.state;
        if(state==OHC_N_RESTORED || state==OHC_N_UNRESOLVED) {done=true;break;}
        bool stop=(mode==1 && state==OHC_N_RELEASE_APPLE) || state==OHC_N_ACTIVE;
        if(mode==3 && state==OHC_N_WAIT_EXIT)a.facts.endpoint=OHC_OD_ENDPOINT_UNKNOWN;
        if(mode==4 && state==OHC_N_WAIT_EXIT)a.facts.sample.off=OHC_N_OFF_UNKNOWN;
        if(!stop)fixture_snapshot(in[1],&a);
        bool ok=ohc_on_demand_guard_tick(&g,stop);
        assert(ok==!(j.last.state==OHC_N_UNRESOLVED));
    }
    assert(done);
    if(mode<2) {
        assert(j.last.state==OHC_N_RESTORED && j.last.child==(mode==0?OHC_R_EXITED:OHC_R_NOT_STARTED));
        assert(a.effects[OHC_N_LOAD_STACK]==(mode==0) && a.effects[OHC_N_UNLOAD_STACK]==(mode==0));
        assert(a.effects[OHC_N_LOAD_DAEMON]==(mode==0) && a.effects[OHC_N_FINALIZE]==1);
    } else {
        assert(j.last.state==OHC_N_UNRESOLVED && !a.effects[OHC_N_LOAD_DAEMON] && !a.effects[OHC_N_FINALIZE]);
        if(mode==2)assert(j.last.child==OHC_R_SPAWN_INTENT && j.last.intent==OHC_N_START_ORIGINAL+1);
        if(mode>=3)assert(j.last.child==OHC_R_EXITED && !a.effects[OHC_N_UNLOAD_STACK]);
    }
    assert(a.owner<0);
    ohc_observer_channel_close(&c);close(in[1]);
    int status;assert(waitpid(pid,&status,0)==pid && WIFEXITED(status) && !WEXITSTATUS(status));
    ohc_recovery_journal_close(&j);
    assert(ohc_recovery_journal_open(&j,d,&a.binding,guard)==(mode<2?OHC_R_FINALIZED:OHC_R_OUTSTANDING));
    ohc_recovery_journal_close(&j);
    assert(!unlinkat(d,"recovery.lock",0) && !unlinkat(d,"recovery.journal",0) && !close(d) && !rmdir(dir));
}
int main(void) {
    for(unsigned mode=0;mode<5;mode++)run(mode);
    puts("SCAN_ON_DEMAND_GUARD_OK=5;REAL_IPC_JOURNAL_REAP;SYNTHETIC_SERVICES;NO_RADIO");
}
