#define _POSIX_C_SOURCE 200809L
#include "../theos/scan-owner/ScanRecoveryObserverChannel.h"
#include "../theos/scan-owner/ScanLeaseChannel.h"
#include <assert.h>
#include <stdio.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

/* This executable never links the effect backend. */
bool ohc_native_fixed_apply(ohc_native_authority *a,ohc_native_effect e) {(void)a;(void)e;return false;}
ohc_native_child ohc_native_fixed_original_state(ohc_native_authority *a) {(void)a;return OHC_N_CHILD_UNKNOWN;}
static ohc_native_binding binding;
static uint8_t guard[16]={9};
static int64_t clock_now(void *ctx) {(void)ctx;return ohc_lease_now();}
static int64_t cleanup;
static bool collect(void *ctx,uint64_t q,ohc_observer_phase phase,int64_t end,ohc_observer_reply *r) {
    (void)ctx;
    int64_t t=ohc_lease_now();
    if(t<0 || t>=end)return false;
    bool final=phase==OHC_OBSERVE_FINAL;
    *r=(ohc_observer_reply){.sample={.binding=binding,.query=q,
        .original=final?OHC_N_CHILD_EXITED:OHC_N_NOT_STARTED,
        .fence=final?OHC_N_FENCE_FINALIZED:OHC_N_FENCE_PREARM,
        .apple_jobs=OHC_N_PRESENT,.apple_processes=OHC_N_PRESENT,.apple_btserver_le_job=OHC_N_PRESENT,
        .stack_job=OHC_N_PRESENT,.stack_process=OHC_N_PRESENT,.recovery_helpers=OHC_N_ABSENT,
        .off=OHC_N_OFF_OBSERVED},.sampled_at=t,.cleanup_at=final?cleanup:0};
    memcpy(r->sample.guard_incarnation,guard,16);return true;
}
typedef enum { GOOD, WRONG_GUARD, WRONG_BINDING, EARLY_EXIT, TRUNCATED, STALLED, REPLAY } scenario;
static void run(scenario mode) {
    int pair[2],ready[2],adopted[2];
    assert(!socketpair(AF_UNIX,SOCK_STREAM,0,pair) && !pipe(ready) && !pipe(adopted));
    pid_t pid=fork();assert(pid>=0);
    if(!pid) {
        close(pair[0]);close(ready[0]);close(adopted[1]);
        if(mode==EARLY_EXIT) {
            /* Darwin can reject adoption after the last peer FD is closed.
             * This case exercises a peer exiting after channel adoption. */
            char marker;assert(read(adopted[0],&marker,1)==0);
            _exit(0);
        }
        close(adopted[0]);
        if(mode==TRUNCATED) { assert(write(pair[1],"OHCO",4)==4);shutdown(pair[1],SHUT_WR);char unused[512];(void)read(pair[1],unused,sizeof(unused));_exit(0); }
        if(mode==STALLED) { char data[512];while(read(pair[1],data,sizeof(data))>0){} _exit(0); }
        ohc_observer_channel child={0};
        if(mode==WRONG_GUARD)guard[0]++;
        if(mode==WRONG_BINDING)binding.video.profile[0]++;
        assert(ohc_observer_channel_adopt(&child,pair[1],&binding,guard));
        bool positive=mode==GOOD || mode==REPLAY;
        assert(ohc_observer_channel_serve(&child,ohc_lease_now()+4000,collect,NULL)==positive);
        if(positive) {
            const struct timespec delay={.tv_nsec=10000000};assert(!nanosleep(&delay,NULL));
            cleanup=ohc_lease_now();assert(write(ready[1],"x",1)==1);
            assert(ohc_observer_channel_serve(&child,ohc_lease_now()+4000,collect,NULL)==(mode==GOOD));
        }
        ohc_observer_channel_close(&child);_exit(0);
    }
    close(pair[1]);close(ready[1]);close(adopted[0]);
    ohc_observer_channel c={0};ohc_recovery_source source;
    ohc_recovery_observer adapter={0};ohc_native_sample sample;
    assert(ohc_observer_channel_adopt(&c,pair[0],&binding,guard));
    close(adopted[1]);
    assert(ohc_observer_channel_source(&c,&source));
    assert(ohc_recovery_observer_init(&adapter,&source,&binding,guard,clock_now,NULL));
    int64_t begin=ohc_lease_now();bool positive=mode==GOOD || mode==REPLAY;
    assert(ohc_recovery_observer_sample(&adapter,17,OHC_OBSERVE_PREARM,&sample)==positive);
    if(positive) {
        assert(sample.query==17 && ohc_recovery_observer_admits(&adapter,&binding,guard,ohc_lease_now()));
        char marker;assert(read(ready[0],&marker,1)==1 && marker=='x');
        if(mode==GOOD) {
            assert(ohc_recovery_observer_sample(&adapter,18,OHC_OBSERVE_FINAL,&sample));
            assert(sample.query==18 && sample.fence==OHC_N_FENCE_FINALIZED);
        } else {
            ohc_observer_reply rejected;
            assert(!source.collect(source.context,17,OHC_OBSERVE_FINAL,ohc_lease_now()+500,&rejected));
            assert(!c.active);
        }
        assert(!ohc_recovery_observer_admits(&adapter,&binding,guard,ohc_lease_now()));
    } else {
        assert(!c.active && !ohc_recovery_observer_admits(&adapter,&binding,guard,ohc_lease_now()));
        if(mode==STALLED) { int64_t elapsed=ohc_lease_now()-begin;assert(elapsed>=900 && elapsed<3000); }
    }
    ohc_observer_channel_close(&c);close(ready[0]);
    int status=-1;assert(waitpid(pid,&status,0)==pid && WIFEXITED(status) && !WEXITSTATUS(status));
}
typedef struct { int fd; unsigned checks_left; } peer_fixture;
static bool fixture_peer(int fd,void *context) {
    peer_fixture *peer=context;
    assert(fd==peer->fd);
    if(!peer->checks_left)return false;
    --peer->checks_left;
    return true;
}
static void verified_peer_cases(void) {
    for(unsigned limit=0;limit<4;limit++) {
        int pair[2],ready[2];
        assert(!socketpair(AF_UNIX,SOCK_STREAM,0,pair) && !pipe(ready));
        const pid_t pid=fork();assert(pid>=0);
        if(!pid) {
            close(pair[0]);close(ready[0]);
            ohc_observer_channel child={0};
            assert(ohc_observer_channel_adopt_on_demand(&child,pair[1],&binding,guard));
            assert(write(ready[1],"R",1)==1);close(ready[1]);
            assert(ohc_observer_channel_serve(&child,ohc_lease_now()+4000,collect,NULL)==(limit>=2));
            ohc_observer_channel_close(&child);_exit(0);
        }
        close(pair[1]);close(ready[1]);
        /* Keep the socket connected until the child has adopted its end. */
        char marker;assert(read(ready[0],&marker,1)==1 && marker=='R');close(ready[0]);
        ohc_observer_channel channel={0};
        peer_fixture peer={.fd=pair[0],.checks_left=limit};
        const bool adopted=ohc_observer_channel_adopt_verified_on_demand(&channel,pair[0],
            &binding,guard,fixture_peer,&peer);
        assert(adopted==(limit>0));
        if(adopted) {
            ohc_recovery_source source;
            ohc_observer_reply reply={.sample={.query=99}};
            assert(ohc_observer_channel_source(&channel,&source));
            assert(source.collect(source.context,1,OHC_OBSERVE_PREARM,ohc_lease_now()+1000,&reply)==(limit==3));
            assert(reply.sample.query==(limit==3?1u:0u));
            assert(channel.active==(limit==3));
            if(limit==3)assert(!source.matches(source.context,&binding,guard));
        }
        ohc_observer_channel_close(&channel);
        int status;assert(waitpid(pid,&status,0)==pid && WIFEXITED(status) && WEXITSTATUS(status)==0);
    }
    puts("SCAN_OBSERVER_PEER_PIN_GATE_OK=4;SYNTHETIC_IDENTITY_LOSS;NO_RADIO");
}
static bool count_collection(void *context,uint64_t q,ohc_observer_phase phase,int64_t end,ohc_observer_reply *out) {
    ++*(unsigned *)context;
    return collect(NULL,q,phase,end,out);
}
static void verified_collector_cases(void) {
    for(unsigned limit=2;limit<=4;limit++) {
        int pair[2],ready[2];
        assert(!socketpair(AF_UNIX,SOCK_STREAM,0,pair) && !pipe(ready));
        const pid_t pid=fork();assert(pid>=0);
        if(!pid) {
            close(pair[0]);close(ready[0]);
            ohc_observer_channel channel={0};
            peer_fixture peer={.fd=pair[1],.checks_left=limit};
            unsigned collected=0;
            assert(ohc_observer_channel_adopt_verified_on_demand(&channel,pair[1],
                &binding,guard,fixture_peer,&peer));
            assert(write(ready[1],"R",1)==1);close(ready[1]);
            assert(ohc_observer_channel_serve(&channel,ohc_lease_now()+4000,count_collection,&collected)==(limit==4));
            assert(collected==(limit>=3?1u:0u));
            ohc_observer_channel_close(&channel);_exit(0);
        }
        close(pair[1]);close(ready[1]);
        char ready_byte;assert(read(ready[0],&ready_byte,1)==1 && ready_byte=='R');close(ready[0]);
        ohc_observer_channel channel={0};
        ohc_recovery_source source;
        ohc_observer_reply reply;
        assert(ohc_observer_channel_adopt_on_demand(&channel,pair[0],&binding,guard));
        assert(ohc_observer_channel_source(&channel,&source));
        assert(source.collect(source.context,1,OHC_OBSERVE_PREARM,ohc_lease_now()+1000,&reply)==(limit==4));
        assert(reply.sample.query==(limit==4?1u:0u));
        ohc_observer_channel_close(&channel);
        int status;assert(waitpid(pid,&status,0)==pid && WIFEXITED(status) && WEXITSTATUS(status)==0);
    }
    puts("SCAN_OBSERVER_COLLECTOR_PEER_PIN_GATE_OK=3;SYNTHETIC_IDENTITY_LOSS;NO_RADIO");
}
typedef struct {
    int64_t now, expected_limit;
    unsigned calls;
    bool expire_during_collect, child_exited;
} foreground_fixture;
static int64_t fixture_now(void *context) {return ((foreground_fixture *)context)->now;}
static bool fixture_matches(void *context,const ohc_native_binding *b,const uint8_t *g) {
    return context && ohc_native_bindings_equal(b,&binding) && !memcmp(g,guard,16);
}
static bool fixture_collect(void *context,uint64_t q,ohc_observer_phase p,int64_t end,ohc_observer_reply *out) {
    foreground_fixture *f=context;
    assert(p!=OHC_OBSERVE_FINAL && end==f->expected_limit);
    bool prearm=p==OHC_OBSERVE_PREARM;
    *out=(ohc_observer_reply){.sample={.binding=binding,.query=q,
        .fence=prearm?OHC_N_FENCE_PREARM:OHC_N_FENCE_ARMED,
        .original=prearm?OHC_N_NOT_STARTED:f->child_exited?OHC_N_CHILD_EXITED:OHC_N_CHILD_RUNNING,
        .apple_jobs=OHC_N_PRESENT,.apple_processes=OHC_N_PRESENT,.apple_btserver_le_job=OHC_N_PRESENT,
        .stack_job=OHC_N_PRESENT,.stack_process=OHC_N_PRESENT,
        .recovery_helpers=OHC_N_ABSENT,.off=OHC_N_OFF_OBSERVED},.sampled_at=f->now};
    memcpy(out->sample.guard_incarnation,guard,16);
    ++f->calls;
    if(f->expire_during_collect)f->now=end;
    return true;
}
static void foreground_cases(void) {
    for(unsigned test=0;test<5;++test) {
        const int64_t start=100,window_end=start+OHC_OBSERVER_WINDOW_MS;
        int64_t deadline=(test==1 || test==3)?window_end+500:start+50;
        int64_t limit=deadline<window_end?deadline:window_end;
        binding.launch.deadline=binding.video.deadline=deadline;
        foreground_fixture f={.now=start,.expected_limit=limit};
        ohc_recovery_source source={&f,fixture_matches,fixture_collect};
        ohc_recovery_observer observer={0};ohc_native_sample observed;
        assert(ohc_recovery_observer_init(&observer,&source,&binding,guard,fixture_now,&f));
        assert(ohc_recovery_observer_sample(&observer,1,OHC_OBSERVE_PREARM,&observed));
        f.now=limit-1;
        if(test==2)f.expire_during_collect=true;
        if(test==3)f.now=limit;
        if(test==4)f.child_exited=true;
        assert(ohc_recovery_observer_sample_foreground(&observer,2,&observed)==(test<2));
        if(test<2)assert(observed.query==2 && observed.original==OHC_N_CHILD_RUNNING);
        else assert(!observed.query);
        assert(f.calls==(test==3?1u:2u));
        if(test==2)assert(observer.failed);
        if(test==3) {
            /* Stale foreground admission must not burn the independent
             * recovery query, even after the original Start has expired. */
            assert(!observer.failed && observer.last_query==1);
            f.now=deadline+1;f.expected_limit=f.now+OHC_OBSERVER_WINDOW_MS;
            f.child_exited=true;
            assert(ohc_recovery_observer_sample(&observer,2,OHC_OBSERVE_RUNNING,&observed));
            assert(observed.original==OHC_N_CHILD_EXITED);
        }
    }
    puts("SCAN_OBSERVER_FOREGROUND_BOUNDS_OK=5;SYNTHETIC_FACTS_ONLY;NO_RADIO");
}
int main(void) {
    binding.launch.generation=binding.video.generation=1;
    binding.launch.connection=2;binding.launch.policy_epoch=3;
    memset(binding.launch.instance,1,16);memcpy(binding.video.instance,binding.launch.instance,16);
    memset(binding.launch.caller_token,2,32);memset(binding.launch.guard_token,3,32);
    memset(binding.video.peer,4,32);memset(binding.video.profile,5,32);
    for(scenario s=GOOD;s<=REPLAY;s++) {
        binding.launch.deadline=binding.video.deadline=ohc_lease_now()+5000;
        run(s);
    }
    binding.launch.deadline=binding.video.deadline=ohc_lease_now()+5000;
    verified_peer_cases();
    verified_collector_cases();
    foreground_cases();
    puts("SCAN_OBSERVER_TWO_PROCESS_OK=7;SYNTHETIC_FACTS_ONLY;NO_RADIO");return 0;
}
