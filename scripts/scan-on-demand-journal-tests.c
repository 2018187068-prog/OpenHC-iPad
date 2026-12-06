#if defined(__linux__) && !defined(_POSIX_C_SOURCE)
#define _POSIX_C_SOURCE 200809L
#endif
#include "../theos/scan-owner/ScanOnDemandJournal.h"
#include "receiver-recovery-test-support.h"
#include "../theos/scan-owner/ScanRecoveryObserverChannel.h"
#include "../theos/scan-owner/ScanLeaseChannel.h"
#include <assert.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <sys/socket.h>
#include <sys/wait.h>
#include <unistd.h>

static void append(ohc_recovery_journal *j, ohc_native_state state, ohc_recovery_child child,
    unsigned intent, bool revoked) {
    ohc_recovery_record r=j->last;
    r.sequence++;r.state=state;r.child=child;r.intent=intent;r.revoked=revoked;
    assert(ohc_recovery_journal_write(j,&r));
}

static bool collector(void *context,uint64_t q,ohc_observer_phase phase,int64_t end,ohc_observer_reply *out) {
    const ohc_on_demand_facts *f=context;
    const int64_t t=ohc_lease_now();
    if(t<0 || t>=end || f->sample.query!=q ||
       (phase==OHC_OBSERVE_PREARM) != (f->sample.fence==OHC_N_FENCE_PREARM) ||
       (phase==OHC_OBSERVE_FINAL) != (f->sample.fence==OHC_N_FENCE_FINALIZED))return false;
    *out=(ohc_observer_reply){.sample=f->sample,.sampled_at=t,.endpoint=f->endpoint,
        .competing_session=f->competing_session};
    return true;
}

static bool observe(ohc_on_demand_facts *f,const ohc_recovery_record *original,
    ohc_observer_phase phase,bool legacy_peer) {
    int pair[2];assert(!socketpair(AF_UNIX,SOCK_STREAM,0,pair));
    pid_t pid=fork();assert(pid>=0);
    if(!pid) {
        close(pair[0]);ohc_observer_channel child={0};
        assert((legacy_peer?ohc_observer_channel_adopt:ohc_observer_channel_adopt_on_demand)
            (&child,pair[1],&original->binding,original->guard_incarnation));
        assert(ohc_observer_channel_serve(&child,ohc_lease_now()+2000,collector,f)==!legacy_peer);
        ohc_observer_channel_close(&child);_exit(0);
    }
    close(pair[1]);ohc_observer_channel receiver={0};ohc_recovery_source source;
    assert(ohc_observer_channel_adopt_on_demand(&receiver,pair[0],&original->binding,original->guard_incarnation));
    assert(ohc_observer_channel_source(&receiver,&source));
    const int64_t begin=ohc_lease_now(),end=begin+500;
    ohc_observer_reply reply;
    bool ok=source.collect(source.context,f->sample.query,phase,end,&reply);
    if(ok) {
        assert(reply.sampled_at>=begin && reply.sampled_at<end);
        *f=(ohc_on_demand_facts){.sample=reply.sample,.endpoint=reply.endpoint,
            .competing_session=reply.competing_session};
    } else assert(!receiver.active);
    ohc_observer_channel_close(&receiver);
    int status;assert(waitpid(pid,&status,0)==pid && WIFEXITED(status) && WEXITSTATUS(status)==0);
    return ok;
}

static void scenario(unsigned mode) {
    char dir[]="/tmp/ohc-absent-journal-XXXXXX";
    assert(mkdtemp(dir));
    int fd=open(dir,O_RDONLY|O_DIRECTORY|O_CLOEXEC);
    assert(fd>=0);
    ohc_recovery_journal j;
    const ohc_recovery_record pin=test_record();
    assert(ohc_recovery_journal_open(&j,fd,&pin.binding,pin.guard_incarnation)==OHC_R_FRESH);
    ohc_on_demand_facts facts={.sample={.binding=pin.binding,.query=1,.original=OHC_N_NOT_STARTED,
        .fence=OHC_N_FENCE_PREARM,.apple_jobs=OHC_N_PRESENT,.apple_processes=OHC_N_PRESENT,
        .apple_btserver_le_job=OHC_N_PRESENT,.stack_job=OHC_N_ABSENT,.stack_process=OHC_N_ABSENT,
        .recovery_helpers=OHC_N_ABSENT},.endpoint=OHC_OD_ENDPOINT_ABSENT,.competing_session=OHC_N_ABSENT};
    memcpy(facts.sample.guard_incarnation,pin.guard_incarnation,16);
    facts.sample.guard_incarnation[0]^=1;
    assert(!ohc_on_demand_pin_baseline(&j,&facts,1));
    facts.sample.guard_incarnation[0]^=1;
    facts.endpoint=OHC_OD_ENDPOINT_UNKNOWN;
    assert(!ohc_on_demand_pin_baseline(&j,&facts,1));
    facts.endpoint=OHC_OD_ENDPOINT_ABSENT;
    assert(!ohc_on_demand_pin_baseline(&j,&facts,2));
    assert(!observe(&facts,&pin,OHC_OBSERVE_PREARM,true)); /* v1 cannot produce absent-baseline evidence. */
    assert(observe(&facts,&pin,OHC_OBSERVE_PREARM,false));
    assert(ohc_on_demand_pin_baseline(&j,&facts,1));
    assert(!ohc_on_demand_pin_baseline(&j,&facts,1));
    ohc_recovery_record changed=j.last;changed.sequence++;changed.absent_baseline_query=0;
    assert(!ohc_recovery_journal_write(&j,&changed));
    append(&j,OHC_N_NEW,OHC_R_NOT_STARTED,OHC_N_ARM+1,false);
    append(&j,OHC_N_NEW,OHC_R_NOT_STARTED,0,false);
    append(&j,OHC_N_RELEASE_APPLE,OHC_R_NOT_STARTED,0,false);
    ohc_recovery_child child=OHC_R_NOT_STARTED;
    ohc_native_child direct=OHC_N_NOT_STARTED;
    if(mode==1 || mode==2) {
        append(&j,OHC_N_RELEASE_STACK,child,0,false);
        append(&j,OHC_N_START,child,0,false);
        append(&j,OHC_N_START,OHC_R_SPAWN_INTENT,OHC_N_START_ORIGINAL+1,false);
        if(mode==1) {
            pid_t pid=fork();assert(pid>=0);
            if(!pid)_exit(0);
            append(&j,OHC_N_START,OHC_R_RUNNING,0,false);
            append(&j,OHC_N_ACTIVE,OHC_R_RUNNING,0,false);
            int status;
            assert(waitpid(pid,&status,0)==pid && WIFEXITED(status) && WEXITSTATUS(status)==0);
            child=OHC_R_EXITED;direct=OHC_N_CHILD_EXITED;
        } else {
            changed=j.last;changed.sequence++;changed.child=OHC_R_NOT_STARTED;changed.intent=0;
            assert(!ohc_recovery_journal_write(&j,&changed));
            changed.child=OHC_R_EXITED;
            assert(!ohc_recovery_journal_write(&j,&changed));
        }
    }
    if(mode<2) {
        for(int state=OHC_N_WAIT_EXIT;state<=OHC_N_VERIFY_OFF;state++)
            append(&j,(ohc_native_state)state,child,0,true);
        facts.sample.query=2;facts.sample.fence=OHC_N_FENCE_ARMED;facts.sample.original=direct;
        facts.child_proof=OHC_OD_CHILD_PROOF_UNKNOWN;
        assert(!ohc_on_demand_verify_recovery(&j,&facts,2,OHC_N_CHILD_RUNNING,OHC_OD_BEFORE_FINALIZE));
        assert(!ohc_on_demand_verify_recovery(&j,&facts,2,direct,OHC_OD_AFTER_FINALIZE));
        assert(observe(&facts,&pin,OHC_OBSERVE_RUNNING,false));
        assert(ohc_on_demand_verify_recovery(&j,&facts,2,direct,OHC_OD_BEFORE_FINALIZE));
        append(&j,OHC_N_VERIFY_OFF,child,OHC_N_FINALIZE+1,true);
        assert(!ohc_on_demand_verify_recovery(&j,&facts,2,direct,OHC_OD_BEFORE_FINALIZE));
        append(&j,OHC_N_VERIFY_OFF,child,0,true);
        append(&j,OHC_N_VERIFY_FINAL,child,0,true);
        facts.sample.query=3;facts.sample.fence=OHC_N_FENCE_FINALIZED;
        facts.endpoint=OHC_OD_ENDPOINT_UNKNOWN;
        assert(!ohc_on_demand_verify_recovery(&j,&facts,3,direct,OHC_OD_AFTER_FINALIZE));
        facts.endpoint=OHC_OD_ENDPOINT_ABSENT;
        assert(observe(&facts,&pin,OHC_OBSERVE_FINAL,false));
        assert(ohc_on_demand_verify_recovery(&j,&facts,3,direct,OHC_OD_AFTER_FINALIZE));
        append(&j,OHC_N_RESTORED,child,0,true);
    }
    ohc_recovery_journal_close(&j);
    if(mode==3) {
        const int log=openat(fd,"recovery.journal",O_WRONLY|O_APPEND|O_CLOEXEC);
        assert(log>=0 && write(log,"x",1)==1 && close(log)==0);
    } else if(mode==4) {
        const int log=openat(fd,"recovery.journal",O_WRONLY|O_CLOEXEC);
        assert(log>=0 && pwrite(log,"x",1,OHC_RECOVERY_RECORD_SIZE+212)==1 && close(log)==0);
    }
    uint8_t restarted[16]={0xff};
    assert(ohc_recovery_journal_open(&j,fd,&pin.binding,restarted)==
        (mode<2?OHC_R_FINALIZED:mode==2?OHC_R_OUTSTANDING:OHC_R_STORAGE_ERROR));
    assert(!j.writable);
    if(mode<3)assert(j.last.absent_baseline_query==1 && !memcmp(j.last.guard_incarnation,pin.guard_incarnation,16));
    if(mode==2)assert(j.last.child==OHC_R_SPAWN_INTENT && j.last.intent==OHC_N_START_ORIGINAL+1);
    assert(!ohc_on_demand_verify_recovery(&j,&facts,3,direct,OHC_OD_AFTER_FINALIZE));
    ohc_recovery_journal_close(&j);
    assert(!unlinkat(fd,"recovery.journal",0) && !unlinkat(fd,"recovery.lock",0));
    assert(!close(fd) && !rmdir(dir));
}

int main(void) {
    for(unsigned i=0;i<5;i++)scenario(i);
    puts("SCAN_ON_DEMAND_JOURNAL_OK=5;REAL_FILES_IPC_AND_DIRECT_WAIT;NO_RADIO");
}
