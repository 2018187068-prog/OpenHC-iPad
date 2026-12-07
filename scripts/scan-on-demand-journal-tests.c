#define _DARWIN_C_SOURCE 1
#define _XOPEN_SOURCE 700
#if defined(__linux__) && !defined(_POSIX_C_SOURCE)
#define _POSIX_C_SOURCE 200809L
#endif
#include "../theos/scan-owner/ScanOnDemandJournal.h"
#include "receiver-recovery-test-support.h"
#include "../theos/scan-owner/ScanRecoveryObserverChannel.h"
#include "../theos/scan-owner/ScanLeaseChannel.h"
#include <assert.h>
#include <fcntl.h>
#include <errno.h>
#include <limits.h>
#include <stdio.h>
#include <stdlib.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <unistd.h>

static void append(ohc_recovery_journal *j, ohc_native_state state, ohc_recovery_child child,
    unsigned intent, bool revoked) {
    ohc_recovery_record r=j->last;
    r.sequence++;r.state=state;r.child=child;r.intent=intent;r.revoked=revoked;
    const bool written=ohc_recovery_journal_write(j,&r);
    if(!written)fprintf(stderr,"journal edge rejected seq=%llu state=%d->%d child=%d->%d intent=%u->%u\n",
        (unsigned long long)r.sequence,j->last.state,r.state,j->last.child,r.child,j->last.intent,r.intent);
    assert(written);
}

static bool collector(void *context,uint64_t q,ohc_observer_phase phase,int64_t end,ohc_observer_reply *out) {
    const ohc_on_demand_facts *f=context;
    const int64_t t=ohc_lease_now();
    if(t<0 || t>=end || f->sample.query!=q ||
       (phase==OHC_OBSERVE_PREARM) != (f->sample.fence==OHC_N_FENCE_PREARM) ||
       (phase==OHC_OBSERVE_FINAL) != (f->sample.fence==OHC_N_FENCE_FINALIZED))return false;
    *out=(ohc_observer_reply){.sample=f->sample,.sampled_at=t,.endpoint=f->endpoint,
        .session_device=f->session_device,.session_inode=f->session_inode,
        .endpoint_inode=f->endpoint_inode,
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
            .session_device=reply.session_device,.session_inode=reply.session_inode,
            .endpoint_inode=reply.endpoint_inode,
            .competing_session=reply.competing_session};
    } else assert(!receiver.active);
    ohc_observer_channel_close(&receiver);
    int status;assert(waitpid(pid,&status,0)==pid && WIFEXITED(status) && WEXITSTATUS(status)==0);
    return ok;
}


static uint32_t test_crc32(const uint8_t *bytes,size_t length){
    uint32_t c=UINT32_MAX;
    for(size_t i=0;i<length;i++){c^=bytes[i];for(unsigned j=0;j<8;j++)c=(c>>1)^((0u-(c&1))&0xedb88320u);}
    return ~c;
}
static void rewrite_legacy_version(uint8_t bytes[OHC_RECOVERY_RECORD_SIZE],const char magic[8]){
    memcpy(bytes,magic,8);memset(bytes+220,0,32);
    const uint32_t c=test_crc32(bytes,252);
    for(unsigned i=0;i<4;i++)bytes[252+i]=(uint8_t)(c>>(8*i));
}
static void legacy_format_compatibility(const ohc_recovery_record *fresh,const ohc_recovery_record *baseline){
    uint8_t bytes[OHC_RECOVERY_RECORD_SIZE];ohc_recovery_record decoded;
    assert(ohc_recovery_record_encode(fresh,bytes));
    rewrite_legacy_version(bytes,"OHCRJ001");
    assert(ohc_recovery_record_decode(&decoded,bytes) && decoded.stack_child==OHC_R_NOT_STARTED);
    assert(ohc_recovery_record_encode(baseline,bytes));
    rewrite_legacy_version(bytes,"OHCRJ002");
    assert(ohc_recovery_record_decode(&decoded,bytes) && decoded.absent_baseline_query==baseline->absent_baseline_query);
    assert(decoded.stack_child==OHC_R_CHILD_UNKNOWN && !decoded.stack_session_inode &&
        decoded.legacy_stack_unknown);
    /* A real old journal is a chain, not isolated decodable records: the
     * v1 fresh record must admit the v2 baseline pin, and subsequent v2
     * checkpoints must retain legacy UNKNOWN without being reclassified as
     * an unresolved v3 custody failure. */
    ohc_recovery_record old_fresh;
    assert(ohc_recovery_record_encode(fresh,bytes));
    rewrite_legacy_version(bytes,"OHCRJ001");
    assert(ohc_recovery_record_decode(&old_fresh,bytes));
    ohc_recovery_record old_baseline;
    assert(ohc_recovery_record_encode(baseline,bytes));
    rewrite_legacy_version(bytes,"OHCRJ002");
    assert(ohc_recovery_record_decode(&old_baseline,bytes));
    assert(ohc_recovery_record_follows(&old_fresh,&old_baseline));
    ohc_recovery_record next_v2=*baseline;
    next_v2.sequence++;
    assert(ohc_recovery_record_encode(&next_v2,bytes));
    rewrite_legacy_version(bytes,"OHCRJ002");
    ohc_recovery_record old_checkpoint;
    assert(ohc_recovery_record_decode(&old_checkpoint,bytes));
    assert(ohc_recovery_record_follows(&old_baseline,&old_checkpoint));
    assert(!ohc_recovery_record_encode(&old_checkpoint,bytes)); /* never serialize legacy status as v3 */
    /* Legacy UNKNOWN is not an early-return escape from owner/state monotonicity. */
    ohc_recovery_record skipped=old_checkpoint;
    skipped.sequence++;skipped.state=OHC_N_VERIFY_FINAL;
    assert(!ohc_recovery_record_follows(&old_checkpoint,&skipped));
}

static void scenario(unsigned mode) {
    char dir[]="/tmp/ohc-absent-journal-XXXXXX";
    assert(mkdtemp(dir));
    const int root=open(dir,O_RDONLY|O_DIRECTORY|O_CLOEXEC);
    assert(root>=0 && ohc_recovery_start_reserve(root,-1)<0);
    const int custody=ohc_recovery_start_lock(root);
    assert(custody>=0);
    pid_t contender=fork();assert(contender>=0);
    if(!contender) {
        close(custody);
        assert(ohc_recovery_start_lock(root)<0);
        _exit(0);
    }
    int status;assert(waitpid(contender,&status,0)==contender && WIFEXITED(status) && !WEXITSTATUS(status));
    const int fd=ohc_recovery_start_reserve(root,custody);
    assert(fd>=0 && ohc_recovery_start_reserve(root,custody)<0);
    ohc_recovery_journal j;
    const ohc_recovery_record pin=test_record();
    ohc_recovery_record inspected=pin;
    assert(ohc_recovery_journal_inspect(fd,&inspected)==OHC_R_STORAGE_ERROR && !inspected.sequence);
    assert(faccessat(fd,"recovery.lock",F_OK,0)<0 && errno==ENOENT);
    assert(faccessat(fd,"recovery.journal",F_OK,0)<0 && errno==ENOENT);
    assert(ohc_recovery_journal_open(&j,fd,&pin.binding,pin.guard_incarnation)==OHC_R_FRESH);
    inspected=pin;
    assert(ohc_recovery_journal_inspect(fd,&inspected)==OHC_R_STORAGE_ERROR && !inspected.sequence);
    if(mode==0) {
        uint8_t wrong_guard[16];
        memcpy(wrong_guard,pin.guard_incarnation,sizeof(wrong_guard));
        wrong_guard[0]^=1;
        assert(!ohc_recovery_journal_read_bound(fd,&pin.binding,wrong_guard,&inspected));
        assert(!inspected.sequence);
        assert(ohc_recovery_journal_read_bound(fd,&pin.binding,pin.guard_incarnation,&inspected));
        assert(inspected.sequence==1 && inspected.state==OHC_N_NEW);
    }
    assert(ohc_recovery_start_reserve(root,custody)<0);
    assert(!ohc_recovery_start_discard_empty(root,custody,fd));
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
    if(mode==0)legacy_format_compatibility(&pin,&j.last);
    assert(!ohc_on_demand_pin_baseline(&j,&facts,1));
    ohc_recovery_record changed=j.last;changed.sequence++;changed.absent_baseline_query=0;
    assert(!ohc_recovery_journal_write(&j,&changed));
    append(&j,OHC_N_NEW,OHC_R_NOT_STARTED,OHC_N_ARM+1,false);
    append(&j,OHC_N_NEW,OHC_R_NOT_STARTED,0,false);
    append(&j,OHC_N_RELEASE_APPLE,OHC_R_NOT_STARTED,0,false);
    ohc_recovery_child child=OHC_R_NOT_STARTED;
    ohc_native_child direct=OHC_N_NOT_STARTED;
    ohc_private_stack_session session={.parent_fd=-1,.directory_fd=-1};
    if(mode==1 || mode==2) {
        append(&j,OHC_N_RELEASE_STACK,child,0,false);
        append(&j,OHC_N_RELEASE_STACK,child,OHC_N_LOAD_STACK+1,false);
        assert(!ohc_on_demand_stack_spawned(&j)); /* needs a persisted session intent */
        assert(!ohc_on_demand_pin_stack_session(&j,NULL));
        assert(!ohc_on_demand_pin_stack_session(&j,&session));
        char canonical[PATH_MAX];assert(realpath(dir,canonical));
        assert(ohc_private_stack_session_create(&session,root,canonical));
        ohc_private_stack_session invalid=session;
        invalid.directory_fd=fd;
        assert(!ohc_on_demand_pin_stack_session(&j,&invalid));
        invalid=session;memset(invalid.path,'x',sizeof(invalid.path));
        assert(!ohc_on_demand_pin_stack_session(&j,&invalid));
        assert(ohc_on_demand_pin_stack_session(&j,&session));
        assert(!ohc_on_demand_pin_stack_session(&j,&session));
        assert(ohc_on_demand_stack_spawned(&j));
        assert(j.last.stack_child==OHC_R_RUNNING &&
            j.last.stack_session_device==session.device && j.last.stack_session_inode==session.inode);
        append(&j,OHC_N_RELEASE_STACK,child,0,false);
        append(&j,OHC_N_START,child,0,false);
        ohc_on_demand_facts listener=facts;
        listener.sample.query=2;listener.endpoint=OHC_OD_ENDPOINT_OWNED;
        listener.sample.stack_process=OHC_N_PRESENT;
        listener.session_device=session.device;listener.session_inode=session.inode;listener.endpoint_inode=123;
        listener.sample.stack_job=OHC_N_PRESENT;
        assert(!ohc_on_demand_pin_stack_endpoint(&j,&listener));
        listener.sample.stack_job=OHC_N_UNKNOWN;
        assert(!ohc_on_demand_pin_stack_endpoint(&j,&listener));
        listener.sample.stack_job=OHC_N_ABSENT;
        assert(ohc_on_demand_pin_stack_endpoint(&j,&listener));
        assert(!ohc_on_demand_pin_stack_endpoint(&j,&listener));
        uint8_t historical[OHC_RECOVERY_RECORD_SIZE];ohc_recovery_record old_v3;
        assert(ohc_recovery_record_encode(&j.last,historical));
        memcpy(historical,"OHCRJ003",8);memset(historical+237,0,15);
        const uint32_t checksum=test_crc32(historical,252);
        for(unsigned i=0;i<4;i++)historical[252+i]=(uint8_t)(checksum>>(8*i));
        assert(ohc_recovery_record_decode(&old_v3,historical));
        assert(old_v3.legacy_endpoint_unknown && !old_v3.stack_endpoint_inode);
        assert(!ohc_recovery_record_encode(&old_v3,historical));
        changed=j.last;changed.sequence++;changed.stack_endpoint_inode++;
        assert(!ohc_recovery_journal_write(&j,&changed));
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
        append(&j,OHC_N_WAIT_EXIT,child,0,true);
        if(mode==1) {
            assert(!ohc_on_demand_stack_reaped(&j));
            append(&j,OHC_N_WAIT_EXIT,child,OHC_N_UNLOAD_STACK+1,true);
            assert(ohc_on_demand_stack_reaped(&j));
            append(&j,OHC_N_WAIT_EXIT,child,0,true);
            assert(j.last.stack_child==OHC_R_EXITED && j.last.stack_session_inode==session.inode);
        }
        for(int state=OHC_N_RESTORE_STACK_ABSENT;state<=OHC_N_VERIFY_OFF;state++)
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
    const ohc_recovery_open_result expected=mode<2?OHC_R_FINALIZED:mode==2?OHC_R_OUTSTANDING:OHC_R_STORAGE_ERROR;
    inspected=pin;
    assert(ohc_recovery_journal_inspect(fd,&inspected)==expected);
    if(mode<3)assert(ohc_native_bindings_equal(&pin.binding,&inspected.binding));
    else assert(!inspected.sequence);
    uint8_t restarted[16]={0xff};
    assert(ohc_recovery_journal_open(&j,fd,&pin.binding,restarted)==expected);
    assert(!j.writable);
    if(mode<3)assert(j.last.absent_baseline_query==1 && !memcmp(j.last.guard_incarnation,pin.guard_incarnation,16));
    if(mode==2) {
        assert(j.last.child==OHC_R_SPAWN_INTENT && j.last.intent==OHC_N_START_ORIGINAL+1);
        assert(j.last.stack_child==OHC_R_RUNNING && j.last.stack_session_device==session.device && j.last.stack_session_inode==session.inode);
    }
    assert(!ohc_on_demand_verify_recovery(&j,&facts,3,direct,OHC_OD_AFTER_FINALIZE));
    ohc_recovery_journal_close(&j);
    if(mode==1 || mode==2) {
        assert(ohc_private_stack_session_close_empty(&session));
    }
    const int next=ohc_recovery_start_reserve(root,custody);
    if(expected==OHC_R_FINALIZED) {
        assert(next>=0);
        assert(ohc_recovery_journal_inspect(fd,&inspected)==OHC_R_FINALIZED);
        assert(ohc_recovery_journal_inspect(next,&inspected)==OHC_R_STORAGE_ERROR);
        assert(!ohc_recovery_start_discard_empty(root,custody,fd));
        assert(ohc_recovery_start_discard_empty(root,custody,next));
        assert(!close(next));
    } else assert(next<0);
    assert(!unlinkat(fd,"recovery.journal",0) && !unlinkat(fd,"recovery.lock",0));
    assert(!close(fd));
    if(expected==OHC_R_FINALIZED) {
        char archive[sizeof("recovered-")+2*sizeof(pin.guard_incarnation)];
        strcpy(archive,"recovered-");
        for(size_t i=0;i<sizeof(pin.guard_incarnation);i++)
            assert(snprintf(archive+sizeof("recovered-")-1+i*2,3,"%02x",(unsigned)pin.guard_incarnation[i])==2);
        assert(!unlinkat(root,archive,AT_REMOVEDIR));
    } else assert(!unlinkat(root,"active",AT_REMOVEDIR));
    assert(!unlinkat(root,"start.lock",0));
    assert(!close(custody) && !close(root) && !rmdir(dir));
}

int main(void) {
    char path[]="/tmp/openhc-db-XXXXXX";
    assert(mkdtemp(path));
    int db=open(path,O_RDONLY|O_DIRECTORY|O_CLOEXEC);
    assert(db>=0);
    int root=ohc_recovery_open_start_root(db), again=ohc_recovery_open_start_root(db);
    struct stat first,second;
    assert(root>=0 && again>=0 && !fstat(root,&first) && !fstat(again,&second));
    assert(first.st_dev==second.st_dev && first.st_ino==second.st_ino && (first.st_mode&07777)==0700);
    assert(!fchmod(root,0755) && ohc_recovery_open_start_root(db)<0);
    assert(!close(root) && !close(again) && !unlinkat(db,"openhc-owner-candidate",AT_REMOVEDIR));
    assert(!symlinkat(".",db,"openhc-owner-candidate") && ohc_recovery_open_start_root(db)<0);
    assert(!unlinkat(db,"openhc-owner-candidate",0) && !close(db) && !rmdir(path));
    for(unsigned i=0;i<5;i++)scenario(i);
    puts("SCAN_ON_DEMAND_JOURNAL_OK=5;READ_ONLY_HISTORY;SERIAL_START_RESERVATION;REAL_FILES_IPC_AND_DIRECT_WAIT;NO_RADIO");
}
