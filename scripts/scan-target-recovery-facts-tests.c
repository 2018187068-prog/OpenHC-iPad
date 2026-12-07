#define _DARWIN_C_SOURCE 1
#define _POSIX_C_SOURCE 200809L
#include "../theos/scan-owner/ScanTargetRecoveryFacts.h"
#include "../theos/scan-owner/ScanTargetRecoveryFactsOS.h"
#include "../theos/scan-owner/ScanLeaseChannel.h"
#include "../theos/scan-owner/ScanRecoveryJournal.h"
#include "../theos/scan-owner/ScanRecoveryPreparation.h"
#include <errno.h>
#include <signal.h>
#include <sys/resource.h>
#include "../theos/scan-owner/ScanPrivateStackEndpoint.h"
#include <fcntl.h>
#include <stdlib.h>
#include <sys/stat.h>
#include <assert.h>
#include <stdio.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

/* The real observer IPC and classifier are linked. This fixture only replaces
 * the private OS boundary, and has no effect/launch backend. */
bool ohc_native_fixed_apply(ohc_native_authority *a,ohc_native_effect e) {(void)a;(void)e;assert(0);return false;}
ohc_native_child ohc_native_fixed_original_state(ohc_native_authority *a) {(void)a;assert(0);return OHC_N_CHILD_UNKNOWN;}

typedef enum {
    GOOD, ABSENT, ALIAS_JOB, WRONG_DOMAIN, NOT_FOUND_WRONG_LABEL, WRONG_EXIT, TRUNCATED_JOB,
    JOB_TIMEOUT, INVALID_STATE, WRONG_STACK_JOB_PROGRAM, WRONG_DAEMON_JOB_PID, WRONG_STACK_JOB_PID,
    WRONG_PROCESS_PATH, WRONG_PROCESS_PARENT, REUSED_PROCESS, WRONG_PEER_PID, WRONG_PEER_PATH,
    WRONG_PEER_UID, CHANGED_PEER, MALFORMED_EVENT, BAD_CHANNEL, WORKING, EVENT_TIMEOUT,
    EXPIRED_SAMPLE, CONFLICT_SIM, CONFLICT_BT, SUFFIX_HELPER, DUP_STACK, PARTIAL_PIDS, MISSING_PATH,
    PID_CHURN, LAUNCHD_SOCKET, KERNEL_LISTENER_DENIED, DIFFERENT_STACK_AFTER, PREARM, FINAL, FINAL_UNSPAWNED_SHARED, ABSENT_WITH_LE_PROCESS, BAD_METADATA, BASELINE_DAEMON_CHANGED, MIXED_APPLE_JOBS,
    LEGACY_RECOVERY_PRESENT, LEGACY_RECOVERY_UNKNOWN
} scenario;
static scenario mode;
static int private_mode=-1;
static bool service_test, daemon_off, tool_off;
static unsigned effects;
bool ohc_native_fixed_recovery_available(void) {return service_test;}
bool ohc_native_fixed_recovery_command(ohc_native_effect effect,int64_t end) {
    assert(service_test && ohc_lease_now()<end);
    switch(effect) {
        case OHC_N_UNLOAD_DAEMON:assert(!daemon_off && !tool_off);daemon_off=true;break;
        case OHC_N_UNLOAD_TOOL:assert(daemon_off && !tool_off);tool_off=true;break;
        case OHC_N_LOAD_TOOL:assert(daemon_off && tool_off);tool_off=false;break;
        case OHC_N_LOAD_DAEMON:assert(daemon_off && !tool_off);daemon_off=false;break;
        default:assert(0);
    }
    effects++;
    return true;
}
static unsigned connects,sends,reads,closes,peers,lists,processes,jobs[OHC_T_JOB_COUNT];
static const char *const labels[]={"com.apple.bluetoothd","com.apple.BlueTool","com.apple.BTServer.le","ch.ringwald.BTstack",
    "io.github.gcbond.openhc.stage0-power-recovery"};
static const char *const paths[]={"/usr/sbin/bluetoothd","/usr/sbin/BlueTool","/usr/sbin/BTLEServer",OHC_T_STACK_PROGRAM};

bool ohc_t_os_job(unsigned which,int64_t end,ohc_t_job_output *out) {
    assert(which<OHC_T_JOB_COUNT && ohc_lease_now()<end);
    jobs[which]++;
    if(mode==JOB_TIMEOUT && which==OHC_T_JOB_LE)return false;
    if(which==OHC_T_JOB_LEGACY_RECOVERY) {
        if(mode==LEGACY_RECOVERY_UNKNOWN)return false;
        out->status=mode==LEGACY_RECOVERY_PRESENT?0:113;
        const char *format=out->status==0?"system/%s = {\n}\n":"Could not find service \"%s\" in domain for system\n";
        int n=snprintf(out->bytes,sizeof(out->bytes),format,labels[which]);
        assert(n>0 && (size_t)n<sizeof(out->bytes));out->size=(size_t)n;return true;
    }
    const char *label=labels[which];bool running=which!=OHC_T_JOB_TOOL;
    if(mode==ALIAS_JOB && which==OHC_T_JOB_LE)label="com.apple.BTServer.le.extra";
    const bool service_absent=service_test && ((daemon_off && (which==OHC_T_JOB_DAEMON || which==OHC_T_JOB_LE)) ||
        (tool_off && which==OHC_T_JOB_TOOL));
    bool absent=service_absent || (private_mode>=0 && which==OHC_T_JOB_STACK && private_mode!=4 &&
        !(private_mode==9 && jobs[which]>1)) || (mode==MIXED_APPLE_JOBS && which==OHC_T_JOB_TOOL) || mode==ABSENT || mode==ABSENT_WITH_LE_PROCESS || (mode==NOT_FOUND_WRONG_LABEL && which==OHC_T_JOB_LE);
    int n;
    if(absent) {
        out->status=private_mode==11?1:113;
        if(mode==NOT_FOUND_WRONG_LABEL)label="com.apple.BTServer";
        n=snprintf(out->bytes,sizeof(out->bytes),"Could not find service \"%s\" in domain for system\n",label);
    } else {
        out->status=mode==WRONG_EXIT && which==OHC_T_JOB_LE?1:0;
        const char *domain=mode==WRONG_DOMAIN && which==OHC_T_JOB_LE?"user/501":"system";
        const char *state=mode==INVALID_STATE && which==OHC_T_JOB_STACK?"running-ish":running?"running":"not running";
        const char *program=mode==WRONG_STACK_JOB_PROGRAM && which==OHC_T_JOB_STACK?"/var/tmp/BTdaemon":paths[which];
        unsigned pid=which==OHC_T_JOB_STACK?20:which==OHC_T_JOB_DAEMON?10:30;
        if((which==OHC_T_JOB_DAEMON && (mode==WRONG_DAEMON_JOB_PID ||
            (mode==BASELINE_DAEMON_CHANGED && jobs[which]>1))) ||
           (which==OHC_T_JOB_STACK && (mode==WRONG_STACK_JOB_PID ||
            (mode==DIFFERENT_STACK_AFTER && jobs[which]>1))))pid++;
        char pidline[32]="";
        if(running)assert(snprintf(pidline,sizeof(pidline),"\tpid = %u\n",pid)>0);
        const char *extra=mode==LAUNCHD_SOCKET && which==OHC_T_JOB_STACK?
            "\tsockets = {\n\t\t\"Listeners\" = {\n\t\t\tpath = /tmp/BTstack\n\t\t}\n\t}\n":"";
        n=snprintf(out->bytes,sizeof(out->bytes),"system/%s = {\n\tstate = %s\n\tprogram = %s\n"
            "\targuments = {\n\t\t%s\n\t}\n\n\tdomain = %s\n%s%s%s",label,state,program,program,
            domain,pidline,extra,mode==TRUNCATED_JOB && which==OHC_T_JOB_LE?"":"}\n");
    }
    assert(n>0 && (size_t)n<sizeof(out->bytes));out->size=(size_t)n;return true;
}
bool ohc_t_os_pids(uint32_t pids[OHC_T_PID_LIMIT],size_t *n,int64_t end) {
    assert(ohc_lease_now()<end);
    lists++;
    if(mode==PARTIAL_PIDS || private_mode==6){*n=OHC_T_PID_LIMIT;return true;}
    pids[0]=1;*n=1;
    if(mode==ABSENT || mode==ABSENT_WITH_LE_PROCESS) {
        if(mode==ABSENT_WITH_LE_PROCESS)pids[(*n)++]=30;
        return true;
    }
    if(private_mode!=0 && !(private_mode==13 && lists>2))pids[(*n)++]=20;
    if(!service_test || !daemon_off) {pids[(*n)++]=10;pids[(*n)++]=30;}
    if(private_mode==5 || private_mode==8 || private_mode==14 ||
       mode==CONFLICT_SIM || mode==CONFLICT_BT || mode==SUFFIX_HELPER || mode==DUP_STACK ||
       mode==MISSING_PATH || (mode==PID_CHURN && lists%2==0))pids[(*n)++]=40;
    return true;
}
bool ohc_t_os_path(uint32_t pid,char out[OHC_T_PATH_BYTES],int64_t end) {
    assert(ohc_lease_now()<end);
    const char *path=NULL;
    switch(pid) {
        case 1:path="/sbin/launchd";break;
        case 10:path="/usr/sbin/bluetoothd";break;
        case 20:path=private_mode==15?"/protected/OpenHC-BTdaemon-candidate":mode==WRONG_PROCESS_PATH?"/usr/bin/BTdaemon":OHC_T_STACK_PROGRAM;break;
        case 30:path="/usr/sbin/BTLEServer";break;
        case 40:
            if(mode==MISSING_PATH || private_mode==14)return false;
            if(private_mode==5){strcpy(out,"/tmp/BTdaemon");return true;}
            if(private_mode==8){strcpy(out,"/tmp/CarDisplaySim");return true;}
            path=mode==CONFLICT_SIM?"/usr/bin/CarDisplaySim":mode==CONFLICT_BT?"/usr/bin/carplay_bt":
                mode==DUP_STACK?"/tmp/BTdaemon":"/usr/bin/CarDisplaySim-extra";
            break;
        default:assert(0);return false;
    }
    strcpy(out,path);return true;
}
bool ohc_t_os_process(uint32_t pid,int64_t end,ohc_t_process *out) {
    assert(ohc_lease_now()<end && pid==20);
    processes++;
    *out=(ohc_t_process){pid,mode==WRONG_PROCESS_PARENT?2:1,0,2000,mode==REUSED_PROCESS && processes>1?8:7};
    return true;
}
bool ohc_t_os_stack_path(char out[OHC_T_PATH_BYTES],int64_t end) {
    assert(ohc_lease_now()<end);strcpy(out,"/private/preboot/jb/usr/bin/BTdaemon");return true;
}
int ohc_t_os_connect(uint32_t pid,int64_t end) {
    assert(ohc_lease_now()<end && pid==20);connects++;
    return mode==KERNEL_LISTENER_DENIED?-1:9;
}
bool ohc_t_os_peer(int fd,int64_t end,ohc_t_peer *out) {
    assert(fd==9 && ohc_lease_now()<end);peers++;
    *out=(ohc_t_peer){.pid=mode==WRONG_PEER_PID?1:20,.uid=mode==WRONG_PEER_UID?501:0,
        .version=mode==CHANGED_PEER && peers>1?2:1};
    strcpy(out->path,mode==WRONG_PEER_PATH?"/tmp/BTdaemon":"/private/preboot/jb/usr/bin/BTdaemon");return true;
}
bool ohc_t_os_io(int fd,void *buf,size_t size,bool send,int64_t end) {
    assert((private_mode>=0?fd>=0:fd==9) && size==9 && ohc_lease_now()<end);
    if(send) {
        sends++;
        assert(peers==1 && !memcmp(buf,(const unsigned char[]){1,0,0,0,3,0,1,0xf4,0},size));
        return true;
    }
    reads++;assert(sends==1);
    if(mode==EVENT_TIMEOUT || mode==EXPIRED_SAMPLE) {
        int64_t stop=end+(mode==EXPIRED_SAMPLE?600:0);
        while(ohc_lease_now()<stop) {
            const struct timespec ts={.tv_nsec=1000000};(void)nanosleep(&ts,NULL);
        }
        return false;
    }
    uint8_t data[]={4,0,mode==BAD_CHANNEL?1:0,0,3,0,0x60,(mode==MALFORMED_EVENT || private_mode==12)?2:1,(mode==WORKING || private_mode==2)?2:0};
    memcpy(buf,data,size);return true;
}
void ohc_t_os_close(int fd) {assert(fd==9);closes++;}

static ohc_native_binding binding;
static const uint8_t guard[16]={9};
static void run(scenario s) {
    mode=s;
    int pair[2];assert(!socketpair(AF_UNIX,SOCK_STREAM,0,pair));
    const bool unspawned=s==FINAL_UNSPAWNED_SHARED;
    const bool final=s==FINAL || unspawned;
    bool reply=s!=BAD_METADATA && s!=EXPIRED_SAMPLE && !unspawned;
    ohc_observer_phase phase=s==PREARM?OHC_OBSERVE_PREARM:final?OHC_OBSERVE_FINAL:OHC_OBSERVE_RUNNING;
    ohc_native_child original=(s==PREARM || unspawned)?OHC_N_NOT_STARTED:OHC_N_CHILD_EXITED;
    ohc_native_fence fence=s==PREARM?OHC_N_FENCE_PREARM:final?OHC_N_FENCE_FINALIZED:OHC_N_FENCE_ARMED;
    /* Both processes must use the same original cleanup timestamp. */
    int64_t cleanup=final?ohc_lease_now():0;
    pid_t child=fork();assert(child>=0);
    if(!child) {
        close(pair[0]);ohc_observer_channel c={0};
        assert(ohc_observer_channel_adopt(&c,pair[1],&binding,guard));
        const ohc_target_recovery_transaction tx={.phase=s==BAD_METADATA?OHC_OBSERVE_FINAL:phase,
            .original=original,.fence=fence,.cleanup_at=cleanup};
        assert(ohc_target_recovery_serve(&c,ohc_lease_now()+3000,&tx)==reply);
        if(s==BAD_METADATA || unspawned)assert(!jobs[0] && !lists && !connects);
        if(s==ABSENT || s==ABSENT_WITH_LE_PROCESS || s==LAUNCHD_SOCKET || s==WRONG_STACK_JOB_PID || s==WRONG_STACK_JOB_PROGRAM ||
           s==INVALID_STATE || s==CONFLICT_SIM || s==CONFLICT_BT || s==DUP_STACK || s==PARTIAL_PIDS ||
           s==MISSING_PATH || s==PID_CHURN || s==WRONG_PROCESS_PATH || s==WRONG_PROCESS_PARENT)assert(!connects);
        if(s==WRONG_PEER_PID || s==WRONG_PEER_PATH || s==WRONG_PEER_UID || s==REUSED_PROCESS)
            assert(connects==1 && closes==1 && !sends && !reads);
        if(s==KERNEL_LISTENER_DENIED)assert(connects==1 && !closes && !sends);
        if(s==GOOD || s==SUFFIX_HELPER)assert(connects==1 && closes==1 && sends==1 && reads==1 &&
            peers==2 && jobs[OHC_T_JOB_STACK]==2 && lists==4);
        ohc_observer_channel_close(&c);_exit(0);
    }
    close(pair[1]);ohc_observer_channel c={0};ohc_recovery_source src={0};ohc_observer_reply r={0};
    assert(ohc_observer_channel_adopt(&c,pair[0],&binding,guard) && ohc_observer_channel_source(&c,&src));
    assert(src.collect(src.context,1,phase,ohc_lease_now()+500,&r)==reply);
    if(reply) {
        assert(r.sample.query==1 && r.sample.original==original && r.sample.fence==fence && r.cleanup_at==cleanup);
        bool off=s==GOOD || s==PREARM || s==FINAL || s==SUFFIX_HELPER || s==ALIAS_JOB || s==WRONG_DOMAIN || s==NOT_FOUND_WRONG_LABEL ||
            s==WRONG_EXIT || s==TRUNCATED_JOB || s==JOB_TIMEOUT || s==WRONG_DAEMON_JOB_PID;
        assert(r.sample.off==(off?OHC_N_OFF_OBSERVED:OHC_N_OFF_UNKNOWN));
        const bool jobs_absent=s==ABSENT || s==ABSENT_WITH_LE_PROCESS;
        assert(r.sample.apple_jobs==(jobs_absent?OHC_N_ABSENT:OHC_N_PRESENT));
        assert(r.sample.apple_btserver_le_job==(jobs_absent?OHC_N_ABSENT:
            (s>=ALIAS_JOB && s<=JOB_TIMEOUT)?OHC_N_UNKNOWN:OHC_N_PRESENT));
        assert(r.sample.apple_processes==(s==ABSENT?OHC_N_ABSENT:
            (s==ABSENT_WITH_LE_PROCESS || s==WRONG_DAEMON_JOB_PID || s==PARTIAL_PIDS || s==MISSING_PATH || s==PID_CHURN)?OHC_N_UNKNOWN:OHC_N_PRESENT));
        assert(r.sample.stack_job==(jobs_absent?OHC_N_ABSENT:
            (s==INVALID_STATE || s==WRONG_STACK_JOB_PROGRAM)?OHC_N_UNKNOWN:OHC_N_PRESENT));
        assert(r.sample.stack_process==(jobs_absent?OHC_N_ABSENT:
            (s==PARTIAL_PIDS || s==MISSING_PATH || s==PID_CHURN)?OHC_N_UNKNOWN:OHC_N_PRESENT));
        assert(r.sample.recovery_helpers==((s==CONFLICT_SIM || s==CONFLICT_BT)?OHC_N_PRESENT:
            (s==PARTIAL_PIDS || s==MISSING_PATH || s==PID_CHURN)?OHC_N_UNKNOWN:OHC_N_ABSENT));
    }
    ohc_observer_channel_close(&c);
    int status=-1;assert(waitpid(child,&status,0)==child && WIFEXITED(status) && !WEXITSTATUS(status));
}
static bool verify_private(int fd,uint32_t pid,int64_t end,void *context) {
    assert(fd>=0 && pid==20 && ohc_lease_now()<end && context==&binding);
#ifdef __APPLE__
    int enabled=0;socklen_t length=sizeof(enabled);
    assert(!getsockopt(fd,SOL_SOCKET,SO_NOSIGPIPE,&enabled,&length) && enabled==1);
#endif
    peers++;
    return private_mode!=3 && !(private_mode==10 && peers>1);
}
static bool verified_guard(int fd,void *context) {
    return fd==*(const int *)context;
}
static bool bound_transaction(void *context,int64_t end,ohc_target_recovery_transaction *out) {
    assert(ohc_lease_now()<end && !jobs[0] && !lists);
    *out=*(const ohc_target_recovery_transaction *)context;
    return true;
}
static void run_private(int which) {
    const bool final=which>=16 && which<=19;
    const bool journal_case=which>=21;
    const bool unprovisioned=which>=24;
    const bool accepted=which!=17 && which!=18 && which!=19 && which!=22 && which!=23 && which!=25 && which!=26;
    private_mode=final || which>=20?0:which;
    mode=which==20?MIXED_APPLE_JOBS:GOOD;
    const ohc_observer_phase phase=final?OHC_OBSERVE_FINAL:
        journal_case && which!=23 && which!=25?OHC_OBSERVE_PREARM:OHC_OBSERVE_RUNNING;
    const int64_t cleanup=final && which!=19?ohc_lease_now():0;
#ifdef __APPLE__
    char path[]="/private/tmp/ohc-private-facts-XXXXXX";
#else
    char path[]="/tmp/ohc-private-facts-XXXXXX";
#endif
    assert(mkdtemp(path));
    int directory=open(path,O_RDONLY|O_DIRECTORY|O_CLOEXEC);assert(directory>=0);
    struct stat st;assert(!fstat(directory,&st));
    ohc_recovery_journal journal;
    if(journal_case) {
        uint8_t record_guard[sizeof(guard)];
        memcpy(record_guard,guard,sizeof(record_guard));
        if(which==22 || which==26)record_guard[0]^=1;
        assert(ohc_recovery_journal_open(&journal,directory,&binding,record_guard)==OHC_R_FRESH);
    }
    ohc_private_stack_endpoint endpoint={0};
    if(private_mode)assert(ohc_private_stack_endpoint_open(&endpoint,directory,path));
    int pair[2];assert(!socketpair(AF_UNIX,SOCK_STREAM,0,pair));
    pid_t child=fork();assert(child>=0);
    if(!child) {
        close(pair[0]);if(endpoint.active)close(endpoint.listener);
        ohc_observer_channel channel={0};
        if(journal_case)ohc_recovery_journal_close(&journal); /* Writer remains open in parent. */
        if(final || journal_case)assert(ohc_observer_channel_adopt_verified_on_demand(&channel,pair[1],
            &binding,guard,verified_guard,&pair[1]));
        else assert(ohc_observer_channel_adopt_on_demand(&channel,pair[1],&binding,guard));
        ohc_target_recovery_transaction tx={.phase=phase,.cleanup_at=cleanup,
            .original=which==17?OHC_N_CHILD_RUNNING:which==18?OHC_N_CHILD_UNKNOWN:OHC_N_NOT_STARTED,
            .fence=final?OHC_N_FENCE_FINALIZED:OHC_N_FENCE_ARMED};
        ohc_target_private_stack stack={.directory=directory,.canonical_directory=path,
            .device=(uint64_t)st.st_dev,.inode=(uint64_t)st.st_ino+(which==7),
            .authenticated_program=which==15?"/protected/OpenHC-BTdaemon-candidate":OHC_T_STACK_PROGRAM,
            .verify_peer=verify_private,.context=&binding};
        assert(!ohc_target_recovery_serve(&channel,ohc_lease_now()+2000,&tx));
        if(unprovisioned)assert(ohc_target_recovery_serve_prearm_unprovisioned(&channel,ohc_lease_now()+2000,
            directory)==accepted);
        else if(journal_case)assert(ohc_target_recovery_serve_journal(&channel,ohc_lease_now()+2000,
            directory,0,&stack)==accepted);
        else if(final)assert(ohc_target_recovery_serve_bound(&channel,ohc_lease_now()+2000,
            bound_transaction,&tx,&stack)==accepted);
        else {
            assert(!ohc_target_recovery_serve_bound(&channel,ohc_lease_now()+2000,bound_transaction,&tx,&stack));
            assert(ohc_target_recovery_serve_on_demand(&channel,ohc_lease_now()+2000,&tx,&stack)==accepted);
        }
        if(!accepted)assert(!jobs[0] && !lists);
        assert(!connects); /* The shared /tmp/BTstack transport is never used. */
        bool queried=which==1 || which==2 || which==9 || which==10 || which==12 || which==13 || which==15;
        assert(sends==(unsigned)queried && reads==(unsigned)queried);
        ohc_observer_channel_close(&channel);_exit(0);
    }
    close(pair[1]);ohc_observer_channel channel={0};
    assert(ohc_observer_channel_adopt_on_demand(&channel,pair[0],&binding,guard));
    ohc_recovery_source source;assert(ohc_observer_channel_source(&channel,&source));
    ohc_observer_reply reply={0};
    assert(source.collect(source.context,1,phase,ohc_lease_now()+1000,&reply)==accepted);
    if(accepted) {
        if(journal_case)assert(reply.sample.original==OHC_N_NOT_STARTED &&
            reply.sample.fence==OHC_N_FENCE_PREARM && !reply.cleanup_at);
        if(final)assert(reply.sample.original==OHC_N_NOT_STARTED && reply.sample.fence==OHC_N_FENCE_FINALIZED &&
            reply.cleanup_at==cleanup && reply.sample.stack_process==OHC_N_ABSENT);
        assert(reply.apple_daemon_job==OHC_N_PRESENT &&
            reply.apple_tool_job==(which==20?OHC_N_ABSENT:OHC_N_PRESENT));
        assert(reply.sample.apple_jobs==(which==20?OHC_N_UNKNOWN:OHC_N_PRESENT));
        bool owned=which==1 || which==2 || which==12 || which==15;
        assert(reply.endpoint==(unprovisioned?OHC_OD_ENDPOINT_UNKNOWN:private_mode==0?OHC_OD_ENDPOINT_ABSENT:owned?OHC_OD_ENDPOINT_OWNED:OHC_OD_ENDPOINT_UNKNOWN));
        assert(reply.competing_session==(!unprovisioned && (private_mode==0 || owned)?OHC_N_ABSENT:OHC_N_UNKNOWN));
        assert(reply.sample.off==((which==1 || which==15)?OHC_N_OFF_OBSERVED:OHC_N_OFF_UNKNOWN));
        if(owned)assert(reply.session_device==(uint64_t)st.st_dev && reply.session_inode==(uint64_t)st.st_ino && reply.endpoint_inode);
        else assert(!reply.session_device && !reply.session_inode && !reply.endpoint_inode);
    }
    ohc_observer_channel_close(&channel);
    int status;assert(waitpid(child,&status,0)==child && WIFEXITED(status) && WEXITSTATUS(status)==0);
    if(endpoint.active)assert(ohc_private_stack_endpoint_close(&endpoint));
    if(journal_case) {
        ohc_recovery_journal_close(&journal);
        assert(!unlinkat(directory,"recovery.journal",0) && !unlinkat(directory,"recovery.lock",0));
    }
    close(directory);assert(!rmdir(path));private_mode=-1;
}
static void write_recovery_step(ohc_recovery_journal *j,ohc_native_state state,unsigned intent) {
    ohc_recovery_record r=j->last;
    r.sequence++;r.state=state;r.intent=intent;r.revoked=true;
    assert(ohc_recovery_journal_write(j,&r));
}
static void run_live_journal(unsigned fault) {
#ifdef __APPLE__
    char path[]="/private/tmp/ohc-live-recovery-XXXXXX";
#else
    char path[]="/tmp/ohc-live-recovery-XXXXXX";
#endif
    assert(mkdtemp(path));
    int directory=open(path,O_RDONLY|O_DIRECTORY|O_CLOEXEC);assert(directory>=0);
    struct stat st;assert(!fstat(directory,&st));
    ohc_recovery_journal journal;
    assert(ohc_recovery_journal_open(&journal,directory,&binding,guard)==OHC_R_FRESH);
    ohc_recovery_record pinned=journal.last;
    pinned.sequence++;pinned.absent_baseline_query=1;
    assert(ohc_recovery_journal_write(&journal,&pinned));
    for(int state=OHC_N_WAIT_EXIT;state<=OHC_N_VERIFY_OFF;state++)
        write_recovery_step(&journal,(ohc_native_state)state,0);
    int pair[2];assert(!socketpair(AF_UNIX,SOCK_STREAM,0,pair));
    pid_t child=fork();assert(child>=0);
    if(!child) {
        close(pair[0]);ohc_recovery_journal_close(&journal);
        private_mode=0; mode=GOOD;
        ohc_observer_channel channel={0};
        assert(ohc_observer_channel_adopt_verified_on_demand(&channel,pair[1],&binding,guard,verified_guard,&pair[1]));
        const ohc_target_private_stack stack={.directory=directory,.canonical_directory=path,
            .device=(uint64_t)st.st_dev,.inode=(uint64_t)st.st_ino,
            .authenticated_program=OHC_T_STACK_PROGRAM,.verify_peer=verify_private,.context=&binding};
        ohc_target_journal_observer state={0};
        if(fault!=1) {
            assert(ohc_target_recovery_serve_next(&state,&channel,ohc_lease_now()+2000,directory,&stack));
            assert(state.independently_clean_at>0 && !state.final_sent);
        }
        if(fault==2)mode=MIXED_APPLE_JOBS;
        assert(ohc_target_recovery_serve_next(&state,&channel,ohc_lease_now()+2000,directory,&stack)==(fault==0));
        assert(state.final_sent==(fault==0) && !state.independently_clean_at && !connects && !sends);
        ohc_observer_channel_close(&channel);_exit(0);
    }
    close(pair[1]);
    ohc_observer_channel channel={0};
    assert(ohc_observer_channel_adopt_on_demand(&channel,pair[0],&binding,guard));
    ohc_recovery_source source;assert(ohc_observer_channel_source(&channel,&source));
    ohc_observer_reply running={0},final={0};
    if(fault!=1)assert(source.collect(source.context,1,OHC_OBSERVE_RUNNING,ohc_lease_now()+1000,&running) && !running.cleanup_at);
    if(fault!=3) {
        write_recovery_step(&journal,OHC_N_VERIFY_OFF,OHC_N_FINALIZE+1);
        write_recovery_step(&journal,OHC_N_VERIFY_OFF,0);
    }
    write_recovery_step(&journal,OHC_N_VERIFY_FINAL,0);
    assert(source.collect(source.context,fault==1?1:2,OHC_OBSERVE_FINAL,ohc_lease_now()+1000,&final)==(fault==0));
    if(!fault)assert(final.cleanup_at==running.sampled_at && final.sampled_at>=final.cleanup_at &&
        final.sample.fence==OHC_N_FENCE_FINALIZED && final.endpoint==OHC_OD_ENDPOINT_ABSENT);
    ohc_observer_channel_close(&channel);
    int status;assert(waitpid(child,&status,0)==child && WIFEXITED(status) && !WEXITSTATUS(status));
    ohc_recovery_journal_close(&journal);
    assert(!unlinkat(directory,"recovery.journal",0) && !unlinkat(directory,"recovery.lock",0));
    close(directory);assert(!rmdir(path));
}
typedef enum { PREPARED_PRESENT, PREPARED_ABSENT, PREP_WRONG_LOCAL_BINDING, PREP_WRONG_PEER_BINDING,
    PREP_NO_BASELINE, PREP_NO_WITNESS, PREP_CHANGED_BASELINE, PREP_APPEND_FAILURE, PREP_EXISTING } preparation_case;

typedef struct { unsigned checks; preparation_case which; } preparation_namespace;
static bool preparation_namespace_clean(void *context) {
    preparation_namespace *p=context;
    if(++p->checks==3 && p->which==PREP_CHANGED_BASELINE)mode=ABSENT;
    return p->checks<=2 || p->which!=PREP_NO_WITNESS;
}
static bool no_probe(int fd,uint32_t pid,int64_t cutoff,void *context) {
    (void)fd;(void)pid;(void)cutoff;(void)context;
    assert(0);return false;
}
static void run_preparation(preparation_case which) {
#ifdef __APPLE__
    char recovery_path[]="/private/tmp/ohc-prep-recovery-XXXXXX",stack_path[]="/private/tmp/ohc-prep-stack-XXXXXX";
#else
    char recovery_path[]="/tmp/ohc-prep-recovery-XXXXXX",stack_path[]="/tmp/ohc-prep-stack-XXXXXX";
#endif
    assert(mkdtemp(recovery_path) && mkdtemp(stack_path));
    int root=open(recovery_path,O_RDONLY|O_DIRECTORY|O_CLOEXEC);
    int lock=ohc_recovery_start_lock(root),recovery=ohc_recovery_start_reserve(root,lock);
    int directory=open(stack_path,O_RDONLY|O_DIRECTORY|O_CLOEXEC);
    struct stat st;assert(root>=0 && lock>=0 && recovery>=0 && directory>=0 && !fstat(directory,&st));
    if(which==PREP_EXISTING) {
        ohc_recovery_journal prior;
        assert(ohc_recovery_journal_open(&prior,recovery,&binding,guard)==OHC_R_FRESH);
        ohc_recovery_journal_close(&prior);
    }
    ohc_native_binding wrong=binding;
    wrong.launch.connection++;
    const bool prepared=which==PREPARED_PRESENT || which==PREPARED_ABSENT;
    int pair[2],ready[2];
    assert(!socketpair(AF_UNIX,SOCK_STREAM,0,pair) && !pipe(ready));
    pid_t child=fork();assert(child>=0);
    if(!child) {
        close(pair[0]);close(ready[0]);close(root);close(lock);
        mode=which==PREP_NO_BASELINE?MIXED_APPLE_JOBS:which==PREPARED_ABSENT?ABSENT:GOOD;
        private_mode=0;
        memset(jobs,0,sizeof(jobs));connects=sends=reads=0;
        ohc_observer_channel observer={0};
        assert(ohc_observer_channel_adopt_verified_on_demand(&observer,pair[1],
            which==PREP_WRONG_PEER_BINDING?&wrong:&binding,guard,verified_guard,&pair[1]));
        assert(write(ready[1],"R",1)==1);
        close(ready[1]);
        preparation_namespace ns={.which=which};
        const ohc_target_private_stack stack={.directory=directory,.canonical_directory=stack_path,
            .device=(uint64_t)st.st_dev,.inode=(uint64_t)st.st_ino,.authenticated_program=OHC_T_STACK_PROGRAM,
            .verify_peer=no_probe,.context=&ns,.namespace_clean=preparation_namespace_clean};
        assert(ohc_target_recovery_serve_preparation(&observer,ohc_lease_now()+4000,recovery,&stack)==prepared);
        const unsigned samples=prepared || which==PREP_CHANGED_BASELINE?2:which==PREP_NO_BASELINE || which==PREP_NO_WITNESS ||
            which==PREP_APPEND_FAILURE?1:0;
        for(unsigned job=0;job<OHC_T_JOB_COUNT;job++)assert(jobs[job]==samples);
        assert(ns.checks==(prepared?4:which==PREP_NO_WITNESS || which==PREP_CHANGED_BASELINE?3:which==PREP_APPEND_FAILURE?2:
            which==PREP_NO_BASELINE?1:0));
        assert(!connects && !sends && !reads);
        ohc_observer_channel_close(&observer);_exit(0);
    }
    close(pair[1]);
    ohc_observer_channel channel={0};
    assert(ohc_observer_channel_adopt_verified_on_demand(&channel,pair[0],&binding,guard,verified_guard,&pair[0]));
    /* Wrong local pins can end preparation without sending any request. */
    close(ready[1]);
    char adopted;
    assert(read(ready[0],&adopted,1)==1 && adopted=='R');
    close(ready[0]);
    struct rlimit original;
    void (*old_handler)(int)=SIG_DFL;
    if(which==PREP_APPEND_FAILURE) {
        assert(!getrlimit(RLIMIT_FSIZE,&original));
        struct rlimit limit=original;limit.rlim_cur=OHC_RECOVERY_RECORD_SIZE;
        old_handler=signal(SIGXFSZ,SIG_IGN);assert(old_handler!=SIG_ERR && !setrlimit(RLIMIT_FSIZE,&limit));
    }
    assert(ohc_recovery_prepare_current(recovery,which==PREP_WRONG_LOCAL_BINDING?&wrong:&binding,
        guard,&channel)==prepared);
    if(which==PREP_APPEND_FAILURE) {
        assert(channel.active && channel.last_query==1); /* No witness query on failed write. */
        assert(!setrlimit(RLIMIT_FSIZE,&original) && signal(SIGXFSZ,old_handler)!=SIG_ERR);
    }
    if(prepared) {
        assert(channel.active && channel.last_query==2);
        assert(!ohc_recovery_prepare_current(recovery,&binding,guard,&channel));
    }
    ohc_observer_channel_close(&channel);
    int status;assert(waitpid(child,&status,0)==child && WIFEXITED(status) && !WEXITSTATUS(status));
    ohc_recovery_record record;
    if(which==PREP_WRONG_LOCAL_BINDING) {
        assert(fstatat(recovery,"recovery.journal",&st,0)<0 && errno==ENOENT);
        assert(fstatat(recovery,"recovery.lock",&st,0)<0 && errno==ENOENT);
    } else {
        const bool baseline_written=prepared || which==PREP_NO_WITNESS || which==PREP_CHANGED_BASELINE;
        assert(ohc_recovery_journal_inspect(recovery,&record)==OHC_R_OUTSTANDING);
        assert(ohc_recovery_start_reserve(root,lock)<0);
        assert(record.sequence==(baseline_written?2u:1u) && record.absent_baseline_query==(baseline_written?1u:0u));
        assert(record.apple_baseline_absent==(which==PREPARED_ABSENT));
        assert(record.state==OHC_N_NEW && !record.intent && !record.revoked && record.child==OHC_R_NOT_STARTED &&
            record.stack_child==OHC_R_NOT_STARTED && !record.stack_session_inode && !record.stack_endpoint_inode);
        assert(ohc_native_bindings_equal(&record.binding,&binding) && !memcmp(record.guard_incarnation,guard,16));
        assert(!unlinkat(recovery,"recovery.journal",0) && !unlinkat(recovery,"recovery.lock",0));
    }
    assert(ohc_recovery_start_discard_empty(root,lock,recovery));
    close(recovery);close(directory);close(lock);
    assert(!unlinkat(root,"start.lock",0));close(root);
    assert(!rmdir(recovery_path) && !rmdir(stack_path));
}

static void run_bluetooth_baseline(void) {
    static const struct {
        scenario mode;
        int private_mode;
        ohc_native_presence expected;
    } cases[]={
        {GOOD,0,OHC_N_PRESENT}, {ABSENT,0,OHC_N_ABSENT},
        {GOOD,1,OHC_N_UNKNOWN}, {GOOD,4,OHC_N_UNKNOWN},
        {BASELINE_DAEMON_CHANGED,0,OHC_N_UNKNOWN}, {CONFLICT_BT,0,OHC_N_UNKNOWN},
        {PID_CHURN,0,OHC_N_UNKNOWN}, {WRONG_DAEMON_JOB_PID,0,OHC_N_UNKNOWN},
        {ABSENT_WITH_LE_PROCESS,0,OHC_N_UNKNOWN}, {JOB_TIMEOUT,0,OHC_N_UNKNOWN},
        {LEGACY_RECOVERY_PRESENT,0,OHC_N_UNKNOWN}, {LEGACY_RECOVERY_UNKNOWN,0,OHC_N_UNKNOWN},
    };
    for(size_t i=0;i<sizeof(cases)/sizeof(cases[0]);i++) {
        mode=cases[i].mode;private_mode=cases[i].private_mode;
        memset(jobs,0,sizeof(jobs));lists=0;connects=sends=reads=0;
        assert(ohc_target_bluetooth_baseline(ohc_lease_now()+1500)==cases[i].expected);
        assert(!connects && !sends && !reads);
    }
    assert(ohc_target_bluetooth_baseline(ohc_lease_now())==OHC_N_UNKNOWN);
    private_mode=-1;
    puts("SCAN_TARGET_BLUETOOTH_BASELINE_OK=11;STABLE_JOBS_AND_INVENTORY;OS_FIXTURE_ONLY;NO_RADIO");
}

static bool service_namespace(void *context) {return context!=NULL;}
static void recovery_intent(ohc_recovery_journal *j,ohc_native_effect effect) {
    ohc_recovery_record next=j->last;
    next.intent=(unsigned)effect+1;next.sequence++;
    assert(ohc_recovery_journal_write(j,&next));
}
static void service_driver(int directory,int fd,const ohc_native_binding *pins,const struct stat *stack,unsigned fault) {
    ohc_observer_channel channel={0};ohc_recovery_source source;ohc_recovery_journal j;
    assert(ohc_observer_channel_adopt_verified_on_demand(&channel,fd,pins,guard,verified_guard,&fd));
    assert(ohc_observer_recovery_request(&channel,OHC_RECOVERY_READY,ohc_lease_now()+1000));
    assert(ohc_observer_channel_source(&channel,&source));
    assert(ohc_recovery_journal_open(&j,directory,pins,guard)==OHC_R_FRESH);
    ohc_observer_reply reply;
    assert(source.collect(source.context,1,OHC_OBSERVE_PREARM,ohc_lease_now()+1000,&reply));
    ohc_recovery_record next=j.last;
    next.absent_baseline_query=1;next.sequence++;
    assert(ohc_recovery_journal_write(&j,&next));
    if(fault==2) {
        assert(!ohc_observer_recovery_request(&channel,OHC_RECOVERY_ARM,ohc_lease_now()+1000));
        _exit(92);
    }
    recovery_intent(&j,OHC_N_ARM);
    assert(ohc_observer_recovery_request(&channel,OHC_RECOVERY_ARM,ohc_lease_now()+2000));
    next=j.last;next.intent=0;next.sequence++;
    assert(ohc_recovery_journal_write(&j,&next));
    next.state=OHC_N_RELEASE_APPLE;next.sequence++;
    assert(ohc_recovery_journal_write(&j,&next));
    assert(source.collect(source.context,2,OHC_OBSERVE_RUNNING,ohc_lease_now()+1000,&reply));
    recovery_intent(&j,OHC_N_UNLOAD_DAEMON);
    assert(ohc_observer_recovery_request(&channel,OHC_RECOVERY_UNLOAD_DAEMON,ohc_lease_now()+12000));
    next=j.last;next.intent=0;next.sequence++;
    assert(ohc_recovery_journal_write(&j,&next));
    recovery_intent(&j,OHC_N_UNLOAD_TOOL);
    assert(ohc_observer_recovery_request(&channel,OHC_RECOVERY_UNLOAD_TOOL,ohc_lease_now()+12000));
    if(fault==1) {
        /* Die after the effect but before its completion record. */
        raise(SIGKILL);
        _exit(91);
    }
    next=j.last;next.intent=0;next.sequence++;
    assert(ohc_recovery_journal_write(&j,&next));
    if(fault==3 || fault==4) {
        next.state=OHC_N_RELEASE_STACK;next.sequence++;
        assert(ohc_recovery_journal_write(&j,&next));
        recovery_intent(&j,OHC_N_LOAD_STACK);
        next=j.last;next.stack_child=OHC_R_SPAWN_INTENT;next.sequence++;
        next.stack_transport_blocked=fault==4;
        next.stack_session_device=(uint64_t)stack->st_dev;next.stack_session_inode=(uint64_t)stack->st_ino;
        assert(ohc_recovery_journal_write(&j,&next));
        next.stack_child=OHC_R_RUNNING;next.sequence++;
        assert(ohc_recovery_journal_write(&j,&next));
        _exit(90+(int)fault);
    }
    write_recovery_step(&j,OHC_N_WAIT_EXIT,0);
    write_recovery_step(&j,OHC_N_RESTORE_STACK_ABSENT,0);
    write_recovery_step(&j,OHC_N_RESTORE_STACK_ABSENT,OHC_N_LOAD_TOOL+1);
    assert(ohc_observer_recovery_request(&channel,OHC_RECOVERY_LOAD_TOOL,ohc_lease_now()+12000));
    write_recovery_step(&j,OHC_N_RESTORE_STACK_ABSENT,0);
    write_recovery_step(&j,OHC_N_RESTORE_STACK_ABSENT,OHC_N_LOAD_DAEMON+1);
    assert(ohc_observer_recovery_request(&channel,OHC_RECOVERY_LOAD_DAEMON,ohc_lease_now()+12000));
    write_recovery_step(&j,OHC_N_RESTORE_STACK_ABSENT,0);
    for(int phase=OHC_N_RESTORE_APPLE;phase<=OHC_N_VERIFY_OFF;phase++)
        write_recovery_step(&j,(ohc_native_state)phase,0);
    assert(source.collect(source.context,3,OHC_OBSERVE_RUNNING,ohc_lease_now()+1000,&reply));
    const int64_t independent_sample=reply.sampled_at;
    write_recovery_step(&j,OHC_N_VERIFY_OFF,OHC_N_FINALIZE+1);
    assert(ohc_observer_recovery_request(&channel,OHC_RECOVERY_FINALIZE,ohc_lease_now()+1000));
    write_recovery_step(&j,OHC_N_VERIFY_OFF,0);
    write_recovery_step(&j,OHC_N_VERIFY_FINAL,0);
    assert(source.collect(source.context,4,OHC_OBSERVE_FINAL,ohc_lease_now()+1000,&reply));
    assert(reply.sample.fence==OHC_N_FENCE_FINALIZED && reply.cleanup_at==independent_sample);
    write_recovery_step(&j,OHC_N_RESTORED,0);
    ohc_recovery_journal_close(&j);
    ohc_observer_channel_close(&channel);
    _exit(0);
}
static void run_service(unsigned fault) {
#ifdef __APPLE__
    char journal_path[]="/private/tmp/ohc-recovery-service-XXXXXX";
    char stack_path[]="/private/tmp/ohc-service-stack-XXXXXX";
#else
    char journal_path[]="/tmp/ohc-recovery-service-XXXXXX";
    char stack_path[]="/tmp/ohc-service-stack-XXXXXX";
#endif
    assert(mkdtemp(journal_path) && mkdtemp(stack_path));
    int directory=open(journal_path,O_RDONLY|O_DIRECTORY|O_CLOEXEC);
    int stack_fd=open(stack_path,O_RDONLY|O_DIRECTORY|O_CLOEXEC);
    struct stat st;assert(directory>=0 && stack_fd>=0 && !fstat(stack_fd,&st));
    int pair[2];assert(!socketpair(AF_UNIX,SOCK_STREAM,0,pair));
    ohc_native_binding pins=binding;
    pins.launch.deadline=pins.video.deadline=ohc_lease_now()+25000;
    pid_t driver=fork();assert(driver>=0);
    if(!driver) {
        close(pair[1]);close(stack_fd);
        pins.launch.guard_token[5]=(uint32_t)getpid();
        service_driver(directory,pair[0],&pins,&st,fault);
    }
    close(pair[0]);pins.launch.guard_token[5]=(uint32_t)driver;
    pid_t service=fork();assert(service>=0);
    if(!service) {
        service_test=true;mode=GOOD;private_mode=0;
        ohc_observer_channel channel={0};
        assert(ohc_observer_channel_adopt_verified_on_demand(&channel,pair[1],&pins,guard,verified_guard,&pair[1]));
        const ohc_target_private_stack stack={.directory=stack_fd,.canonical_directory=stack_path,
            .device=(uint64_t)st.st_dev,.inode=(uint64_t)st.st_ino,.authenticated_program=OHC_T_STACK_PROGRAM,
            .verify_peer=no_probe,.context=&pins,.namespace_clean=service_namespace};
        assert(ohc_target_recovery_service(&channel,directory,&stack,OHC_N_PRESENT,(uint32_t)driver)==(fault<2 || fault==4));
        assert(daemon_off==(fault==3) && tool_off==(fault==3));
        assert(effects==(fault==3?2u:fault==2?0u:4u));
        ohc_observer_channel_close(&channel);_exit(0);
    }
    close(pair[1]);
    int status;
    assert(waitpid(driver,&status,0)==driver);
    if(fault==1)assert(WIFSIGNALED(status) && WTERMSIG(status)==SIGKILL);
    else assert(WIFEXITED(status) && WEXITSTATUS(status)==(fault?90+(int)fault:0));
    assert(waitpid(service,&status,0)==service && WIFEXITED(status) && WEXITSTATUS(status)==0);
    ohc_recovery_record r;
    assert(ohc_recovery_journal_inspect(directory,&r)==(fault?OHC_R_OUTSTANDING:OHC_R_FINALIZED));
    if(fault==1)assert(r.intent==OHC_N_UNLOAD_TOOL+1);
    if(fault==3 || fault==4)assert(r.intent==OHC_N_LOAD_STACK+1 && r.stack_transport_blocked==(fault==4));
    assert(!unlinkat(directory,"recovery.journal",0) && !unlinkat(directory,"recovery.lock",0));
    close(directory);close(stack_fd);assert(!rmdir(journal_path) && !rmdir(stack_path));
}
int main(void) {
    binding.launch.generation=binding.video.generation=1;
    binding.launch.connection=2;binding.launch.policy_epoch=3;
    memset(binding.launch.instance,1,16);memcpy(binding.video.instance,binding.launch.instance,16);
    memset(binding.launch.caller_token,2,32);memset(binding.launch.guard_token,3,32);
    memset(binding.video.peer,4,32);memset(binding.video.profile,5,32);
    for(scenario s=GOOD;s<=BAD_METADATA;s++) {
        binding.launch.deadline=binding.video.deadline=ohc_lease_now()+2000;
        run(s);
    }
    printf("SCAN_TARGET_RECOVERY_FACTS_OK=%d;OS_FIXTURE_ONLY;NO_RADIO\n",BAD_METADATA+1);
    mode=GOOD;
    for(int which=0;which<27;which++) {
        binding.launch.deadline=binding.video.deadline=ohc_lease_now()+2000;
        run_private(which);
    }
    puts("SCAN_TARGET_PRIVATE_STACK_FACTS_OK=27;UNPROVISIONED_PREARM_CLOSED;JOURNAL_PREARM_AND_PHASE_DENIAL;SEPARATE_APPLE_JOBS;FINAL_UNSPAWNED;REAL_OHCO04_SOCKET;OS_FIXTURE_ONLY;NO_RADIO");
    for(unsigned fault=0;fault<4;fault++) {
        binding.launch.deadline=binding.video.deadline=ohc_lease_now()+4000;
        run_live_journal(fault);
    }
    puts("SCAN_TARGET_LIVE_FINAL_OK=4;INDEPENDENT_CLEANUP_TIMESTAMP;RESTART_MIXED_BASELINE_SKIPPED_INTENT_DENIED;NO_RADIO");
    for(preparation_case which=PREPARED_PRESENT;which<=PREP_EXISTING;which++) {
        binding.launch.deadline=binding.video.deadline=ohc_lease_now()+4000;
        run_preparation(which);
    }
    puts("SCAN_CURRENT_SESSION_PREPARATION_OK=9;TWO_PREARM_TURNS;NO_FENCE_OR_RADIO_EFFECT");
    run_bluetooth_baseline();
    for(unsigned fault=0;fault<5;fault++)run_service(fault);
    puts("P1_RECOVERY_SERVICE_OK;REAL_UNIX_AND_GUARD_EXIT;ARM_FINALIZE_AND_TAKEOVER;DURABLE_PREGRANT_TAKEOVER;UNWITNESSED_PRIVATE_OFF_DENIED;INERT_APPLE_OS");
    return 0;
}
