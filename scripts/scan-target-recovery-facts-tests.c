#define _DARWIN_C_SOURCE 1
#define _DEFAULT_SOURCE 1
#define _POSIX_C_SOURCE 200809L
#include "../theos/scan-owner/ScanTargetRecoveryFacts.h"
#include "../theos/scan-owner/ScanTargetRecoveryFactsOS.h"
#include "../theos/scan-owner/ScanLeaseChannel.h"
#include "../theos/scan-owner/ScanRecoveryJournal.h"
#include "../theos/scan-owner/ScanRecoveryPreparation.h"
#include <errno.h>
#include <signal.h>
#include <stdatomic.h>
#include <sys/mman.h>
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
    PID_CHURN, LAUNCHD_SOCKET, KERNEL_LISTENER_DENIED, DIFFERENT_STACK_AFTER, PREARM, FINAL, FINAL_UNSPAWNED_SHARED, ABSENT_WITH_LE_PROCESS, BAD_METADATA, BASELINE_PID_CHURN_ONCE, BASELINE_DAEMON_CHANGED, MIXED_APPLE_JOBS,
    LEGACY_RECOVERY_PRESENT, LEGACY_RECOVERY_UNKNOWN
} scenario;
static scenario mode;
static int private_mode=-1;
static bool service_test, daemon_off, tool_off;
static unsigned effects;

enum {
    FIRST_WITH_ROOM=5, FIRST_OLD_EXACT_RESERVE, FIRST_OLD_SHORT_RESERVE,
    FIRST_SHARED_SKEW, FIRST_EXACT_RESERVE, FIRST_SHORT_RESERVE,
    FIRST_LEASE_CAP, FIRST_LATE_ACK, FIRST_LOST_ACK, FIRST_UNREAPED, SERVICE_CASES, ARM_PID_CHURN, ARM_LOST_ACK,
};
static _Atomic(int64_t) *fixture_time;
static unsigned timing_case, release_jobs, release_lists;
static bool timing_release;
static int64_t delay_ack_to;
static int timing_socket;
static unsigned arm_fault;
static unsigned arm_peer_checks;
static bool arm_ack_lost;

/* Only ScanLeaseChannel's fixture object uses this clock. Both sides of
 * the Unix socket share it, so scheduler latency cannot move a boundary. */
int ohc_fixture_clock_gettime(clockid_t id,struct timespec *out) {
    if(!fixture_time)return clock_gettime(id,out);
    assert(id==CLOCK_MONOTONIC);
    const int64_t ms=atomic_load(fixture_time);
    *out=(struct timespec){.tv_sec=(time_t)(ms/1000),.tv_nsec=(long)(ms%1000)*1000000};
    return 0;
}
static void advance_fixture_time(int64_t ms) {
    assert(fixture_time);
    (void)atomic_fetch_add(fixture_time,ms);
}
bool ohc_native_fixed_recovery_available(void) {return service_test;}
bool ohc_native_fixed_recovery_command(ohc_native_effect effect,int64_t end,bool *settled) {
    *settled=true;
    assert(service_test && ohc_lease_now()<end);
    switch(effect) {
        case OHC_N_UNLOAD_DAEMON:assert(!daemon_off && !tool_off);daemon_off=true;break;
        case OHC_N_UNLOAD_TOOL:assert(daemon_off && !tool_off);tool_off=true;break;
        case OHC_N_LOAD_TOOL:assert(daemon_off && tool_off);tool_off=false;break;
        case OHC_N_LOAD_DAEMON:assert(daemon_off && !tool_off);daemon_off=false;break;
        default:assert(0);
    }
    effects++;
    if(effect==OHC_N_UNLOAD_DAEMON && timing_release) {
        /* Mirror the real fixed command's minimum admission budget. */
        assert(end-ohc_lease_now()>=OHC_RECOVERY_COMMAND_MS+OHC_RECOVERY_REAP_MS);
        timing_release=false;
        if(timing_case==FIRST_SHARED_SKEW)advance_fixture_time(7000);
        if(timing_case==FIRST_LATE_ACK)delay_ack_to=end+OHC_RECOVERY_ACK_MS;
        if(timing_case==FIRST_UNREAPED) {
            *settled=false;
            return false;
        }
        if(timing_case==FIRST_LOST_ACK)assert(!shutdown(timing_socket,SHUT_WR));
    }
    return true;
}
static unsigned connects,sends,reads,closes,peers,lists,processes,jobs[OHC_T_JOB_COUNT];
static const char *const labels[]={"com.apple.bluetoothd","com.apple.BlueTool","com.apple.BTServer.le","ch.ringwald.BTstack",
    "io.github.gcbond.openhc.stage0-power-recovery"};
static const char *const paths[]={"/usr/sbin/bluetoothd","/usr/sbin/BlueTool","/usr/sbin/BTLEServer",OHC_T_STACK_PROGRAM};

bool ohc_t_os_job(unsigned which,int64_t end,ohc_t_job_output *out) {
    assert(which<OHC_T_JOB_COUNT && ohc_lease_now()<end);
    jobs[which]++;
    if(timing_release) {
        advance_fixture_time(100);
        if(++release_jobs==12 && (timing_case==FIRST_SHORT_RESERVE || timing_case==FIRST_LEASE_CAP))
            timing_release=false;
    }
    assert(ohc_lease_now()<end);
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
    if(timing_release) {
        /* Twelve job queries cost 1200 ms. Spread the remaining
         * precheck delay over the four inventory enumerations. */
        int total=2000;
        switch(timing_case) {
            case FIRST_WITH_ROOM:total=1999;break;
            case FIRST_OLD_SHORT_RESERVE:total=2001;break;
            case FIRST_EXACT_RESERVE:total=5000;break;
            case FIRST_SHORT_RESERVE:total=5001;break;
        }
        const int budget=total-1200;
        advance_fixture_time(budget/4+(++release_lists==4?budget%4:0));
    }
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
       mode==MISSING_PATH || (mode==PID_CHURN && lists%2==0) ||
       (mode==BASELINE_PID_CHURN_ONCE && lists==2))pids[(*n)++]=40;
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
static unsigned namespace_checks,namespace_deny_at;
static bool live_namespace(void *context) {
    assert(context==&binding);
    return ++namespace_checks!=namespace_deny_at;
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
    const bool namespace_fault=fault==4 || fault==5;
    const bool churn=fault==6 || fault==7;
    const int last_state=namespace_fault || churn?OHC_N_RESTORE_APPLE:OHC_N_VERIFY_OFF;
    for(int state=OHC_N_WAIT_EXIT;state<=last_state;state++)
        write_recovery_step(&journal,(ohc_native_state)state,0);
    int pair[2];assert(!socketpair(AF_UNIX,SOCK_STREAM,0,pair));
    pid_t child=fork();assert(child>=0);
    if(!child) {
        close(pair[0]);ohc_recovery_journal_close(&journal);
        private_mode=0; mode=fault==6?BASELINE_PID_CHURN_ONCE:fault==7?PID_CHURN:GOOD;
        lists=0;
        namespace_checks=0;
        namespace_deny_at=namespace_fault?fault-3:0;
        ohc_observer_channel channel={0};
        assert(ohc_observer_channel_adopt_verified_on_demand(&channel,pair[1],&binding,guard,verified_guard,&pair[1]));
        const ohc_target_private_stack stack={.directory=directory,.canonical_directory=path,
            .device=(uint64_t)st.st_dev,.inode=(uint64_t)st.st_ino,
            .authenticated_program=OHC_T_STACK_PROGRAM,.verify_peer=verify_private,.context=&binding,
            .namespace_clean=live_namespace};
        ohc_target_journal_observer state={0};
        if(namespace_fault) {
            assert(!ohc_target_recovery_serve_next(&state,&channel,ohc_lease_now()+2000,directory,&stack));
            assert(state.failed && !state.last_query && !state.independently_clean_at && !state.final_sent);
            assert(namespace_checks==namespace_deny_at && (lists!=0)==(fault==5) && !connects && !sends);
            _exit(0);
        }
        if(churn) {
            assert(ohc_target_recovery_serve_next(&state,&channel,ohc_lease_now()+2000,directory,&stack));
            assert(lists==4 && namespace_checks==2 && !state.independently_clean_at && !connects && !sends);
            ohc_observer_channel_close(&channel);_exit(0);
        }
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
    if(namespace_fault) {
        assert(!source.collect(source.context,1,OHC_OBSERVE_RUNNING,ohc_lease_now()+1000,&running));
        assert(!channel.active && journal.last.state==OHC_N_RESTORE_APPLE && !journal.last.intent);
        printf("OBSERVER_RESTORE_NAMESPACE_REJECT=%s\n",fault==4?"before":"after");
    } else if(churn) {
        assert(source.collect(source.context,1,OHC_OBSERVE_RUNNING,ohc_lease_now()+1000,&running));
        assert((running.competing_session==OHC_N_ABSENT)==(fault==6));
        assert(!running.cleanup_at && journal.last.state==OHC_N_RESTORE_APPLE);
    } else {
        if(fault!=1)assert(source.collect(source.context,1,OHC_OBSERVE_RUNNING,ohc_lease_now()+1000,&running) && !running.cleanup_at);
        if(fault!=3) {
            write_recovery_step(&journal,OHC_N_VERIFY_OFF,OHC_N_FINALIZE+1);
            write_recovery_step(&journal,OHC_N_VERIFY_OFF,0);
        }
        write_recovery_step(&journal,OHC_N_VERIFY_FINAL,0);
        assert(source.collect(source.context,fault==1?1:2,OHC_OBSERVE_FINAL,ohc_lease_now()+1000,&final)==(fault==0));
        if(!fault)assert(final.cleanup_at==running.sampled_at && final.sampled_at>=final.cleanup_at &&
            final.sample.fence==OHC_N_FENCE_FINALIZED && final.endpoint==OHC_OD_ENDPOINT_ABSENT);
    }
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
        {PID_CHURN,0,OHC_N_UNKNOWN}, {BASELINE_PID_CHURN_ONCE,0,OHC_N_PRESENT},
        {WRONG_DAEMON_JOB_PID,0,OHC_N_UNKNOWN},
        {ABSENT_WITH_LE_PROCESS,0,OHC_N_UNKNOWN}, {JOB_TIMEOUT,0,OHC_N_UNKNOWN},
        {LEGACY_RECOVERY_PRESENT,0,OHC_N_UNKNOWN}, {LEGACY_RECOVERY_UNKNOWN,0,OHC_N_UNKNOWN},
    };
    for(size_t i=0;i<sizeof(cases)/sizeof(cases[0]);i++) {
        mode=cases[i].mode;private_mode=cases[i].private_mode;
        memset(jobs,0,sizeof(jobs));lists=0;connects=sends=reads=0;
        assert(ohc_target_bluetooth_baseline(ohc_lease_now()+1500)==cases[i].expected);
        assert(!connects && !sends && !reads);
        if(mode==BASELINE_PID_CHURN_ONCE)assert(lists==4 && jobs[OHC_T_JOB_DAEMON]==3);
        if(mode==PID_CHURN)assert(lists==6);
    }
    assert(ohc_target_bluetooth_baseline(ohc_lease_now())==OHC_N_UNKNOWN);
    private_mode=-1;
    puts("SCAN_TARGET_BLUETOOTH_BASELINE_OK=13;STABLE_JOBS_AND_INVENTORY;OS_FIXTURE_ONLY;NO_RADIO");
}

static bool service_namespace(void *context) {return context!=NULL;}
typedef struct {int socket, directory; const ohc_native_binding *pins;} service_peer;
static bool verified_service_peer(int fd,void *context) {
    const service_peer *peer=context;
    if(delay_ack_to) {
        atomic_store(fixture_time,delay_ack_to);
        delay_ack_to=0;
    }
    if(arm_fault && !arm_ack_lost) {
        ohc_recovery_record record;
        if(ohc_recovery_journal_read_bound(peer->directory,peer->pins,guard,&record) &&
           record.state==OHC_N_NEW && record.intent==OHC_N_ARM+1) {
            if(arm_fault==ARM_PID_CHURN)mode=PID_CHURN;
            if(++arm_peer_checks==4 && arm_fault==ARM_LOST_ACK) {
                assert(!shutdown(fd,SHUT_WR));
                arm_ack_lost=true;
            }
        }
    }
    if(timing_case && !timing_release && !effects && !release_lists) {
        ohc_recovery_record record;
        if(ohc_recovery_journal_read_bound(peer->directory,peer->pins,guard,&record) &&
           record.intent==OHC_N_UNLOAD_DAEMON+1) {
            if(timing_case==FIRST_SHARED_SKEW)advance_fixture_time(3000);
            timing_release=true;
        }
    }
    return fd==peer->socket;
}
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
    const bool armed=ohc_observer_recovery_request(&channel,OHC_RECOVERY_ARM,ohc_lease_now()+2000);
    if(fault==ARM_PID_CHURN || fault==ARM_LOST_ACK) {
        assert(!armed && !channel.active);
        next=j.last;next.state=OHC_N_UNRESOLVED;next.sequence++;
        assert(ohc_recovery_journal_write(&j,&next));
        ohc_recovery_journal_close(&j);
        _exit(90+(int)fault);
    }
    assert(armed);
    next=j.last;next.intent=0;next.sequence++;
    assert(ohc_recovery_journal_write(&j,&next));
    next.state=OHC_N_RELEASE_APPLE;next.sequence++;
    assert(ohc_recovery_journal_write(&j,&next));
    assert(source.collect(source.context,2,OHC_OBSERVE_RUNNING,ohc_lease_now()+1000,&reply));
    recovery_intent(&j,OHC_N_UNLOAD_DAEMON);
    const int64_t caller_end=ohc_observer_recovery_deadline(&channel,OHC_RECOVERY_UNLOAD_DAEMON);
    const bool acknowledged=ohc_observer_recovery_request(&channel,OHC_RECOVERY_UNLOAD_DAEMON,caller_end);
    if(fault>=FIRST_SHORT_RESERVE) {
        assert(!acknowledged && !channel.active);
        if(fault==FIRST_LATE_ACK)assert(ohc_lease_now()==caller_end);
        _exit(90+(int)fault);
    }
    assert(acknowledged);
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
    if(fault>=FIRST_WITH_ROOM && fault<SERVICE_CASES) {
        void *shared=mmap(NULL,sizeof(*fixture_time),PROT_READ|PROT_WRITE,MAP_SHARED|MAP_ANON,-1,0);
        assert(shared!=MAP_FAILED);
        const int64_t now=ohc_lease_now();
        fixture_time=shared;
        atomic_init(fixture_time,now);
        assert(atomic_is_lock_free(fixture_time));
    }
    ohc_native_binding pins=binding;
    /* Set the short lease before either peer starts. Jumping the shared
     * clock after the RUNNING reply arrives can expire the Observer's
     * still-returning send instead of testing the release command budget. */
    pins.launch.deadline=pins.video.deadline=ohc_lease_now()+(fault==FIRST_LEASE_CAP?11999:25000);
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
        timing_case=fault>=FIRST_WITH_ROOM && fault<SERVICE_CASES?fault:0;
        arm_fault=fault>=ARM_PID_CHURN?fault:0;
        timing_socket=pair[1];
        service_peer peer={.socket=pair[1],.directory=directory,.pins=&pins};
        assert(ohc_observer_channel_adopt_verified_on_demand(&channel,pair[1],&pins,guard,verified_service_peer,&peer));
        const ohc_target_private_stack stack={.directory=stack_fd,.canonical_directory=stack_path,
            .device=(uint64_t)st.st_dev,.inode=(uint64_t)st.st_ino,.authenticated_program=OHC_T_STACK_PROGRAM,
            .verify_peer=no_probe,.context=&pins,.namespace_clean=service_namespace};
        const bool restored=ohc_target_recovery_service(&channel,directory,&stack,OHC_N_PRESENT,(uint32_t)driver);
        assert(restored==(fault!=2 && fault!=3 && fault!=FIRST_UNREAPED && fault!=ARM_PID_CHURN));
        if(arm_fault)assert(arm_peer_checks && arm_ack_lost==(fault==ARM_LOST_ACK) && !connects && !sends && !reads);
        assert(daemon_off==(fault==3 || fault==FIRST_UNREAPED) && tool_off==(fault==3));
        unsigned expected=4;
        if(fault==2 || fault==FIRST_SHORT_RESERVE || fault==FIRST_LEASE_CAP || arm_fault)expected=0;
        if(fault==3 || fault==FIRST_LATE_ACK || fault==FIRST_LOST_ACK)expected=2;
        if(fault==FIRST_UNREAPED)expected=1;
        assert(effects==expected);
        if(timing_case && (release_jobs!=12 || release_lists!=4)) {
            fprintf(stderr,"First release fixture case=%u jobs=%u lists=%u\n",fault,release_jobs,release_lists);
            assert(release_jobs==12 && release_lists==4);
        }
        ohc_observer_channel_close(&channel);_exit(0);
    }
    close(pair[1]);
    int status;
    assert(waitpid(driver,&status,0)==driver);
    if(fault==1)assert(WIFSIGNALED(status) && WTERMSIG(status)==SIGKILL);
    else assert(WIFEXITED(status) && WEXITSTATUS(status)==((fault && fault<FIRST_WITH_ROOM) ||
        fault>=FIRST_SHORT_RESERVE?90+(int)fault:0));
    assert(waitpid(service,&status,0)==service && WIFEXITED(status) && WEXITSTATUS(status)==0);
    ohc_recovery_record r;
    const bool finalized=!fault || (fault>=FIRST_WITH_ROOM && fault<FIRST_SHORT_RESERVE);
    assert(ohc_recovery_journal_inspect(directory,&r)==(finalized?OHC_R_FINALIZED:OHC_R_OUTSTANDING));
    if(fault>=ARM_PID_CHURN)assert(r.sequence==4 && r.state==OHC_N_UNRESOLVED && r.intent==OHC_N_ARM+1 &&
        !r.revoked && r.child==OHC_R_NOT_STARTED && r.stack_child==OHC_R_NOT_STARTED);
    if(fault>=FIRST_SHORT_RESERVE && fault<SERVICE_CASES)assert(r.intent==OHC_N_UNLOAD_DAEMON+1 && r.state==OHC_N_RELEASE_APPLE);
    if(fixture_time) {
        assert(!munmap(fixture_time,sizeof(*fixture_time)));
        fixture_time=NULL;
    }
    if(fault==1)assert(r.intent==OHC_N_UNLOAD_TOOL+1);
    if(fault==3 || fault==4)assert(r.intent==OHC_N_LOAD_STACK+1 && r.stack_transport_blocked==(fault==4));
    assert(!unlinkat(directory,"recovery.journal",0) && !unlinkat(directory,"recovery.lock",0));
    close(directory);close(stack_fd);assert(!rmdir(journal_path) && !rmdir(stack_path));
}
typedef enum {
    CONTROL_OLD_REQUEST, CONTROL_WRONG_VERSION, CONTROL_PAST_LEASE, CONTROL_EXPIRED,
    CONTROL_DISCONNECTED, CONTROL_OLD_ACK, CONTROL_WRONG_ACK_DEADLINE,
} control_fault;
static void check_recovery_control(control_fault fault) {
    int pair[2];assert(!socketpair(AF_UNIX,SOCK_STREAM,0,pair));
    const int64_t now=ohc_lease_now();
    binding.launch.deadline=binding.video.deadline=now+4000;
    ohc_observer_channel channel={0};
    assert(ohc_observer_channel_adopt_verified_on_demand(&channel,pair[0],&binding,guard,verified_guard,&pair[0]));
    const int64_t deadline=now+2000;
    uint8_t frame[]={ 'R',2,'d',0,0,0,0,0,0,0,0 };
    uint64_t wire_end=(uint64_t)deadline;
    if(fault==CONTROL_WRONG_VERSION)frame[1]=1;
    if(fault==CONTROL_PAST_LEASE)wire_end=(uint64_t)binding.launch.deadline+1;
    if(fault==CONTROL_EXPIRED)wire_end=(uint64_t)now;
    if(fault==CONTROL_WRONG_ACK_DEADLINE) {frame[0]='K';wire_end++;}
    /* The control deadline is a little-endian absolute monotonic value. */
    for(unsigned i=0;i<8;i++)frame[3+i]=(uint8_t)(wire_end>>(8*i));
    if(fault==CONTROL_OLD_REQUEST || fault==CONTROL_OLD_ACK) {
        const char marker=fault==CONTROL_OLD_REQUEST?'d':'D';
        assert(write(pair[1],&marker,1)==1);
    } else assert(write(pair[1],frame,sizeof(frame))==(ssize_t)sizeof(frame));
    assert(!shutdown(pair[1],SHUT_WR));
    if(fault==CONTROL_OLD_ACK || fault==CONTROL_WRONG_ACK_DEADLINE) {
        assert(!ohc_observer_recovery_request(&channel,OHC_RECOVERY_UNLOAD_DAEMON,deadline) && !channel.active);
    } else {
        uint8_t turn=0;
        int64_t accepted=0;
        assert(ohc_observer_recovery_wait(&channel,binding.launch.deadline,&turn));
        assert(turn==(fault==CONTROL_OLD_REQUEST?'d':OHC_RECOVERY_TURN_REQUEST));
        assert(ohc_observer_recovery_accept(&channel,&turn,binding.launch.deadline,&accepted)==
            (fault==CONTROL_DISCONNECTED));
        if(fault==CONTROL_DISCONNECTED) {
            assert(turn==OHC_RECOVERY_UNLOAD_DAEMON && accepted==deadline);
            assert(!ohc_observer_recovery_live(&channel));
        }
    }
    ohc_observer_channel_close(&channel);close(pair[1]);
}
int main(int argc,char **argv) {
    if(argc==2 && !strcmp(argv[1],"--baseline-only")) {
        run_bluetooth_baseline();
        return 0;
    }
    const bool arm_only=argc==2 && !strcmp(argv[1],"--arm-only");
    assert(argc==1 || arm_only);
    binding.launch.generation=binding.video.generation=1;
    binding.launch.connection=2;binding.launch.policy_epoch=3;
    memset(binding.launch.instance,1,16);memcpy(binding.video.instance,binding.launch.instance,16);
    memset(binding.launch.caller_token,2,32);memset(binding.launch.guard_token,3,32);
    memset(binding.video.peer,4,32);memset(binding.video.profile,5,32);
    if(arm_only) {
        run_service(ARM_PID_CHURN);
        run_service(ARM_LOST_ACK);
        puts("P1_ARM_ONLY_OBSERVER_OK=2;PERSISTENT_PID_CHURN_AND_LOST_ACK;FOUR_RECORDS;ZERO_COMMANDS_OR_SOCKET_PROBES");
        return 0;
    }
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
    for(unsigned fault=0;fault<8;fault++) {
        binding.launch.deadline=binding.video.deadline=ohc_lease_now()+4000;
        run_live_journal(fault);
    }
    puts("SCAN_TARGET_LIVE_FINAL_OK=4;RESTORE_NAMESPACE_CHECKS=2;POST_RELOAD_TRANSIENT_AND_PERSISTENT_PID_CHURN=2;INDEPENDENT_CLEANUP_TIMESTAMP;RESTART_MIXED_BASELINE_SKIPPED_INTENT_DENIED;NO_RADIO");
    for(preparation_case which=PREPARED_PRESENT;which<=PREP_EXISTING;which++) {
        binding.launch.deadline=binding.video.deadline=ohc_lease_now()+4000;
        run_preparation(which);
    }
    puts("SCAN_CURRENT_SESSION_PREPARATION_OK=9;TWO_PREARM_TURNS;NO_FENCE_OR_RADIO_EFFECT");
    run_bluetooth_baseline();
    for(control_fault fault=CONTROL_OLD_REQUEST;fault<=CONTROL_WRONG_ACK_DEADLINE;fault++)check_recovery_control(fault);
    for(unsigned fault=0;fault<SERVICE_CASES;fault++)run_service(fault);
    run_service(ARM_PID_CHURN);
    run_service(ARM_LOST_ACK);
    puts("P1_ARM_ONLY_OBSERVER_OK=2;PERSISTENT_PID_CHURN_AND_LOST_ACK;FOUR_RECORDS;ZERO_COMMANDS_OR_SOCKET_PROBES");
    puts("P1_FIRST_APPLE_RELEASE_TIMING_OK;2001_AND_SHARED_SKEW_ACK;5001_AND_LEASE_CAP_NO_COMMAND;LATE_LOST_ACK_AND_UNREAPED_RETAIN_INTENT");
    puts("P1_RECOVERY_SERVICE_OK;REAL_UNIX_AND_GUARD_EXIT;ARM_FINALIZE_AND_TAKEOVER;DURABLE_PREGRANT_TAKEOVER;UNWITNESSED_PRIVATE_OFF_DENIED;INERT_APPLE_OS");
    return 0;
}
