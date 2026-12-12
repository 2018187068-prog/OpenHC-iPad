#if defined(__linux__) && !defined(_POSIX_C_SOURCE)
#define _POSIX_C_SOURCE 200809L
#endif
#include "ScanTargetRecoveryFacts.h"
#include "ScanTargetRecoveryFactsOS.h"
#include "ScanPrivateStackObservation.h"
#include "ScanLeaseChannel.h"
#include "ScanRecoveryJournal.h"
#include "ScanStartDiagnostic.h"
#ifdef OHC_DEMO_LOCAL_OBSERVER
#include "../demo-local/DemoDarwin.h"
#endif
#include <limits.h>
#include <errno.h>
#include <signal.h>
#include <time.h>
#include <unistd.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#ifdef OHC_START_RECOVERY_SERVICE
#include <syslog.h>
#endif

static const char *const targets[OHC_T_JOB_COUNT+1]={
    "system/com.apple.bluetoothd", "system/com.apple.BlueTool",
    "system/com.apple.BTServer.le", "system/ch.ringwald.BTstack",
    "system/io.github.gcbond.openhc.stage0-power-recovery", "system/org.openhc.scan-start"
};
static const char *const programs[OHC_T_JOB_COUNT]={
    "/usr/sbin/bluetoothd", "/usr/sbin/BlueTool", "/usr/sbin/BTLEServer", OHC_T_STACK_PROGRAM
};
typedef struct { ohc_native_presence registration; uint32_t running_pid; bool activation; } job;

static bool within(int64_t end) {
    int64_t now=ohc_lease_now();
    return now>=0 && now<end;
}
static int64_t slice(int64_t end,int64_t duration) {
    int64_t now=ohc_lease_now();
    if(now<0 || now>=end)return 0;
    return end-now>duration?now+duration:end;
}
static bool digits(const char *s, uint32_t *value) {
    uint32_t n=0;
    if(*s<'1' || *s>'9')return false;
    for(;*s;s++) {
        if(*s<'0' || *s>'9' || n>((uint32_t)INT32_MAX-(unsigned)(*s-'0'))/10)return false;
        n=n*10+(unsigned)(*s-'0');
    }
    *value=n;return true;
}
static job read_job_checked(unsigned which,int64_t end,int *status) {
    const job unknown={0};
    ohc_t_job_output r={0};
#ifdef OHC_DEMO_LOCAL_OBSERVER
    /* On slower iPads launchd can take longer to answer immediately after
     * unloading Bluetooth jobs. Keep the enclosing sample deadline and
     * require the same complete output and before/after inventory checks. */
    end=slice(end,300);
#else
    end=slice(end,120);
#endif
    if(!within(end) || !ohc_t_os_job(which,end,&r) || !within(end))return unknown;
    if(status)*status=r.status;
    if(!r.size || r.size>=sizeof(r.bytes) || memchr(r.bytes,'\0',r.size) || r.bytes[r.size-1]!='\n')return unknown;
    for(size_t i=0;i<r.size;i++) {
        unsigned char c=(unsigned char)r.bytes[i];
        if(c!='\n' && c!='\t' && (c<' ' || c==127))return unknown;
    }
    r.bytes[r.size]=0;
    char exact[128];
    if(r.status==113) {
        int n=snprintf(exact,sizeof(exact),"Could not find service \"%s\" in domain for system\n",targets[which]+7);
        return n>0 && (size_t)n==r.size && !memcmp(r.bytes,exact,r.size)?(job){OHC_N_ABSENT,0,false}:unknown;
    }
    /* No registered legacy recovery job is compatible with this transaction.
     * The only admissible result for this label is the exact absence above. */
    if(which>=OHC_T_JOB_LEGACY_RECOVERY || r.status!=0)return unknown;
    int n=snprintf(exact,sizeof(exact),"%s = {\n",targets[which]);
    if(n<=0 || (size_t)n>=r.size || memcmp(r.bytes,exact,(size_t)n))return unknown;
    bool domain=false,program=false,state=false,running=false,pid=false,activation=false;
    uint32_t running_pid=0;
    unsigned depth=1;
    for(char *s=r.bytes+n;*s;) {
        char *next=strchr(s,'\n');
        if(!next)return unknown;
        *next++=0;
        if(!strcmp(s,"}")) {
            if(*next || depth!=1 || !domain || !program || !state || running!=pid)return unknown;
            return (job){OHC_N_PRESENT,running_pid,activation};
        }
        if(*s) {
            unsigned indent=0;
            while(s[indent]=='\t')indent++;
            if(!indent || indent>depth || (indent<depth && (indent+1!=depth || strcmp(s+indent,"}"))))return unknown;
            char *field=s+indent;
            size_t len=strlen(field);
            if(!len)return unknown;
            if(depth==1) {
                if(!strncmp(field,"domain = ",9)) {
                    if(domain || strcmp(field+9,"system"))return unknown;
                    domain=true;
                } else if(!strncmp(field,"program = ",10)) {
                    if(program || strcmp(field+10,programs[which]))return unknown;
                    program=true;
                } else if(!strncmp(field,"state = ",8)) {
                    if(state)return unknown;
                    state=true;running=!strcmp(field+8,"running");
                    if(!running && strcmp(field+8,"not running"))return unknown;
                } else if(!strncmp(field,"pid = ",6)) {
                    if(pid || !digits(field+6,&running_pid))return unknown;
                    pid=true;
                } else if(!strncmp(field,"sockets",7) || !strncmp(field,"inetd",5))activation=true;
            }
            if(indent==depth && field[len-1]=='{') {
                if(++depth>16)return unknown;
            } else if(indent<depth)depth--;
        }
        s=next;
    }
    return unknown;
}

static job read_job(unsigned which,int64_t end) { return read_job_checked(which,end,NULL); }

typedef struct {
    ohc_native_presence apple,stack,helpers;
    uint32_t sole_stack, daemon_pid;
    bool mutator, reservation_users;
#ifdef OHC_DEMO_LOCAL_OBSERVER
    uint32_t le_pid;
#endif
} inventory;
static int cmp_pid(const void *a,const void *b) {
    uint32_t l=*(const uint32_t *)a,r=*(const uint32_t *)b;
    return (l>r)-(l<r);
}
static bool list(uint32_t pids[OHC_T_PID_LIMIT],size_t *n,int64_t end) {
    if(!within(end) || !ohc_t_os_pids(pids,n,end) || !*n || *n>=OHC_T_PID_LIMIT)return false;
    qsort(pids,*n,sizeof(*pids),cmp_pid);
    for(size_t i=0;i<*n;i++)if(!pids[i] || (i && pids[i]==pids[i-1]))return false;
    return pids[0]==1 && within(end);
}
static inventory read_inventory_checked(const char *private_program,int64_t end,const char **reason,bool *stack_seen) {
    uint32_t pids[OHC_T_PID_LIMIT],after[OHC_T_PID_LIMIT],stack_pid=0;
    size_t n=0,m=0,stacks=0,daemons=0;
    uint32_t daemon_pid=0;
#ifdef OHC_DEMO_LOCAL_OBSERVER
    uint32_t le_pid=0;
    size_t le_processes=0;
#endif
    bool apple=false,helper=false,mutator=false,reservation_users=false,complete=list(pids,&n,end);
    if(!complete) {if(reason)*reason="pid_list_before";return (inventory){0};}
    for(size_t i=0;i<n;i++) {
        char path[OHC_T_PATH_BYTES]={0};
        if(!within(end)) {if(reason)*reason="pid_path_deadline";return (inventory){0};}
        if(!ohc_t_os_path(pids[i],path,end) || path[0]!='/' || !memchr(path,0,sizeof(path))) {
            complete=false;continue;
        }
        const char *name=strrchr(path,'/')+1;
        if(!*name){complete=false;continue;}
        if(!strcmp(name,"bluetoothd") || !strcmp(name,"BlueTool") || !strcmp(name,"BTLEServer"))apple=true;
        if(!strcmp(path,programs[OHC_T_JOB_DAEMON])){daemons++;daemon_pid=pids[i];}
#ifdef OHC_DEMO_LOCAL_OBSERVER
        if(!strcmp(path,programs[OHC_T_JOB_LE])){le_processes++;le_pid=pids[i];}
#endif
        if(!strcmp(name,"BTdaemon") || !strcmp(name,"OpenHC-BTdaemon-candidate") ||
#ifdef OHC_DEMO_LOCAL_OBSERVER
           !strcmp(name,"OpenHC-BTdaemon") ||
#endif
           (private_program && !strcmp(path,private_program)))
            {stacks++;stack_pid=pids[i];}
        if(!strcmp(name,"openhc-scan-owner") || !strcmp(name,"launchctl"))mutator=true;
        if(pids[i]!=(uint32_t)getpid() && (!strcmp(name,"openhc-native-launcher") ||
           !strcmp(name,"openhc-native-guard") || !strcmp(name,"openhc-start-observer") ||
           !strcmp(name,"openhc-scan-owner")))reservation_users=true;
        if(!strcmp(name,"CarDisplaySim") || !strcmp(name,"carplay_bt"))helper=true;
    }
    /* Re-enumerate after resolving paths; churn/missing rows cannot establish
     * either absence or a unique daemon. Exact positives still block release. */
    const char *incomplete=NULL;
    if(!complete)incomplete="pid_path_incomplete";
    else if(!list(after,&m,end))incomplete="pid_list_after";
    else if(n!=m || memcmp(after,pids,n*sizeof(*pids)))incomplete="pid_list_changed";
    if(incomplete) {
        if(reason)*reason=incomplete;
        if(stack_seen)*stack_seen=stacks!=0;
        return (inventory){.helpers=helper?OHC_N_PRESENT:OHC_N_UNKNOWN};
    }
    /* Apple restoration requires the launch-observed bluetoothd process;
     * BlueTool may be idle. Either basename precludes an Apple release, even
     * at an unexpected path; BTServer.le registration is a separate fact. */
    return (inventory){
        .apple=daemons==1?OHC_N_PRESENT:(!apple?OHC_N_ABSENT:OHC_N_UNKNOWN),
        .stack=stacks?OHC_N_PRESENT:OHC_N_ABSENT,
        .helpers=helper?OHC_N_PRESENT:OHC_N_ABSENT,
        .sole_stack=stacks==1?stack_pid:0,
        .daemon_pid=daemons==1?daemon_pid:0,
        .mutator=mutator,.reservation_users=reservation_users,
#ifdef OHC_DEMO_LOCAL_OBSERVER
        .le_pid=le_processes==1?le_pid:0,
#endif
    };
}
static inventory read_inventory(const char *private_program,int64_t end) {
    return read_inventory_checked(private_program,end,NULL,NULL);
}
static ohc_native_presence baseline_denied(const char *phase,const char *reason,int status) {
    ohc_start_diagnostic(phase,reason,status);
    return OHC_N_UNKNOWN;
}
static ohc_native_presence read_bluetooth_baseline(int64_t end,bool *pid_churn) {
    *pid_churn=false;
    static const char *const job_label[OHC_T_JOB_COUNT]={"bluetoothd","bluetool","btserver_le","legacy_stack","legacy_recovery"};
    if(!within(end))return baseline_denied("observer_baseline","entry_deadline",0);
    job before[OHC_T_JOB_COUNT];
    int status[OHC_T_JOB_COUNT];
    for(unsigned i=0;i<OHC_T_JOB_COUNT;i++) {
        status[i]=-1;
        before[i]=read_job_checked(i,end,&status[i]);
    }
    const ohc_native_presence apple=before[OHC_T_JOB_DAEMON].registration;
    if(apple==OHC_N_UNKNOWN)return baseline_denied("observer_job_before",job_label[OHC_T_JOB_DAEMON],status[OHC_T_JOB_DAEMON]);
    for(unsigned i=OHC_T_JOB_TOOL;i<OHC_T_JOB_COUNT;i++) {
        const ohc_native_presence expected=i==OHC_T_JOB_TOOL || i==OHC_T_JOB_LE?apple:OHC_N_ABSENT;
        if(before[i].registration!=expected)return baseline_denied("observer_job_before",job_label[i],status[i]);
    }
    const char *incomplete=NULL;
    const inventory inv=read_inventory_checked(NULL,end,&incomplete,NULL);
    if(inv.apple!=apple || inv.stack!=OHC_N_ABSENT || inv.helpers!=OHC_N_ABSENT ||
       before[OHC_T_JOB_DAEMON].running_pid!=inv.daemon_pid) {
        *pid_churn=incomplete && !strcmp(incomplete,"pid_list_changed");
        const char *reason=incomplete?incomplete:inv.apple!=apple?"apple_inventory":
            inv.stack!=OHC_N_ABSENT?"private_stack":inv.helpers!=OHC_N_ABSENT?"parallel_helper":"daemon_pid";
        return baseline_denied("observer_inventory",reason,0);
    }
    for(unsigned i=0;i<OHC_T_JOB_COUNT;i++) {
        int exit_code=-1;
        const job after=read_job_checked(i,end,&exit_code);
        if(after.registration!=before[i].registration || after.running_pid!=before[i].running_pid ||
           after.activation!=before[i].activation)return baseline_denied("observer_job_after",job_label[i],exit_code);
    }
    return within(end)?apple:baseline_denied("observer_baseline","final_deadline",0);
}
ohc_native_presence ohc_target_bluetooth_baseline(int64_t end) {
    bool pid_churn;
    ohc_native_presence baseline=read_bluetooth_baseline(end,&pid_churn);
    /* A changing PID list invalidates the whole sample. Start over within the
     * original deadline, including both snapshots of the launchd jobs. */
    for(unsigned retry=0;retry<2 && pid_churn && within(end);retry++)
        baseline=read_bluetooth_baseline(end,&pid_churn);
    return baseline;
}
bool ohc_target_reservation_idle_with_baseline(int64_t end,ohc_native_presence expected) {
    if(read_job(OHC_T_JOB_START,end).registration!=OHC_N_ABSENT)return false;
    const ohc_native_presence baseline=ohc_target_bluetooth_baseline(end);
    if(baseline==OHC_N_UNKNOWN || (expected!=OHC_N_UNKNOWN && baseline!=expected))return false;
    const inventory inv=read_inventory(NULL,end);
    return (expected==OHC_N_UNKNOWN || inv.apple==expected) && inv.stack==OHC_N_ABSENT && inv.helpers==OHC_N_ABSENT && !inv.mutator &&
        !inv.reservation_users && read_job(OHC_T_JOB_START,end).registration==OHC_N_ABSENT;
}
bool ohc_target_reservation_idle(int64_t end) {
    return ohc_target_reservation_idle_with_baseline(end,OHC_N_UNKNOWN);
}
#ifdef OHC_DEMO_LOCAL_OBSERVER
int ohc_target_demo_sample(ohc_demo_bluetooth_sample *result, int64_t end) {
    *result = (ohc_demo_bluetooth_sample){0};
    if(!within(end)) {result->reason=OHC_DEMO_OBS_BUDGET;return ETIMEDOUT;}
    const unsigned observed[]={OHC_T_JOB_DAEMON,OHC_T_JOB_TOOL,OHC_T_JOB_LE,
        OHC_T_JOB_STACK,OHC_T_JOB_LEGACY_RECOVERY,OHC_T_JOB_START};
    job before[sizeof(observed)/sizeof(observed[0])];
    for(unsigned i=0;i<sizeof(observed)/sizeof(observed[0]);i++) {
        int status=-1;
        before[i]=read_job_checked(observed[i],end,&status);
        result->job=i+1;
        result->launch_status=status;
        if(before[i].registration==OHC_N_UNKNOWN) {result->reason=OHC_DEMO_OBS_JOB_BEFORE;return EAGAIN;}
        if(i>=3 && before[i].registration!=OHC_N_ABSENT) {result->reason=OHC_DEMO_OBS_JOB_CONFLICT;return EBUSY;}
    }
    const char *incomplete=NULL;
    const inventory inv=read_inventory_checked(NULL,end,&incomplete,NULL);
    result->job=0;
    result->launch_status=0;
    if(inv.helpers==OHC_N_PRESENT || inv.reservation_users || inv.mutator) {
        result->reason=OHC_DEMO_OBS_PROCESS_CONFLICT;return EBUSY;
    }
    if(inv.stack==OHC_N_UNKNOWN || inv.helpers==OHC_N_UNKNOWN) {
        result->reason=OHC_DEMO_OBS_INVENTORY_UNKNOWN;
        if(incomplete) {
            if(!strcmp(incomplete,"pid_list_before"))result->reason=OHC_DEMO_OBS_PID_LIST_BEFORE;
            else if(!strcmp(incomplete,"pid_path_deadline") || !strcmp(incomplete,"pid_path_incomplete"))
                result->reason=OHC_DEMO_OBS_PID_PATH;
            else if(!strcmp(incomplete,"pid_list_after"))result->reason=OHC_DEMO_OBS_PID_LIST_AFTER;
            else if(!strcmp(incomplete,"pid_list_changed"))result->reason=OHC_DEMO_OBS_PID_CHURN;
        }
        return EAGAIN;
    }
    if(inv.apple==OHC_N_PRESENT && before[0].running_pid!=inv.daemon_pid) {
        result->reason=OHC_DEMO_OBS_DAEMON_PID_MISMATCH;return EAGAIN;
    }
    for(unsigned i=0;i<sizeof(observed)/sizeof(observed[0]);i++) {
        int status=-1;
        const job after=read_job_checked(observed[i],end,&status);
        result->job=i+1;
        result->launch_status=status;
        if(after.registration!=before[i].registration || after.running_pid!=before[i].running_pid ||
           after.activation!=before[i].activation) {
            result->reason=after.registration==OHC_N_UNKNOWN?OHC_DEMO_OBS_JOB_AFTER_UNKNOWN:OHC_DEMO_OBS_JOB_CHANGED;
            return EAGAIN;
        }
    }
    if(!within(end)) {result->reason=OHC_DEMO_OBS_BUDGET;return ETIMEDOUT;}
    result->job=0;
    result->launch_status=0;
    result->daemon_job=before[0].registration;
    result->tool_job=before[1].registration;
    result->le_job=before[2].registration;
    result->le_running=before[OHC_T_JOB_LE].running_pid!=0 &&
        before[OHC_T_JOB_LE].running_pid==inv.le_pid;
    result->apple_processes=inv.apple;
    result->private_processes=inv.stack;
    return 0;
}

/* Both executables use the same read-only parser and process collector. The
 * Demo Observer has no legacy effect/recovery or session-admission entry. */
#else
static bool exact_path(const char *path,const char *canonical) {
    return memchr(path,0,OHC_T_PATH_BYTES) && (!strcmp(path,OHC_T_STACK_PROGRAM) || !strcmp(path,canonical));
}
static bool same_process(const ohc_t_process *a,const ohc_t_process *b) {
    return a->pid==b->pid && a->parent==b->parent && a->uid==b->uid &&
        a->start_s==b->start_s && a->start_us==b->start_us;
}
static bool stack_process(uint32_t pid,const char *canonical,int64_t end,ohc_t_process *proc) {
    char path[OHC_T_PATH_BYTES]={0};
    return within(end) && ohc_t_os_process(pid,end,proc) && proc->pid==pid && proc->parent==1 &&
        proc->uid==0 && proc->start_s && proc->start_us<1000000 &&
        ohc_t_os_path(pid,path,end) && exact_path(path,canonical) && within(end);
}
static bool check_peer(int fd,uint32_t pid,const char *canonical,int64_t end,ohc_t_peer *peer) {
    return within(end) && ohc_t_os_peer(fd,end,peer) && peer->pid==pid && peer->uid==0 &&
        peer->version && exact_path(peer->path,canonical) && within(end);
}
static bool observe_off(job stack,inventory inv,int64_t end) {
    if(!stack.running_pid || stack.running_pid!=inv.sole_stack || stack.activation ||
       inv.helpers!=OHC_N_ABSENT || !within(end))return false;
    int64_t io_end=slice(end,180);
    char canonical[OHC_T_PATH_BYTES]={0};
    ohc_t_process before={0},after={0};
    if(!ohc_t_os_stack_path(canonical,io_end) || canonical[0]!='/' || !memchr(canonical,0,sizeof(canonical)) ||
       !stack_process(stack.running_pid,canonical,io_end,&before))return false;
    int fd=ohc_t_os_connect(stack.running_pid,io_end);
    if(fd<0)return false;
    ohc_t_peer peer={0},again={0};
    /* BTstack packet type 1, channel 0, payload length 3; vendor opcode
     * 0xf401 (GET_STATE), zero parameters. There is no power opcode path. */
    uint8_t request[]={1,0,0,0,3,0,1,0xf4,0},event[9];
    bool off=check_peer(fd,stack.running_pid,canonical,io_end,&peer) &&
        stack_process(stack.running_pid,canonical,end,&after) && same_process(&before,&after) &&
        ohc_t_os_io(fd,request,sizeof(request),true,io_end) &&
        ohc_t_os_io(fd,event,sizeof(event),false,io_end) &&
        !memcmp(event,(const uint8_t[]){4,0,0,0,3,0,0x60,1,0},sizeof(event)) &&
        check_peer(fd,stack.running_pid,canonical,io_end,&again) && peer.version==again.version &&
        stack_process(stack.running_pid,canonical,end,&after) && same_process(&before,&after);
    ohc_t_os_close(fd);
    if(!off)return false;
    job latest=read_job(OHC_T_JOB_STACK,end);
    inventory latest_inv=read_inventory(NULL,end);
    return latest_inv.sole_stack==stack.running_pid && latest_inv.helpers==OHC_N_ABSENT &&
        latest.running_pid==stack.running_pid && !latest.activation &&
        stack_process(stack.running_pid,canonical,end,&after) && same_process(&before,&after);
}

typedef struct {
    ohc_native_binding binding;
    uint8_t guard[16];
    ohc_target_recovery_transaction transaction;
    bool unprovisioned_prearm, preparation_only, retry_restore_inventory;
    const ohc_target_private_stack *private_stack;
    ohc_target_recovery_transaction_source transaction_source;
    void *source_context;
} target_context;
typedef struct {
    const ohc_target_private_stack *stack;
    uint32_t pid;
    int64_t end;
    bool off;
} private_probe;
static bool private_peer(int fd,void *context) {
    private_probe *p=context;
    const ohc_target_private_stack *s=p->stack;
    if(!p->pid || !within(p->end) || !s->verify_peer(fd,p->pid,p->end,s->context) ||
       !within(p->end))return false;
    uint8_t request[]={1,0,0,0,3,0,1,0xf4,0},event[9];
    p->off=ohc_t_os_io(fd,request,sizeof(request),true,p->end) &&
        ohc_t_os_io(fd,event,sizeof(event),false,p->end) &&
        !memcmp(event,(const uint8_t[]){4,0,0,0,3,0,0x60,1,0},sizeof(event));
    /* A failed state query retains peer identity only if reauthentication still
     * succeeds. OFF requires both the exact event and that live attribution. */
    return within(p->end) && s->verify_peer(fd,p->pid,p->end,s->context) && within(p->end);
}
static ohc_on_demand_facts observe_private(const ohc_target_private_stack *s,
    job shared,inventory inv,int64_t end) {
    ohc_on_demand_facts facts={0};
    if(shared.registration!=OHC_N_ABSENT || inv.helpers!=OHC_N_ABSENT ||
       (inv.stack!=OHC_N_ABSENT && (inv.stack!=OHC_N_PRESENT || !inv.sole_stack)))return facts;
    private_probe probe={.stack=s,.pid=inv.sole_stack,.end=slice(end,180)};
    ohc_private_stack_observe_endpoint(&facts,s->directory,s->canonical_directory,
        s->device,s->inode,private_peer,&probe);
    if(inv.stack==OHC_N_ABSENT && facts.endpoint==OHC_OD_ENDPOINT_ABSENT) {
        facts.competing_session=OHC_N_ABSENT;return facts;
    }
    if(facts.endpoint!=OHC_OD_ENDPOINT_OWNED)return facts;
    job latest=read_job(OHC_T_JOB_STACK,end);
    inventory after=read_inventory(s->authenticated_program,end);
    if(latest.registration!=OHC_N_ABSENT || after.helpers!=OHC_N_ABSENT ||
       after.stack!=OHC_N_PRESENT || after.sole_stack!=inv.sole_stack) {
        return (ohc_on_demand_facts){0};
    }
    facts.competing_session=OHC_N_ABSENT;
    facts.sample.off=probe.off?OHC_N_OFF_OBSERVED:OHC_N_OFF_UNKNOWN;
    return facts;
}
static bool collect(void *p,uint64_t query,ohc_observer_phase phase,int64_t end,ohc_observer_reply *reply) {
    const target_context *ctx=p;
    ohc_target_recovery_transaction transaction=ctx->transaction;
    if(ctx->transaction_source &&
       (!within(end) || !ctx->transaction_source(ctx->source_context,end,&transaction)))return false;
    const ohc_target_recovery_transaction *t=&transaction;
    int64_t before=ohc_lease_now();
    /* A private transaction can be revoked before any Owner exec. The
     * Guard separately proves NOT_STARTED from its own durable journal. The
     * shared path still requires a directly reaped child for final evidence. */
    const bool final_child=t->original==OHC_N_CHILD_EXITED ||
        (ctx->private_stack && t->original==OHC_N_NOT_STARTED);
    if(before<0 || before>=end || phase!=t->phase || (unsigned)t->original>OHC_N_CHILD_EXITED ||
       (phase==OHC_OBSERVE_PREARM && (t->fence!=OHC_N_FENCE_PREARM || t->original!=OHC_N_NOT_STARTED)) ||
       (phase==OHC_OBSERVE_RUNNING && t->fence!=OHC_N_FENCE_ARMED) ||
       (phase==OHC_OBSERVE_FINAL && (t->fence!=OHC_N_FENCE_FINALIZED || !final_child ||
        t->cleanup_at<=0 || t->cleanup_at>before)) ||
       (phase!=OHC_OBSERVE_FINAL && t->cleanup_at!=0))return false;
    /* Reserve time for the authenticated reply even after an OS timeout.
     * The channel still refuses a reply if an OS call overruns the hard end. */
    int64_t work_end=end-before>25?end-25:0;
    job daemon,tool,le,stack;
    inventory inv;
    for(unsigned attempt=0;;attempt++) {
        if(read_job(OHC_T_JOB_LEGACY_RECOVERY,work_end).registration!=OHC_N_ABSENT)return false;
        daemon=read_job(OHC_T_JOB_DAEMON,work_end);
        tool=read_job(OHC_T_JOB_TOOL,work_end);
        le=read_job(OHC_T_JOB_LE,work_end);
        stack=read_job(OHC_T_JOB_STACK,work_end);
        const char *incomplete=NULL;
        bool stack_seen=false;
        inv=read_inventory_checked(ctx->private_stack?ctx->private_stack->authenticated_program:NULL,
            work_end,&incomplete,&stack_seen);
        /* Re-take job and process observations once after transient churn.
         * Never retry a positive competing process, invalid metadata or an
         * expired window. Journal and namespace are checked after the sample. */
        if(!ctx->retry_restore_inventory || attempt || !incomplete || strcmp(incomplete,"pid_list_changed") ||
           stack_seen || inv.helpers==OHC_N_PRESENT || stack.registration!=OHC_N_ABSENT ||
           daemon.registration==OHC_N_UNKNOWN || tool.registration==OHC_N_UNKNOWN ||
           le.registration==OHC_N_UNKNOWN || !within(work_end))break;
    }
    ohc_on_demand_facts private_facts={0};
    bool off;
    if(ctx->preparation_only) {
        const ohc_target_private_stack *s=ctx->private_stack;
        if(!s || stack.registration!=OHC_N_ABSENT || inv.stack!=OHC_N_ABSENT ||
           inv.helpers!=OHC_N_ABSENT || !ohc_private_stack_endpoint_absent(s->directory,
               s->canonical_directory,s->device,s->inode))return false;
        private_facts.endpoint=OHC_OD_ENDPOINT_ABSENT;
        private_facts.competing_session=OHC_N_ABSENT;
        off=false;
    } else if(ctx->private_stack) {
        private_facts=observe_private(ctx->private_stack,stack,inv,work_end);
        off=private_facts.sample.off==OHC_N_OFF_OBSERVED;
    } else off=!ctx->unprovisioned_prearm && observe_off(stack,inv,work_end);
    if(inv.apple==OHC_N_PRESENT && daemon.running_pid!=inv.daemon_pid)inv.apple=OHC_N_UNKNOWN;
    int64_t now=ohc_lease_now();
    if(now<before || now>=end)return false; /* Never emit stale/over-budget IPC. */
    *reply=(ohc_observer_reply){.sample={.binding=ctx->binding,.query=query,.original=t->original,
        .fence=t->fence,.apple_jobs=daemon.registration==tool.registration?daemon.registration:OHC_N_UNKNOWN,
        .apple_processes=inv.apple,.apple_btserver_le_job=le.registration,.stack_job=stack.registration,
        .stack_process=inv.stack,.recovery_helpers=inv.helpers,.off=off?OHC_N_OFF_OBSERVED:OHC_N_OFF_UNKNOWN},
        .sampled_at=now,.cleanup_at=t->cleanup_at};
    if(ctx->private_stack || ctx->unprovisioned_prearm) {
        reply->apple_daemon_job=daemon.registration;
        reply->apple_tool_job=tool.registration;
    }
    if(ctx->private_stack) {
        reply->endpoint=private_facts.endpoint;
        reply->session_device=private_facts.session_device;
        reply->session_inode=private_facts.session_inode;
        reply->endpoint_inode=private_facts.endpoint_inode;
        reply->competing_session=private_facts.competing_session;
    }
    memcpy(reply->sample.guard_incarnation,ctx->guard,sizeof(ctx->guard));
    return true;
}
bool ohc_target_recovery_serve(ohc_observer_channel *channel,int64_t idle_limit,
    const ohc_target_recovery_transaction *transaction) {
    if(!channel || !channel->active || channel->on_demand || !transaction)return false;
    target_context ctx={.binding=channel->binding,.transaction=*transaction};
    memcpy(ctx.guard,channel->guard,sizeof(ctx.guard));
    return ohc_observer_channel_serve(channel,idle_limit,collect,&ctx);
}

static bool private_stack_valid(const ohc_target_private_stack *stack) {
    return stack && stack->directory>=0 && stack->canonical_directory && stack->canonical_directory[0]=='/' &&
        stack->authenticated_program && stack->authenticated_program[0]=='/' && stack->inode && stack->verify_peer;
}

bool ohc_target_recovery_serve_bound(ohc_observer_channel *channel,int64_t idle_limit,
    ohc_target_recovery_transaction_source source,void *state,const ohc_target_private_stack *stack) {
    if(!channel || !channel->active || !channel->on_demand || !channel->verify_peer ||
       !source || !private_stack_valid(stack))return false;
    target_context ctx={.binding=channel->binding,.private_stack=stack,
        .transaction_source=source,.source_context=state};
    memcpy(ctx.guard,channel->guard,sizeof(ctx.guard));
    return ohc_observer_channel_serve(channel,idle_limit,collect,&ctx);
}

typedef struct {
    const ohc_observer_channel *channel;
    int directory;
    int64_t observed_cleanup_at;
} journal_transaction_source;

static bool read_record(const journal_transaction_source *source,int64_t end,ohc_recovery_record *record) {
    const ohc_observer_channel *channel=source->channel;
    return within(end) && ohc_recovery_journal_read_bound(source->directory,&channel->binding,
        channel->guard,record) && within(end) && !record->intent && !record->legacy_stack_unknown &&
        !record->legacy_endpoint_unknown && record->state<=OHC_N_VERIFY_FINAL;
}

static bool transaction_from_record(ohc_recovery_record record,int64_t cleanup_at,
    ohc_target_recovery_transaction *out) {
    ohc_native_child original;
    switch(record.child) {
        case OHC_R_NOT_STARTED:original=OHC_N_NOT_STARTED;break;
        case OHC_R_RUNNING:original=OHC_N_CHILD_RUNNING;break;
        case OHC_R_EXITED:original=OHC_N_CHILD_EXITED;break;
        default:return false;
    }
    if(record.state==OHC_N_NEW) {
        if(record.sequence!=1 || record.revoked || original!=OHC_N_NOT_STARTED)return false;
        *out=(ohc_target_recovery_transaction){OHC_OBSERVE_PREARM,original,OHC_N_FENCE_PREARM,0};
        return true;
    }
    /* Phase metadata only. Neither the ARMED label nor
     * FINALIZED below independently proves that a fence effect occurred. */
    if(!record.absent_baseline_query)return false;
    if(record.state==OHC_N_VERIFY_FINAL) {
        if(!record.revoked || cleanup_at<=0 || original==OHC_N_CHILD_RUNNING)return false;
        *out=(ohc_target_recovery_transaction){OHC_OBSERVE_FINAL,original,OHC_N_FENCE_FINALIZED,
            cleanup_at};
    } else {
        *out=(ohc_target_recovery_transaction){OHC_OBSERVE_RUNNING,original,OHC_N_FENCE_ARMED,0};
    }
    return true;
}

static bool read_journal_transaction(void *context,int64_t end,ohc_target_recovery_transaction *out) {
    const journal_transaction_source *source=context;
    ohc_recovery_record record;
    return read_record(source,end,&record) && transaction_from_record(record,source->observed_cleanup_at,out);
}

typedef struct {
    journal_transaction_source journal;
    ohc_target_journal_observer *state;
    const ohc_target_private_stack *stack;
} live_journal_context;

static bool baseline_sample(const ohc_observer_reply *reply,ohc_native_presence expected) {
    const ohc_native_sample *s=&reply->sample;
    return (expected==OHC_N_ABSENT || expected==OHC_N_PRESENT) &&
        reply->apple_daemon_job==expected && reply->apple_tool_job==expected &&
        s->apple_jobs==expected && s->apple_processes==expected && s->apple_btserver_le_job==expected &&
        s->stack_job==OHC_N_ABSENT && s->stack_process==OHC_N_ABSENT && s->recovery_helpers==OHC_N_ABSENT &&
        s->off==OHC_N_OFF_UNKNOWN && reply->competing_session==OHC_N_ABSENT &&
        reply->endpoint==OHC_OD_ENDPOINT_ABSENT && !reply->session_device && !reply->session_inode &&
        !reply->endpoint_inode;
}

static bool independently_clean(const ohc_recovery_record *record,const ohc_observer_reply *reply) {
    return record->revoked && (record->child==OHC_R_NOT_STARTED || record->child==OHC_R_EXITED) &&
        (record->stack_child==OHC_R_NOT_STARTED || record->stack_child==OHC_R_EXITED) &&
        baseline_sample(reply,record->apple_baseline_absent?OHC_N_ABSENT:OHC_N_PRESENT);
}

typedef struct {
    journal_transaction_source journal;
    const ohc_target_private_stack *stack;
    ohc_native_presence first_baseline;
} preparation_context;

static bool collect_preparation(void *context,uint64_t query,ohc_observer_phase phase,
    int64_t end,ohc_observer_reply *reply) {
    preparation_context *p=context;
    const ohc_observer_channel *channel=p->journal.channel;
    const bool first=channel->last_query==0;
    ohc_recovery_record record,after;
    if(phase!=OHC_OBSERVE_PREARM || query!=(first?1u:2u) ||
       !p->stack->namespace_clean(p->stack->context) || !read_record(&p->journal,end,&record) ||
       record.state!=OHC_N_NEW || record.sequence!=query || record.revoked ||
       record.child!=OHC_R_NOT_STARTED || record.stack_child!=OHC_R_NOT_STARTED ||
       record.absent_baseline_query!=(first?0u:1u) || (!first &&
           p->first_baseline!=(record.apple_baseline_absent?OHC_N_ABSENT:OHC_N_PRESENT)))return false;
    /* PREARM here describes a record with no effect intent; the independent
     * evidence is the new sample and readback, not the fence label. */
    target_context target={.binding=channel->binding,.private_stack=p->stack,.preparation_only=true,
        .transaction={OHC_OBSERVE_PREARM,OHC_N_NOT_STARTED,OHC_N_FENCE_PREARM,0}};
    memcpy(target.guard,channel->guard,sizeof(target.guard));
    uint8_t before_bytes[OHC_RECOVERY_RECORD_SIZE],after_bytes[OHC_RECOVERY_RECORD_SIZE];
    if(!ohc_recovery_record_encode(&record,before_bytes) || !collect(&target,query,phase,end,reply) ||
       !baseline_sample(reply,first?reply->sample.apple_jobs:p->first_baseline) ||
       !read_record(&p->journal,end,&after) || !ohc_recovery_record_encode(&after,after_bytes) ||
       memcmp(before_bytes,after_bytes,sizeof(before_bytes)) || !p->stack->namespace_clean(p->stack->context))return false;
    if(first)p->first_baseline=reply->sample.apple_jobs;
    return true;
}

bool ohc_target_recovery_serve_preparation(ohc_observer_channel *channel,int64_t idle_limit,
    int directory,const ohc_target_private_stack *stack) {
    struct stat recovery;
    if(!channel || !channel->active || !channel->on_demand || !channel->verify_peer ||
       channel->last_query || directory<0 || !private_stack_valid(stack) || !stack->namespace_clean ||
       fstat(directory,&recovery) || ((uint64_t)recovery.st_dev==stack->device &&
           (uint64_t)recovery.st_ino==stack->inode))return false;
    if(idle_limit>channel->binding.launch.deadline)idle_limit=channel->binding.launch.deadline;
    preparation_context p={.journal={channel,directory,0},.stack=stack};
    return ohc_observer_channel_serve(channel,idle_limit,collect_preparation,&p) &&
        ohc_observer_channel_serve(channel,idle_limit,collect_preparation,&p);
}

static bool live_sample_denied(const char *reason) {
    ohc_start_diagnostic("observer_live_sample",reason,0);
    return false;
}

static bool collect_live_journal(void *context,uint64_t query,ohc_observer_phase phase,
    int64_t end,ohc_observer_reply *reply) {
    live_journal_context *live=context;
    ohc_target_journal_observer *state=live->state;
    const ohc_observer_channel *channel=live->journal.channel;
    const ohc_target_private_stack *stack=live->stack;
    ohc_recovery_record r,after;
    if(stack->namespace_clean && !stack->namespace_clean(stack->context))
        return live_sample_denied("namespace_before_sample");
    if(!read_record(&live->journal,end,&r) || r.sequence<state->last_sequence)
        return live_sample_denied("journal_before_sample");
    if(r.stack_session_inode && (r.stack_session_inode!=stack->inode || r.stack_session_device!=stack->device))
        return live_sample_denied("session_pin");
    const bool final=r.state==OHC_N_VERIFY_FINAL;
    if(state->service_owned && ((r.state!=OHC_N_NEW && !state->armed && !state->finalized) ||
       final!=state->finalized))return live_sample_denied("service_phase");
    const int64_t now=ohc_lease_now();
    /* VERIFY_OFF -> FINALIZE intent -> completion -> VERIFY_FINAL. An
     * unprovisioned/restarted Observer cannot derive the timestamp from disk. */
    if(final && (!state->independently_clean_at || state->last_sequence+3!=r.sequence ||
       query!=state->last_query+1 || now<state->independently_clean_at ||
       now-state->independently_clean_at>=OHC_OBSERVER_WINDOW_MS))return live_sample_denied("final_window");
    target_context target={.binding=channel->binding,.private_stack=stack,
        .retry_restore_inventory=r.state==OHC_N_RESTORE_APPLE && !r.intent};
    memcpy(target.guard,channel->guard,sizeof(target.guard));
    uint8_t before_bytes[OHC_RECOVERY_RECORD_SIZE],after_bytes[OHC_RECOVERY_RECORD_SIZE];
    if(!transaction_from_record(r,final?state->independently_clean_at:0,&target.transaction) ||
       !ohc_recovery_record_encode(&r,before_bytes))return live_sample_denied("journal_phase");
    if(!collect(&target,query,phase,end,reply))return live_sample_denied("inventory_or_sample_window");
    if(!read_record(&live->journal,end,&after) || !ohc_recovery_record_encode(&after,after_bytes) ||
       memcmp(before_bytes,after_bytes,sizeof(before_bytes)))return live_sample_denied("journal_after_sample");
    if(stack->namespace_clean && !stack->namespace_clean(stack->context))
        return live_sample_denied("namespace_after_sample");
    if(r.state==OHC_N_RESTORE_APPLE && reply->competing_session!=OHC_N_ABSENT) {
        const char *reason=reply->sample.stack_job!=OHC_N_ABSENT?"shared_stack_job":
            reply->sample.recovery_helpers!=OHC_N_ABSENT?"recovery_helpers":
            reply->sample.stack_process!=OHC_N_ABSENT?"stack_process":"private_endpoint";
        ohc_start_diagnostic("observer_restore_apple",reason,0);
    }
    const bool verify=r.state==OHC_N_VERIFY_OFF || final;
    if(verify && !independently_clean(&r,reply))return false;
    if(r.state==OHC_N_WAIT_EXIT && r.revoked && r.stack_child==OHC_R_RUNNING &&
       reply->endpoint==OHC_OD_ENDPOINT_OWNED && reply->sample.off==OHC_N_OFF_OBSERVED)
        state->private_off_witnessed=true;
    state->last_sequence=r.sequence;
    state->last_query=query;
    state->independently_clean_at=r.state==OHC_N_VERIFY_OFF?reply->sampled_at:0;
    state->final_sent=final;
    return true;
}

bool ohc_target_recovery_serve_next(ohc_target_journal_observer *state,ohc_observer_channel *channel,
    int64_t idle_limit,int directory,const ohc_target_private_stack *stack) {
    if(!state || state->failed || state->final_sent || !channel || !channel->active ||
       !channel->on_demand || !channel->verify_peer || directory<0 || !private_stack_valid(stack) ||
       (state->original_channel && state->original_channel!=channel) || state->last_query!=channel->last_query)return false;
    state->original_channel=channel;
    live_journal_context live={.journal={channel,directory,0},.state=state,.stack=stack};
    if(ohc_observer_channel_serve(channel,idle_limit,collect_live_journal,&live))return true;
    state->failed=true;state->final_sent=false;state->independently_clean_at=0;
    return false;
}


#if defined(OHC_START_RECOVERY_SERVICE) || defined(OHC_TARGET_RECOVERY_TEST_LINK)
bool ohc_native_fixed_recovery_available(void);
bool ohc_native_fixed_recovery_command(ohc_native_effect,int64_t,bool *settled);

typedef struct {
    ohc_target_journal_observer observations;
    ohc_observer_channel *channel;
    const ohc_target_private_stack *stack;
    ohc_native_presence baseline;
    int directory;
    uint32_t guard_pid;
    uint64_t last_effect;
    bool ready, daemon_attempted, tool_attempted, command_unsettled;
} recovery_service;

static bool release_unconfirmed(uint8_t turn,const char *stage) {
#ifdef OHC_START_RECOVERY_SERVICE
    if(turn==OHC_RECOVERY_UNLOAD_DAEMON || turn==OHC_RECOVERY_UNLOAD_TOOL)
        syslog(LOG_NOTICE,"OPENHC_START_APPLE_RELEASE_UNCONFIRMED job=%s stage=%s",
            turn==OHC_RECOVERY_UNLOAD_DAEMON?"bluetoothd":"BlueTool",stage);
#else
    (void)turn;(void)stage;
#endif
    return false;
}

static bool recovery_namespace(const recovery_service *s) {
    const ohc_target_private_stack *stack=s->stack;
    return stack->namespace_clean(stack->context) && ohc_private_stack_endpoint_absent(stack->directory,
        stack->canonical_directory,stack->device,stack->inode);
}
static bool original_baseline(const recovery_service *s,const ohc_recovery_record *r) {
    return r->absent_baseline_query &&
        r->apple_baseline_absent==(s->baseline==OHC_N_ABSENT) &&
        (!r->stack_session_inode || (r->stack_session_inode==s->stack->inode &&
            r->stack_session_device==s->stack->device));
}
static bool safe_after_private_stack(const recovery_service *s,const ohc_recovery_record *r) {
    return r->stack_child==OHC_R_NOT_STARTED ||
        (r->stack_child==OHC_R_EXITED && s->observations.private_off_witnessed);
}
static bool clean_baseline(const recovery_service *s,int64_t end) {
    return recovery_namespace(s) && ohc_target_bluetooth_baseline(end)==s->baseline && recovery_namespace(s);
}
static bool service_turn(recovery_service *s,uint8_t turn,int64_t end) {
    ohc_target_journal_observer *observations=&s->observations;
    if(turn==OHC_RECOVERY_READY) {
        if(s->ready || observations->last_query || !ohc_native_fixed_recovery_available() || !recovery_namespace(s))return false;
        s->ready=true;
        return true;
    }
    ohc_recovery_record r;
    if(!s->ready || observations->finalized ||
       !ohc_recovery_journal_read_bound(s->directory,&s->channel->binding,s->channel->guard,&r) ||
       !original_baseline(s,&r) || r.sequence<=s->last_effect || r.sequence<=observations->last_sequence ||
       r.legacy_stack_unknown || r.legacy_endpoint_unknown || !within(end))return release_unconfirmed(turn,"JOURNAL_CHECK");
    s->last_effect=r.sequence;
    if(turn==OHC_RECOVERY_ARM) {
        if(observations->armed || r.state!=OHC_N_NEW || r.intent!=OHC_N_ARM+1 ||
           r.revoked || r.child!=OHC_R_NOT_STARTED || r.stack_child!=OHC_R_NOT_STARTED ||
           r.absent_baseline_query!=observations->last_query || r.sequence!=observations->last_sequence+2) {
            ohc_start_diagnostic("observer_arm","journal_preconditions",0);
            return false;
        }
        if(!clean_baseline(s,end)) {
            ohc_start_diagnostic("observer_arm","baseline_or_namespace",0);
            return false;
        }
        observations->armed=true;
        return true;
    }
    if(!observations->armed)return release_unconfirmed(turn,"NOT_ARMED");
    if(turn==OHC_RECOVERY_FINALIZE) {
        if(r.state!=OHC_N_VERIFY_OFF || r.intent!=OHC_N_FINALIZE+1 || !r.revoked ||
           !observations->independently_clean_at || r.sequence!=observations->last_sequence+1 ||
           (r.child!=OHC_R_NOT_STARTED && r.child!=OHC_R_EXITED) ||
           (r.stack_child!=OHC_R_NOT_STARTED && r.stack_child!=OHC_R_EXITED) ||
           !clean_baseline(s,end))return false;
        observations->finalized=true;
        return true;
    }
    if(s->baseline!=OHC_N_PRESENT || !recovery_namespace(s))return release_unconfirmed(turn,"BASELINE_OR_NAMESPACE");
    ohc_native_effect effect;
    switch(turn) {
        case OHC_RECOVERY_UNLOAD_DAEMON:effect=OHC_N_UNLOAD_DAEMON;break;
        case OHC_RECOVERY_UNLOAD_TOOL:effect=OHC_N_UNLOAD_TOOL;break;
        case OHC_RECOVERY_LOAD_TOOL:effect=OHC_N_LOAD_TOOL;break;
        case OHC_RECOVERY_LOAD_DAEMON:effect=OHC_N_LOAD_DAEMON;break;
        default:return false;
    }
    if(r.intent!=(unsigned)effect+1)return release_unconfirmed(turn,"INTENT_CHECK");
    if(effect==OHC_N_UNLOAD_DAEMON || effect==OHC_N_UNLOAD_TOOL) {
        if(r.state!=OHC_N_RELEASE_APPLE || r.revoked || r.child!=OHC_R_NOT_STARTED ||
           r.stack_child!=OHC_R_NOT_STARTED)return release_unconfirmed(turn,"STATE_CHECK");
        if(effect==OHC_N_UNLOAD_DAEMON) {
            if(s->daemon_attempted || !clean_baseline(s,end))return release_unconfirmed(turn,"BASELINE_RECHECK");
        } else {
            if(!s->daemon_attempted || s->tool_attempted)return release_unconfirmed(turn,"EFFECT_ORDER");
        }
    } else if(r.state!=OHC_N_RESTORE_STACK_ABSENT || !r.revoked ||
              (r.child!=OHC_R_NOT_STARTED && r.child!=OHC_R_EXITED) ||
              !safe_after_private_stack(s,&r) ||
              (effect==OHC_N_LOAD_TOOL ? !s->tool_attempted : !s->daemon_attempted))return false;
    const inventory inv=read_inventory(s->stack->authenticated_program,end);
    if(inv.stack!=OHC_N_ABSENT || inv.helpers!=OHC_N_ABSENT || inv.mutator ||
       read_job(OHC_T_JOB_STACK,end).registration!=OHC_N_ABSENT ||
       read_job(OHC_T_JOB_LEGACY_RECOVERY,end).registration!=OHC_N_ABSENT)return release_unconfirmed(turn,"INVENTORY_CHECK");
    if(!ohc_observer_recovery_live(s->channel))return release_unconfirmed(turn,"PEER_CHECK");
    if(!recovery_namespace(s))return release_unconfirmed(turn,"NAMESPACE_RECHECK");
    const int64_t now=ohc_lease_now();
    if(now<0 || end<=now || end-now<OHC_RECOVERY_COMMAND_MS+OHC_RECOVERY_REAP_MS+OHC_RECOVERY_ACK_MS)
        return release_unconfirmed(turn,"COMMAND_BUDGET");
    if(effect==OHC_N_UNLOAD_DAEMON)s->daemon_attempted=true;
    if(effect==OHC_N_UNLOAD_TOOL)s->tool_attempted=true;
    bool settled;
    const bool confirmed=ohc_native_fixed_recovery_command(effect,end-OHC_RECOVERY_ACK_MS,&settled);
    s->command_unsettled=!settled;
    return confirmed || release_unconfirmed(turn,"COMMAND_UNCONFIRMED");
}

static bool guard_exited(const recovery_service *s) {
    /* Signal zero verifies absence only. PID reuse denies takeover. */
    return kill((pid_t)s->guard_pid,0)<0 && errno==ESRCH;
}
static bool takeover(recovery_service *s,int64_t end) {
    bool loaded_tool=false,loaded_daemon=false,settled;
    while(within(end)) {
        ohc_recovery_record r;
        if(guard_exited(s) && recovery_namespace(s) &&
           ohc_recovery_journal_inspect(s->directory,&r)==OHC_R_OUTSTANDING &&
           ohc_native_bindings_equal(&r.binding,&s->channel->binding) &&
           !memcmp(r.guard_incarnation,s->channel->guard,sizeof(r.guard_incarnation)) && original_baseline(s,&r)) {
            /* No activation could cross a still-blocked grant. Independently
             * require the original Guard, daemon and session listener absent. */
            if(!r.stack_transport_blocked && !safe_after_private_stack(s,&r))return false;
            /* Retain the original journal. A crash repair cannot manufacture
             * a clean direct-child reap or a normal Guard FINAL receipt. */
            const int64_t sample_end=slice(end,OHC_OBSERVER_WINDOW_MS);
            const inventory inv=read_inventory(s->stack->authenticated_program,sample_end);
            if(inv.stack==OHC_N_ABSENT && inv.helpers==OHC_N_ABSENT && !inv.mutator &&
               read_job(OHC_T_JOB_STACK,sample_end).registration==OHC_N_ABSENT &&
               read_job(OHC_T_JOB_LEGACY_RECOVERY,sample_end).registration==OHC_N_ABSENT) {
                if(clean_baseline(s,sample_end))return true;
                const job tool=read_job(OHC_T_JOB_TOOL,sample_end),daemon=read_job(OHC_T_JOB_DAEMON,sample_end);
                if(s->baseline==OHC_N_PRESENT && tool.registration!=OHC_N_UNKNOWN &&
                   daemon.registration!=OHC_N_UNKNOWN && guard_exited(s) && recovery_namespace(s)) {
                    if(tool.registration==OHC_N_ABSENT && s->tool_attempted && !loaded_tool) {
                        loaded_tool=true;
                        if(!ohc_native_fixed_recovery_command(OHC_N_LOAD_TOOL,end,&settled))return false;
                    } else if(tool.registration==OHC_N_PRESENT && daemon.registration==OHC_N_ABSENT &&
                              s->daemon_attempted && !loaded_daemon) {
                        loaded_daemon=true;
                        if(!ohc_native_fixed_recovery_command(OHC_N_LOAD_DAEMON,end,&settled))return false;
                    }
                }
            }
        }
        const struct timespec delay={.tv_nsec=50000000};
        (void)nanosleep(&delay,NULL);
    }
    return false;
}

bool ohc_target_recovery_service(ohc_observer_channel *channel,int directory,
    const ohc_target_private_stack *stack,ohc_native_presence baseline,uint32_t guard_pid) {
    if(!channel || !channel->active || !channel->on_demand || !channel->verify_peer || channel->last_query ||
       directory<0 || !private_stack_valid(stack) || !stack->namespace_clean || !guard_pid ||
       guard_pid>INT32_MAX || channel->binding.launch.guard_token[5]!=guard_pid ||
       (baseline!=OHC_N_PRESENT && baseline!=OHC_N_ABSENT))return false;
    const int64_t work_end=channel->binding.launch.deadline;
    if(work_end>INT64_MAX-60000)return false;
    const int64_t end=work_end+60000;
    recovery_service s={.observations={.service_owned=true},.channel=channel,.stack=stack,
        .baseline=baseline,.directory=directory,.guard_pid=guard_pid};
    ohc_observer_channel original=*channel;
    uint8_t turn=0;
    while(ohc_observer_recovery_wait(channel,end,&turn) && turn) {
        if(s.observations.final_sent)break;
        if(turn=='O') {
            if(!s.ready || !ohc_target_recovery_serve_next(&s.observations,channel,end,directory,stack))break;
            continue;
        }
        int64_t turn_end;
        if(turn!=OHC_RECOVERY_TURN_REQUEST || !ohc_observer_recovery_accept(channel,&turn,end,&turn_end))break;
        if(!service_turn(&s,turn,turn_end))break;
        if(!ohc_observer_recovery_ack(channel,turn,turn_end)) {
            (void)release_unconfirmed(turn,"ACK_UNCONFIRMED");
            break;
        }
    }
    if(s.observations.final_sent) {
        ohc_recovery_record r;
        if(!turn && ohc_recovery_journal_read_bound(directory,&original.binding,original.guard,&r) &&
           r.state==OHC_N_RESTORED && !r.intent && original_baseline(&s,&r))return true;
    }
    ohc_observer_channel_close(channel);
    s.channel=&original;
    /* Keep the journal fenced if the direct command child was not reaped. */
    return !s.command_unsettled && s.observations.armed && takeover(&s,end);
}
#endif

static bool read_prearm_transaction(void *context,int64_t end,ohc_target_recovery_transaction *out) {
    return read_journal_transaction(context,end,out) && out->phase==OHC_OBSERVE_PREARM;
}

bool ohc_target_recovery_serve_prearm_unprovisioned(ohc_observer_channel *channel,int64_t idle_limit,int directory) {
    if(!channel || !channel->active || !channel->on_demand || !channel->verify_peer || directory<0)return false;
    journal_transaction_source source={channel,directory,0};
    target_context ctx={.binding=channel->binding,.unprovisioned_prearm=true,
        .transaction_source=read_prearm_transaction,.source_context=&source};
    memcpy(ctx.guard,channel->guard,sizeof(ctx.guard));
    return ohc_observer_channel_serve(channel,idle_limit,collect,&ctx);
}

bool ohc_target_recovery_serve_journal(ohc_observer_channel *channel,int64_t idle_limit,
    int recovery_directory,int64_t observed_cleanup_at,const ohc_target_private_stack *stack) {
    if(recovery_directory<0)return false;
    journal_transaction_source source={channel,recovery_directory,observed_cleanup_at};
    return ohc_target_recovery_serve_bound(channel,idle_limit,read_journal_transaction,&source,stack);
}

bool ohc_target_recovery_serve_on_demand(ohc_observer_channel *channel,int64_t idle_limit,
    const ohc_target_recovery_transaction *transaction,const ohc_target_private_stack *stack) {
    if(!channel || !channel->active || !channel->on_demand || !transaction || !private_stack_valid(stack))return false;
    target_context ctx={.binding=channel->binding,.transaction=*transaction,.private_stack=stack};
    memcpy(ctx.guard,channel->guard,sizeof(ctx.guard));
    return ohc_observer_channel_serve(channel,idle_limit,collect,&ctx);
}

#endif /* !OHC_DEMO_LOCAL_OBSERVER */

#if defined(__APPLE__) && !defined(OHC_TARGET_RECOVERY_TEST_LINK)
#include <errno.h>
#include <fcntl.h>
#if __has_include(<libproc.h>) && !defined(OHC_TARGET_LIBPROC_OPAQUE_TEST)
#include <libproc.h>
#define OHC_TARGET_HAS_LIBPROC 1
#else
/* Apple xnu-8019.80.24 libproc.h/libproc.c declare these opaque-buffer APIs
 * for iPhoneOS. Weak imports preserve refusal when the target lacks them.
 * No kernel process structure or numeric proc-info flavor is guessed here. */
extern int proc_listallpids(void *,int) __attribute__((weak_import));
extern int proc_pidpath(int,void *,uint32_t) __attribute__((weak_import));
#endif
#include <mach/message.h>
#include <poll.h>
#include <signal.h>
#include <spawn.h>
#ifdef OHC_TARGET_HAS_LIBPROC
#include <sys/proc.h>
#endif
#include <sys/socket.h>
#include <sys/un.h>
#include <sys/wait.h>
#include <unistd.h>
#define FIXED_PRINT "/var/jb/usr/bin/launchctl"

static int remaining(int64_t end) {
    int64_t now=ohc_lease_now();
    return now<0 || now>=end?0:(end-now>INT_MAX?INT_MAX:(int)(end-now));
}
static bool ready(int fd,short events,int64_t end) {
    struct pollfd p={fd,events,0};
    int ms;
    while((ms=remaining(end))>0) {
        int rc=poll(&p,1,ms);
        if(rc<0 && errno==EINTR)continue;
        return rc==1 && (p.revents&events) && within(end);
    }
    return false;
}

/* All child handling is private to the dedicated observer; in particular the
 * only possible signal is to its still-waitable launchctl print subprocess. */
static pid_t pending_print;
static bool print_stdout_end(int fd,ohc_t_job_output *out,int64_t end) {
    while(within(end) && out->size<sizeof(out->bytes)) {
        ssize_t n=read(fd,out->bytes+out->size,sizeof(out->bytes)-out->size);
        if(n>0){out->size+=(size_t)n;continue;}
        if(n==0)return true;
        if(errno==EINTR)continue;
        if(errno!=EAGAIN && errno!=EWOULDBLOCK)return false;
        struct pollfd p={fd,POLLIN,0};
        int rc=poll(&p,1,remaining(end));
        if(rc<0 && errno==EINTR)continue;
        if(rc!=1 || !(p.revents&(POLLIN|POLLHUP)))return false;
    }
    return false;
}
bool ohc_t_os_job(unsigned which,int64_t end,ohc_t_job_output *out) {
    struct stat executable;
    if(which>OHC_T_JOB_START || geteuid()!=0 || !within(end) || stat(FIXED_PRINT,&executable) ||
       !S_ISREG(executable.st_mode) || executable.st_uid!=0 || (executable.st_mode&(S_IWGRP|S_IWOTH)))return false;
    struct sigaction sig;
    if(sigaction(SIGCHLD,NULL,&sig) || sig.sa_handler!=SIG_DFL || (sig.sa_flags&SA_NOCLDWAIT))return false;
    if(pending_print>0) {
        if(waitpid(pending_print,NULL,WNOHANG)!=pending_print)return false;
        pending_print=0;
    }
    pid_t child=0;
    int pair[2];
    if(pipe(pair))return false;
    bool ok=false;
    if(pair[0]<3 || pair[1]<3 || fcntl(pair[0],F_SETFL,O_NONBLOCK) ||
       fcntl(pair[0],F_SETFD,FD_CLOEXEC) || fcntl(pair[1],F_SETFD,FD_CLOEXEC))goto close_pipe;
    posix_spawnattr_t attrs;
    posix_spawn_file_actions_t actions;
    if(posix_spawnattr_init(&attrs))goto close_pipe;
    if(posix_spawn_file_actions_init(&actions))goto destroy_attrs;
    char *const argv[]={FIXED_PRINT,"print",(char *)targets[which],NULL};
    char *const env[]={"LC_ALL=C",NULL};
    ok=!posix_spawnattr_setflags(&attrs,POSIX_SPAWN_CLOEXEC_DEFAULT) &&
        !posix_spawn_file_actions_addopen(&actions,STDIN_FILENO,"/dev/null",O_RDONLY,0) &&
        !posix_spawn_file_actions_adddup2(&actions,pair[1],STDOUT_FILENO) &&
        !posix_spawn_file_actions_adddup2(&actions,pair[1],STDERR_FILENO) && within(end) &&
        !posix_spawn(&child,argv[0],&actions,&attrs,argv,env);
    (void)posix_spawn_file_actions_destroy(&actions);
destroy_attrs:
    (void)posix_spawnattr_destroy(&attrs);
close_pipe:
    (void)close(pair[1]);
    if(ok)ok=print_stdout_end(pair[0],out,end);
    (void)close(pair[0]);
    if(child<=0)return false;
    int status=0;
    while(ok && within(end)) {
        pid_t got=waitpid(child,&status,WNOHANG);
        if(got==child) {
            if(!WIFEXITED(status) || !within(end))return false;
            out->status=WEXITSTATUS(status);return true;
        }
        if(got<0 && errno!=EINTR)return false;
        (void)poll(NULL,0,1);
    }
    pid_t got=waitpid(child,NULL,WNOHANG);
    if(got==0) {
        (void)kill(child,SIGKILL);
        if(waitpid(child,NULL,WNOHANG)!=child)pending_print=child;
    } else if(got<0 && errno==EINTR)pending_print=child;
    return false;
}
bool ohc_t_os_pids(uint32_t out[OHC_T_PID_LIMIT],size_t *count,int64_t end) {
    if(!out || !count)return false;
    *count=0;
#ifndef OHC_TARGET_HAS_LIBPROC
    if(!proc_listallpids)return false;
#endif
    if(geteuid()!=0 || !within(end))return false;
    pid_t pids[OHC_T_PID_LIMIT];
    int n=proc_listallpids(pids,sizeof(pids));
    if(n<=0 || n>=OHC_T_PID_LIMIT || !within(end))return false;
    for(size_t i=0;i<(size_t)n;i++) {
        if(pids[i]<0)return false;
        if(pids[i]>0)out[(*count)++]=(uint32_t)pids[i]; /* kernel PID 0 is not an executable */
    }
    return true;
}
static bool path_length(const char *s,int got) {
    return got>0 && got<OHC_T_PATH_BYTES-1 && strnlen(s,OHC_T_PATH_BYTES)==(size_t)got && *s=='/';
}
bool ohc_t_os_path(uint32_t pid,char out[OHC_T_PATH_BYTES],int64_t end) {
#ifndef OHC_TARGET_HAS_LIBPROC
    if(!proc_pidpath)return false;
#endif
    if(!out || !pid)return false;
    return within(end) && pid<=INT_MAX && path_length(out,proc_pidpath((int)pid,out,OHC_T_PATH_BYTES)) && within(end);
}
#ifdef OHC_TARGET_HAS_LIBPROC
bool ohc_t_os_process(uint32_t pid,int64_t end,ohc_t_process *out) {
    struct proc_bsdinfo b;
    if(!within(end) || pid>INT_MAX || proc_pidinfo((int)pid,PROC_PIDTBSDINFO,0,&b,sizeof(b))!=sizeof(b) ||
       b.pbi_pid!=pid || b.pbi_status==0 || b.pbi_status==SZOMB || !within(end))return false;
    *out=(ohc_t_process){b.pbi_pid,b.pbi_ppid,b.pbi_uid,b.pbi_start_tvsec,b.pbi_start_tvusec};
    return true;
}
bool ohc_t_os_stack_path(char out[OHC_T_PATH_BYTES],int64_t end) {
    struct stat s;
    return within(end) && realpath(OHC_T_STACK_PROGRAM,out) && !stat(out,&s) && S_ISREG(s.st_mode) &&
        s.st_uid==0 && !(s.st_mode&(S_IWGRP|S_IWOTH)) && within(end);
}

/* This endpoint must be independently daemon-owned, NOT a launchd listening
 * descriptor. Otherwise even connecting to issue GET_STATE could start a job.
 * Root is trusted not to replace/reconfigure the fixed endpoint concurrently;
 * a normal unprivileged process cannot replace a root-owned socket here. */
static bool endpoint(struct stat *s) {
    char dir[PATH_MAX];struct stat d;
    return realpath("/tmp",dir) && !strcmp(dir,"/private/tmp") && !lstat(dir,&d) && S_ISDIR(d.st_mode) &&
        d.st_uid==0 && (!(d.st_mode&(S_IWGRP|S_IWOTH)) || (d.st_mode&S_ISVTX)) &&
        !lstat(OHC_T_SOCKET,s) && S_ISSOCK(s->st_mode) && s->st_uid==0;
}
static int listeners(uint32_t pid,int64_t end) {
    struct proc_fdinfo fds[4096];
    if(!within(end) || pid>INT_MAX)return -1;
    int n=proc_pidinfo((int)pid,PROC_PIDLISTFDS,0,fds,sizeof(fds)),found=0;
    if(n<=0 || (size_t)n>=sizeof(fds) || (size_t)n%sizeof(*fds))return -1;
    for(size_t i=0;i<(size_t)n/sizeof(*fds);i++) {
        if(!within(end))return -1;
        if(fds[i].proc_fdtype!=PROX_FDTYPE_SOCKET)continue;
        struct socket_fdinfo fd;
        if(proc_pidfdinfo((int)pid,fds[i].proc_fd,PROC_PIDFDSOCKETINFO,&fd,sizeof(fd))!=sizeof(fd))return -1;
        const struct socket_info *s=&fd.psi;
        if(s->soi_family!=AF_UNIX || s->soi_kind!=SOCKINFO_UN || s->soi_type!=SOCK_STREAM ||
           !(s->soi_options&SO_ACCEPTCONN))continue;
        const struct sockaddr_un *a=&s->soi_proto.pri_un.unsi_addr.ua_sun;
        if(a->sun_family!=AF_UNIX || a->sun_len>sizeof(*a) || a->sun_len<=offsetof(struct sockaddr_un,sun_path))continue;
        size_t cap=(size_t)a->sun_len-offsetof(struct sockaddr_un,sun_path);
        size_t len=strnlen(a->sun_path,cap);
        if((len==sizeof(OHC_T_SOCKET)-1 && !memcmp(a->sun_path,OHC_T_SOCKET,len)) ||
           (len==sizeof("/private" OHC_T_SOCKET)-1 && !memcmp(a->sun_path,"/private" OHC_T_SOCKET,len)))found++;
    }
    return within(end)?found:-1;
}
int ohc_t_os_connect(uint32_t pid,int64_t end) {
    struct stat before,after;
    if(!within(end) || !endpoint(&before) || listeners(1,end)!=0 || listeners(pid,end)!=1 || !within(end))return -1;
    int fd=socket(AF_UNIX,SOCK_STREAM,0),one=1;
    if(fd<0)return -1;
    struct sockaddr_un a={.sun_len=sizeof(a),.sun_family=AF_UNIX,.sun_path=OHC_T_SOCKET};
    if(fcntl(fd,F_SETFD,FD_CLOEXEC) || fcntl(fd,F_SETFL,O_NONBLOCK) ||
       setsockopt(fd,SOL_SOCKET,SO_NOSIGPIPE,&one,sizeof(one)) || !within(end))goto fail;
    if(connect(fd,(struct sockaddr *)&a,sizeof(a))) {
        int e=0;socklen_t n=sizeof(e);
        if(errno!=EINPROGRESS || !ready(fd,POLLOUT,end) || getsockopt(fd,SOL_SOCKET,SO_ERROR,&e,&n) ||
           n!=sizeof(e) || e)goto fail;
    }
    if(!endpoint(&after) || before.st_dev!=after.st_dev || before.st_ino!=after.st_ino || !within(end))goto fail;
    return fd;
fail:
    (void)close(fd);return -1;
}
bool ohc_t_os_peer(int fd,int64_t end,ohc_t_peer *out) {
#if defined(LOCAL_PEERTOKEN)
    audit_token_t tok;socklen_t n=sizeof(tok);
    uid_t uid;gid_t gid;
    if(!within(end) || getpeereid(fd,&uid,&gid) || getsockopt(fd,SOL_LOCAL,LOCAL_PEERTOKEN,&tok,&n) ||
       n!=sizeof(tok) || uid!=tok.val[1] || gid!=tok.val[2] || !tok.val[5] || !tok.val[7] ||
       !path_length(out->path,proc_pidpath_audittoken(&tok,out->path,sizeof(out->path))) || !within(end))return false;
    out->uid=uid;out->pid=tok.val[5];out->version=tok.val[7];return true;
#else
    (void)fd;(void)end;(void)out;return false;
#endif
}
#else
/* Typed process/listener inspection remains unavailable without the real
 * header. The private collector uses complete opaque-buffer inventory plus
 * its separately authenticated endpoint verifier. Shared OFF stays unknown. */
bool ohc_t_os_process(uint32_t pid,int64_t end,ohc_t_process *out) {
    (void)pid;(void)end;(void)out;return false;
}
bool ohc_t_os_stack_path(char out[OHC_T_PATH_BYTES],int64_t end) {
    (void)out;(void)end;return false;
}
int ohc_t_os_connect(uint32_t pid,int64_t end) {(void)pid;(void)end;return -1;}
bool ohc_t_os_peer(int fd,int64_t end,ohc_t_peer *out) {
    (void)fd;(void)end;(void)out;return false;
}
#endif
bool ohc_t_os_io(int fd,void *data,size_t size,bool sending,int64_t end) {
    unsigned char *p=data;
    while(size && within(end)) {
        ssize_t n=sending?send(fd,p,size,0):recv(fd,p,size,0);
        if(n>0){p+=n;size-=(size_t)n;continue;}
        if(n<0 && errno==EINTR)continue;
        if(n<0 && (errno==EAGAIN || errno==EWOULDBLOCK) && ready(fd,sending?POLLOUT:POLLIN,end))continue;
        return false;
    }
    return size==0 && within(end);
}
void ohc_t_os_close(int fd) {(void)close(fd);}
#elif !defined(OHC_TARGET_RECOVERY_TEST_LINK)
#error "Target recovery collector requires Darwin or a separately linked OS fixture"
#endif
