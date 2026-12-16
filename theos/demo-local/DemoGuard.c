#include "DemoDarwin.h"
#include "DemoLifecycle.h"
#include "DemoOwnerBoot.h"
#include "DemoHotspotRecovery.h"
#include "DemoHotspotNetwork.h"
#define OHC_FE35_GUARD_INBOUND_DIAGNOSTICS 1
#include "../Fe35InboundStage.h"
/* Only the observer API is enabled here. Its implementation is a separate
 * executable with independent process/launchd observation. */
#define OHC_DEMO_LOCAL_OBSERVER 1
#include "../scan-owner/ScanTargetRecoveryFacts.h"
#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/file.h>
#include <sys/resource.h>
#include <sys/stat.h>
#include <sys/socket.h>
#include <sys/wait.h>
#include <unistd.h>
#include <syslog.h>

#define SERVICE "/var/jb/usr/bin/launchctl"
#define APPLE_DAEMON "/System/Library/LaunchDaemons/com.apple.bluetoothd.plist"
#define APPLE_TOOL "/System/Library/LaunchDaemons/com.apple.BlueTool.plist"
#define APPLE_LE "/System/Library/LaunchDaemons/com.apple.BTServer.le.plist"
#define P1_ROOT "/var/jb/var/db/openhc-owner-candidate"
#define DIAGNOSTIC_FILE "bluetooth-diagnostics.log"
enum { DIAGNOSTIC_LIMIT=4096, SESSION_DIAGNOSTIC_LIMIT=2048, SUMMARY_RESERVE=512 };
enum { OWNER_RESULT_RESERVE=320 };
enum { BLUETOOTH_SAMPLE_MS=6000 };

enum { HOTSPOT_TEST_JOURNAL_VERSION=4 };

typedef struct {
    uint32_t magic, version, daemon_intent, private_off;
    uint64_t generation;
    uint32_t hotspot, reserved;
} demo_journal;
#define DEMO_JOURNAL_V1_SIZE offsetof(demo_journal,hotspot)
_Static_assert(DEMO_JOURNAL_V1_SIZE==24 && sizeof(demo_journal)==32,"Demo journal layout");

typedef struct {
    bool sampled;
    int observer_error;
    int64_t elapsed_ms;
    ohc_hotspot_facts facts;
} hotspot_baseline_sample;

typedef struct {
    int app, directory, lock, p1_directory, p1_lock, daemon_channel, owner_channel;
    pid_t daemon, owner;
    int error, status, daemon_status;
    bool cancelled, recovering, daemon_ready, daemon_reaped, diagnostic_ready, inbound_reported;
    bool owner_result_reported;
    int64_t deadline, hotspot_deadline, hotspot_next_discovery;
    bool hotspot_startup, hotspot_record_failed, hotspot_helper_stuck, network_configured;
    bool hotspot_prepared, hotspot_borrowed, hotspot_test;
    bool hotspot_test_disassociate_possible;
    demo_test_radio hotspot_test_radio;
    bool hotspot_observer_radio_reported;
    bool hotspot_recovery_off_requested;
    unsigned hotspot_pre_off_mis;
    hotspot_baseline_sample hotspot_baseline; /* Startup diagnostic only, not durable. */
    demo_journal journal;
    demo_network_input network; /* Session memory only; never part of pending. */
} demo_guard;

static volatile sig_atomic_t interrupted;
static void on_signal(int sig) {(void)sig;interrupted=1;}
static void close_fd(int *fd) {if(*fd>=0)close(*fd);*fd=-1;}
static bool event(demo_guard *,ohc_demo_stage,int,int);
static bool prepare_hotspot(demo_guard *);

/* Cancellation is observed during every bounded startup wait. Identity is
 * checked again for each command, including Stop on an established session. */
static bool cancelled(demo_guard *g) {
    if(g->recovering)return false;
    if(interrupted || !demo_parent_is(OHC_DEMO_LAUNCHER) || demo_now()>=g->deadline)
        g->cancelled=true;
    struct pollfd item={g->app,POLLIN,0};
    if(g->app>=0 && poll(&item,1,0)>0) {
        char command;
        ssize_t n=recv(g->app,&command,1,0);
        if(n==0)g->error=ECANCELED;
        else if(n<0 && (errno==EAGAIN || errno==EINTR))return g->cancelled;
        else if(n<0 || !demo_command_allowed(demo_app_peer(g->app),OHC_DEMO_STOP_BYTE,command))g->error=EPERM;
        else g->error=ECANCELED;
        g->cancelled=true;
    }
    if(g->cancelled && !g->error)g->error=ECANCELED;
    return g->cancelled;
}

static int read_exact(demo_guard *g,int fd,void *bytes,size_t count,int64_t end,bool startup) {
    size_t used=0;
    while(used<count) {
        if(startup && cancelled(g))return ECANCELED;
        if(demo_now()>=end)return ETIMEDOUT;
        int ready=demo_poll(fd,POLLIN,demo_now()+50<end?demo_now()+50:end);
        if(ready==0)continue;
        if(ready<=0)return errno;
        ssize_t n=read(fd,(char *)bytes+used,count-used);
        if(n<0 && (errno==EINTR || errno==EAGAIN))continue;
        if(n<=0)return n==0?EPIPE:errno;
        used+=(size_t)n;
    }
    return 0;
}

static int secure_lock(int directory,const char *name) {
    int fd=openat(directory,name,O_CREAT|O_RDWR|O_NOFOLLOW|O_CLOEXEC|O_NONBLOCK,0600);
    if(fd<0)return -1;
    struct stat st,named;
    if(!fstat(fd,&st) && S_ISREG(st.st_mode) && st.st_uid==0 &&
       (st.st_mode&07777)==0600 && st.st_nlink==1 &&
       !flock(fd,LOCK_EX|LOCK_NB) && !fstatat(directory,name,&named,AT_SYMLINK_NOFOLLOW) &&
       st.st_dev==named.st_dev && st.st_ino==named.st_ino)return fd;
    int error=errno?errno:EPERM;close(fd);errno=error;return -1;
}

static bool take(void *context) {
    demo_guard *g=context;
    g->lock=secure_lock(g->directory,"guard.lock");
    if(g->lock<0) {g->error=errno;return false;}
    if(mkdir(P1_ROOT,0700) && errno!=EEXIST)goto failed;
    g->p1_directory=open(P1_ROOT,O_RDONLY|O_DIRECTORY|O_NOFOLLOW|O_CLOEXEC);
    struct stat st;
    if(g->p1_directory<0 || fstat(g->p1_directory,&st))goto failed;
    if(!S_ISDIR(st.st_mode) || st.st_uid!=0 || (st.st_mode&07777)!=0700) {errno=EPERM;goto failed;}
    g->p1_lock=secure_lock(g->p1_directory,"start.lock");
    if(g->p1_lock<0)goto failed;
    return true;
failed:
    g->error=errno?errno:EPERM;
    close_fd(&g->p1_lock);close_fd(&g->p1_directory);close_fd(&g->lock);
    return false;
}
static void release(void *context) {
    demo_guard *g=context;
    close_fd(&g->p1_lock);close_fd(&g->p1_directory);close_fd(&g->lock);
}

/* Existence itself is a recovery fence. Atomic rename and directory fsync
 * preserve it across short writes or crashes at any journal transition. */
static bool persist(demo_guard *g) {
    int fd=openat(g->directory,"pending.next",O_WRONLY|O_CREAT|O_EXCL|O_NOFOLLOW|O_CLOEXEC,0600);
    if(fd<0) {g->error=errno;return false;}
    struct stat st;
    const size_t size=g->journal.version==1?DEMO_JOURNAL_V1_SIZE:sizeof(g->journal);
    bool ok=!fstat(fd,&st) && S_ISREG(st.st_mode) && st.st_uid==0 && st.st_nlink==1 &&
        (st.st_mode&07777)==0600 && write(fd,&g->journal,size)==(ssize_t)size && !fsync(fd);
    int error=errno;
    close(fd);
    if(ok)ok=!renameat(g->directory,"pending.next",g->directory,"pending") && !fsync(g->directory);
    if(!ok)g->error=errno?errno:(error?error:EIO);
    return ok;
}

static int journal_read(demo_guard *g) {
    struct stat pending;
    /* A temp file without the rename cannot have granted an effect. If an
     * older committed record exists it remains the precise conservative floor. */
    if(!fstatat(g->directory,"pending.next",&pending,AT_SYMLINK_NOFOLLOW)) {
        if(!g->recovering || !S_ISREG(pending.st_mode) || pending.st_uid!=0 ||
           pending.st_nlink!=1 || (pending.st_mode&07777)!=0600)return EIO;
        if(unlinkat(g->directory,"pending.next",0) || fsync(g->directory))return errno;
    }else if(errno!=ENOENT)return errno;
    int fd=openat(g->directory,"pending",O_RDONLY|O_NOFOLLOW|O_CLOEXEC|O_NONBLOCK);
    if(fd<0)return errno;
    demo_journal journal={0};
    bool ok=!fstat(fd,&pending) && S_ISREG(pending.st_mode) && pending.st_uid==0 &&
        (pending.st_mode&07777)==0600 && pending.st_nlink==1 &&
        (pending.st_size==DEMO_JOURNAL_V1_SIZE || pending.st_size==sizeof(journal)) &&
        read(fd,&journal,(size_t)pending.st_size)==pending.st_size &&
        journal.magic==0x4f484344 && journal.generation && journal.generation<=INT64_MAX &&
        journal.daemon_intent<=1 && journal.private_off<=1 &&
        ((journal.version==1 && pending.st_size==DEMO_JOURNAL_V1_SIZE) ||
         /* v2 ARMED meant ON may have happened; preserve that conservative meaning. */
         (journal.version==2 && pending.st_size==sizeof(journal) && !journal.reserved &&
          (journal.daemon_intent || !journal.private_off) &&
          (journal.hotspot==1 || journal.hotspot==2)) ||
         /* v3 separates prepared OFF baseline from durable ON intent. */
         ((journal.version==3 || journal.version==HOTSPOT_TEST_JOURNAL_VERSION) &&
          pending.st_size==sizeof(journal) && !journal.reserved &&
          (journal.version==3?(journal.daemon_intent || !journal.private_off):
           (!journal.daemon_intent && !journal.private_off)) &&
          (journal.hotspot==DEMO_HOTSPOT_PREPARED || journal.hotspot==DEMO_HOTSPOT_ARMED ||
           journal.hotspot==DEMO_HOTSPOT_OFF_ATTEMPTED || journal.hotspot==DEMO_HOTSPOT_ON_ABORTED)));
    close(fd);
    if(!ok)return EIO;
    if(journal.version==2) {
        if(journal.hotspot==1)journal.hotspot=DEMO_HOTSPOT_ARMED;
        else if(journal.hotspot==2)journal.hotspot=DEMO_HOTSPOT_OFF_ATTEMPTED;
        journal.version=3;
    }
    g->journal=journal;
    return 0;
}

static int sample_until(demo_guard *g,ohc_demo_bluetooth_sample *out,bool startup,int64_t limit) {
    *out=(ohc_demo_bluetooth_sample){.reason=OHC_DEMO_OBS_TRANSPORT};
    int pair[2];
    if(demo_socketpair(pair))return errno;
    pid_t observer=0;
    const char *const argv[]={OHC_DEMO_OBSERVER,NULL};
    demo_fd_map map={pair[1],3};
    int error=demo_spawn(OHC_DEMO_OBSERVER,argv,&map,1,&observer);
    close(pair[1]);
    int result=0,status=0;
    int64_t end=demo_now()+BLUETOOTH_SAMPLE_MS;
    if(limit<end)end=limit;
    if(!error)error=read_exact(g,pair[0],&result,sizeof(result),end,startup);
    if(!error)error=read_exact(g,pair[0],out,sizeof(*out),end,startup);
    close(pair[0]);
    if(!error)error=demo_wait(&observer,&status,end);
    if(observer>0)(void)demo_terminate(&observer,demo_now()+1000);
    if(error || (!result && (!WIFEXITED(status) || WEXITSTATUS(status)))) {
        *out=(ohc_demo_bluetooth_sample){.reason=OHC_DEMO_OBS_TRANSPORT};
        return error?error:EIO;
    }
    return result;
}

static int sample(demo_guard *g,ohc_demo_bluetooth_sample *out,bool startup) {
    return sample_until(g,out,startup,INT64_MAX);
}

enum { BLOCK_DAEMON_JOB=1, BLOCK_TOOL_JOB=2, BLOCK_LE_JOB=4, BLOCK_APPLE_PROCESS=8, BLOCK_PRIVATE_PROCESS=16, BLOCK_LE_RUNNING=32 };
static unsigned blockers(const ohc_demo_bluetooth_sample *s,ohc_native_presence apple) {
    return (s->daemon_job!=apple?BLOCK_DAEMON_JOB:0) |
        (s->tool_job!=apple?BLOCK_TOOL_JOB:0) | (s->le_job!=apple?BLOCK_LE_JOB:0) |
        (s->apple_processes!=apple?BLOCK_APPLE_PROCESS:0) |
        (s->private_processes!=OHC_N_ABSENT?BLOCK_PRIVATE_PROCESS:0) |
        (apple==OHC_N_PRESENT && !s->le_running?BLOCK_LE_RUNNING:0);
}
static bool baseline(const ohc_demo_bluetooth_sample *s) {return !blockers(s,OHC_N_PRESENT);}

static bool diagnostic_file_ok(const struct stat *st) {
    return S_ISREG(st->st_mode) && st->st_uid==0 && st->st_nlink==1 && (st->st_mode&07777)==0600;
}

/* Call under the existing Guard lock, using its verified private directory FD. */
static int open_diagnostic(int directory,bool create,off_t *size) {
    const int flags=O_WRONLY|O_APPEND|O_NOFOLLOW|O_CLOEXEC|O_NONBLOCK;
    int fd=-1;
    struct stat named,opened;
    if(!fstatat(directory,DIAGNOSTIC_FILE,&named,AT_SYMLINK_NOFOLLOW)) {
        if(!diagnostic_file_ok(&named))return -1;
        fd=openat(directory,DIAGNOSTIC_FILE,flags);
    }else if(create && errno==ENOENT) {
        fd=openat(directory,DIAGNOSTIC_FILE,flags|O_CREAT|O_EXCL,0600);
    }
    if(fd<0)return -1;
    if(fstat(fd,&opened) || !diagnostic_file_ok(&opened) ||
       fstatat(directory,DIAGNOSTIC_FILE,&named,AT_SYMLINK_NOFOLLOW) ||
       !diagnostic_file_ok(&named) || opened.st_dev!=named.st_dev || opened.st_ino!=named.st_ino) {
        close(fd);return -1;
    }
    *size=opened.st_size;
    return fd;
}

static void reset_diagnostic(demo_guard *g) {
    const int saved=errno;
    off_t size;
    int fd=open_diagnostic(g->directory,true,&size);
    g->diagnostic_ready=false;
    if(fd>=0) {
        g->diagnostic_ready=!ftruncate(fd,0);
        close(fd);
    }
    errno=saved;
}

/* A fresh session resets the capture. Recovery only appends, with space
 * reserved by the lower session cap. The FD never outlives a report. */
static void report_diagnostic_with_reserve(demo_guard *g,char *line,int length,size_t capacity,
    bool summary,off_t extra_reserve) {
    const int saved=errno;
    if(length>0 && (size_t)length<capacity) {
        if(summary)syslog(LOG_NOTICE,"%s",line);
        if(g->diagnostic_ready) {
            /* Stage lines never consume the remaining space reserved for summaries. */
            const off_t cap=g->recovering?DIAGNOSTIC_LIMIT:SESSION_DIAGNOSTIC_LIMIT;
            const off_t limit=summary?cap:cap-SUMMARY_RESERVE-extra_reserve;
            off_t size;
            int fd=open_diagnostic(g->directory,g->recovering,&size);
            if(fd>=0) {
                struct rlimit file_limit;
                if(size>=0 && size<=limit && length+1<=limit-size &&
                   !getrlimit(RLIMIT_FSIZE,&file_limit) && (rlim_t)(size+length+1)<=file_limit.rlim_cur) {
                    line[length]='\n';
                    ssize_t written=write(fd,line,(size_t)length+1);
                    if(written!=length+1) {
                        /* A dropped stage line must not disable subsequent summaries
                         * if the file still ends at its previous complete line. */
                        if((written>0 && ftruncate(fd,size)) || summary)g->diagnostic_ready=false;
                    }
                }
                close(fd);
            }
        }
    }
    errno=saved;
}
static void report_diagnostic(demo_guard *g,char *line,int length,size_t capacity,bool summary) {
    /* Earlier stage lines cannot crowd out the configured Owner completion.
     * Recovery summaries retain their original reserve. */
    report_diagnostic_with_reserve(g,line,length,capacity,summary,
        (g->network_configured || g->hotspot_next_discovery>0) && !g->owner_result_reported?OWNER_RESULT_RESERVE:0);
}
static void report_hotspot_diagnostic(demo_guard *g,char *line,int length,size_t capacity) {
    report_diagnostic_with_reserve(g,line,length,capacity,false,OWNER_RESULT_RESERVE);
}

static bool diagnostic_event(ohc_demo_stage stage,int error) {
    return error || stage==OHC_DEMO_STAGE_STOPPING || stage==OHC_DEMO_STAGE_PRIVATE_OFF ||
        stage==OHC_DEMO_STAGE_BASELINE_CHECK || stage==OHC_DEMO_STAGE_IDLE ||
        stage==OHC_DEMO_STAGE_RECOVERY_REQUIRED;
}

static bool app_event(demo_guard *g,ohc_demo_stage stage,int error,int status) {
    if(g->app<0)return true;
    ohc_demo_event e={.stage=stage,.error=error,.child_status=status};
    if(!demo_send_event(g->app,&e,NULL,demo_now()+1000))return true;
    g->cancelled=true;
    return false;
}

static bool event(demo_guard *g,ohc_demo_stage stage,int error,int status) {
    // Settings state/reasons are transient App feedback, not recovery evidence.
    if(stage==OHC_DEMO_STAGE_NEARBY_CONFIG)return app_event(g,stage,error,status);
    if(error) {g->error=error;g->status=status;}
    char line[96];
    int length=snprintf(line,sizeof(line),"DEMO_STAGE stage=%u errno=%d child_status=%d",stage,error,status);
    fprintf(stderr,"%s\n",line);
    if(g->diagnostic_ready && diagnostic_event(stage,error)) {
        const int saved=errno;
        /* IDLE (or a late startup rejection) can follow lease release.
         * Serialize just the append, without extending the Bluetooth lease. */
        int lock=g->lock<0?secure_lock(g->directory,"guard.lock"):-1;
        if(g->lock>=0 || lock>=0)report_diagnostic(g,line,length,sizeof(line),false);
        if(lock>=0)close(lock);
        errno=saved;
    }
    return app_event(g,stage,error,status);
}

/* One fixed-field report per check, not per poll. Rejected or incomplete
 * samples never contribute predicate bits. Keep diagnostics out of App IPC. */
static void report_sample(demo_guard *g,const char *check,int error,const ohc_demo_bluetooth_sample *s,
    unsigned complete,unsigned seen_blockers) {
    char line[256];
    int length=snprintf(line,sizeof(line),"DEMO_CHECK mode=%s check=%s probe_errno=%d reason=%u job=%u launch_exit=%d complete=%u blockers=0x%02x",
        g->recovering?"launcher-retry":"session",check,error,s->reason,s->job,s->launch_status,complete,seen_blockers);
    report_diagnostic(g,line,length,sizeof(line),true);
}
static bool report_restore(demo_guard *g,const char *outcome,int error) {
    char line[256];
    int length=snprintf(line,sizeof(line),"DEMO_RESTORE mode=%s outcome=%s errno=%d",
        g->recovering?"launcher-retry":"session",outcome,error);
    report_diagnostic(g,line,length,sizeof(line),true);
    return !error;
}

static bool check_admission(demo_guard *g) {
    event(g,OHC_DEMO_STAGE_CHECKING,0,0);
    int pending=journal_read(g);
    if(pending!=ENOENT) {g->error=pending?pending:EOWNERDEAD;return false;}
    struct stat active;
    const char *const conflicts[]={"active","maintenance-v1.active","arm-retry-v1.active","post-release-v1.active"};
    for(size_t i=0;i<sizeof(conflicts)/sizeof(conflicts[0]);i++) {
        if(!fstatat(g->p1_directory,conflicts[i],&active,AT_SYMLINK_NOFOLLOW) || errno!=ENOENT) {
            g->error=EBUSY;return false;
        }
    }
    return true;
}

static bool ready(void *context) {
    demo_guard *g=context;
    if(!check_admission(g))return false;
    reset_diagnostic(g);
    ohc_demo_bluetooth_sample s={0};
    int64_t end=demo_now()+BLUETOOTH_SAMPLE_MS;
    if(g->deadline<end)end=g->deadline;
    int error=ECANCELED;
    while(!cancelled(g) && demo_now()<end) {
        error=sample_until(g,&s,true,end);
        /* A launchctl read can be indeterminate; retry only this incomplete
         * sample, within the original budget. A complete conflict is final. */
        if(error!=EAGAIN || s.reason!=OHC_DEMO_OBS_JOB_BEFORE || cancelled(g))break;
        int64_t pause_until=demo_now()+100;
        if(demo_poll(g->app,POLLIN,pause_until<end?pause_until:end)<0) {error=errno;break;}
    }
    if(!error && demo_now()>=end)error=ETIMEDOUT;
    if(cancelled(g) || error || !baseline(&s)) {
        report_sample(g,"baseline-before",error,&s,!error,error?0:blockers(&s,OHC_N_PRESENT));
        g->error=error?error:(g->error?g->error:EAGAIN);return false;
    }
    return true;
}
static void new_journal(demo_guard *g,unsigned version) {
    g->journal=(demo_journal){.magic=0x4f484344,.version=version};
    do {arc4random_buf(&g->journal.generation,sizeof(g->journal.generation));
        g->journal.generation&=INT64_MAX;}while(!g->journal.generation);
}

static bool intent(void *context) {
    demo_guard *g=context;
    new_journal(g,1);
    bool ok=persist(g);
    event(g,OHC_DEMO_STAGE_JOURNAL,ok?0:g->error,0);
    return ok;
}

typedef enum { APPLE_JOB_DAEMON, APPLE_JOB_TOOL, APPLE_JOB_LE } apple_job;
static const struct {
    const char *plist;
    ohc_demo_stage unload, load;
} apple_jobs[] = {
    [APPLE_JOB_DAEMON]={APPLE_DAEMON,OHC_DEMO_STAGE_UNLOAD_DAEMON,OHC_DEMO_STAGE_LOAD_DAEMON},
    [APPLE_JOB_TOOL]={APPLE_TOOL,OHC_DEMO_STAGE_UNLOAD_TOOL,OHC_DEMO_STAGE_LOAD_TOOL},
    [APPLE_JOB_LE]={APPLE_LE,OHC_DEMO_STAGE_UNLOAD_LE,OHC_DEMO_STAGE_LOAD_LE},
};

static bool run_apple_command(demo_guard *g,ohc_demo_stage stage,const char *const argv[],bool startup) {
    if(startup && cancelled(g))return false;
    pid_t child=0;int status=0;
    demo_fd_map retained[]={{g->lock,7},{g->p1_lock,8}};
    int error=demo_spawn(SERVICE,argv,retained,2,&child);
    int64_t end=demo_now()+5000;
    while(!error && child>0) {
        error=demo_wait(&child,&status,demo_now()+50);
        if(error==ETIMEDOUT && demo_now()<end && !(startup && cancelled(g)))error=0;
    }
    if(child>0)(void)demo_terminate(&child,demo_now()+1000);
    bool ok=!error && WIFEXITED(status) && !WEXITSTATUS(status);
    event(g,stage,ok?0:(error?error:EIO),status);
    return ok;
}

/* The caller selects a fixed system plist and a non-persistent operation. */
static bool command(demo_guard *g,bool load,apple_job job,bool startup) {
    ohc_demo_stage stage=load?apple_jobs[job].load:apple_jobs[job].unload;
    const char *const argv[]={SERVICE,load?"load":"unload",apple_jobs[job].plist,NULL};
    return run_apple_command(g,stage,argv,startup);
}

static bool handoff(void *context) {
    demo_guard *g=context;
    if(!prepare_hotspot(g))return false;
    if(!command(g,false,APPLE_JOB_DAEMON,true))return false;
    if(!command(g,false,APPLE_JOB_TOOL,true))return false;
    if(!command(g,false,APPLE_JOB_LE,true))return false;
    int64_t end=demo_now()+5000;
    ohc_demo_bluetooth_sample s;
    unsigned complete=0,seen=0;
    int error;
    do {
        error=sample(g,&s,true);
        if(!error) {
            unsigned current=blockers(&s,OHC_N_ABSENT);
            complete++;
            seen|=current;
            if(!current) {
                report_sample(g,"release",0,&s,complete,seen);
                return event(g,OHC_DEMO_STAGE_RELEASE_CHECK,0,0);
            }
        }
        if(error && error!=EAGAIN) {g->error=error;break;}
    }while(demo_now()<end && !cancelled(g));
    report_sample(g,"release",error,&s,complete,seen);
    event(g,OHC_DEMO_STAGE_RELEASE_CHECK,g->error?g->error:EAGAIN,0);
    return false;
}

static bool receiver(void *context) {
    demo_guard *g=context;
    int daemon[2]={-1,-1},stack[2]={-1,-1},owner[2]={-1,-1},ui[2]={-1,-1},media[2]={-1,-1};
    int error=0;
    if(cancelled(g))return false;
    if(demo_socketpair(daemon) || demo_socketpair(stack) || demo_socketpair(owner) ||
       demo_socketpair(ui) || demo_socketpair(media)) {error=errno;goto done;}
    /* A fixed private storage directory is never an admission endpoint. */
    if(mkdirat(g->directory,"stack",0700) && errno!=EEXIST) {error=errno;goto done;}
    char storage[4096];
    if(!realpath(OHC_DEMO_STATE "/stack",storage)) {error=errno;goto done;}
    g->journal.daemon_intent=1;
    if(!persist(g)) {error=g->error;goto done;}
    const char *const daemon_argv[]={OHC_DEMO_DAEMON,"--session-dir",storage,"--guard-fd","3",NULL};
    demo_fd_map daemon_map[]={{daemon[1],3},{stack[0],4},{g->lock,7},{g->p1_lock,8}};
    error=demo_spawn(OHC_DEMO_DAEMON,daemon_argv,daemon_map,4,&g->daemon);
    close_fd(&daemon[1]);close_fd(&stack[0]);
    if(error) {
        event(g,OHC_DEMO_STAGE_DAEMON,error,0);
        g->journal.daemon_intent=0;(void)persist(g);goto done;
    }
    g->daemon_channel=daemon[0];daemon[0]=-1;
    char mark=0;
    error=read_exact(g,g->daemon_channel,&mark,1,demo_now()+5000,true);
    if(!error && mark!=OHC_DEMO_READY_BYTE)error=EPROTO;
    g->daemon_ready=!error;
    event(g,OHC_DEMO_STAGE_DAEMON,error,0);
    if(error)goto done;
    const char *const owner_argv[]={OHC_DEMO_OWNER,NULL};
    demo_fd_map owner_map[]={{owner[1],3},{ui[1],4},{media[1],5},{stack[1],6},{g->lock,7},{g->p1_lock,8}};
    error=demo_spawn(OHC_DEMO_OWNER,owner_argv,owner_map,6,&g->owner);
    close_fd(&owner[1]);close_fd(&ui[1]);close_fd(&media[1]);close_fd(&stack[1]);
    if(error)goto done;
    g->owner_channel=owner[0];owner[0]=-1;
    ohc_video_binding binding={.generation=g->journal.generation,.deadline=g->deadline};
    arc4random_buf(binding.instance,sizeof(binding.instance));
    arc4random_buf(binding.peer,sizeof(binding.peer));
    demo_owner_input input={.video=binding,.hotspot_next_discovery=g->hotspot_next_discovery,
        .network=g->network};
    demo_network_wipe(&g->network);
    error=demo_write(g->owner_channel,&input,DEMO_OWNER_INPUT_WIRE_SIZE,demo_now()+2000)?errno:0;
    demo_network_wipe(&input.network);
    demo_owner_boot boot={0};
    if(!error)error=read_exact(g,g->owner_channel,&boot,sizeof(boot),demo_now()+10000,true);
    if(!error && boot.error)error=boot.error;
    if(!error && (boot.detail || boot.video.generation!=binding.generation ||
        boot.video.deadline!=binding.deadline ||
        memcmp(boot.video.instance,binding.instance,sizeof(binding.instance)) ||
        memcmp(boot.video.peer,binding.peer,sizeof(binding.peer))))error=EPROTO;
    event(g,OHC_DEMO_STAGE_OWNER,error,boot.detail);
    if(error)goto done;
    if(cancelled(g) || !demo_app_peer(g->app)) {error=g->error?g->error:EPERM;goto done;}
    ohc_demo_event e={.stage=OHC_DEMO_STAGE_OWNER_CONNECTED,.video=boot.video};
    int descriptors[]={ui[0],media[0]};
    if(demo_send_event(g->app,&e,descriptors,demo_now()+1000))error=errno;
done:
    for(unsigned i=0;i<2;i++) {
        close_fd(&daemon[i]);close_fd(&stack[i]);close_fd(&owner[i]);close_fd(&ui[i]);close_fd(&media[i]);
    }
    if(error) {event(g,OHC_DEMO_STAGE_OWNER,error,g->status);return false;}
    return true;
}

/* Isolate system calls that may block behind MIS IPC in the fixed Observer.
 * Inherited exclusion locks keep a new Guard out until this helper exits. */
static int hotspot_observer(demo_guard *g,ohc_hotspot_facts *facts) {
    const int64_t now=demo_now();
    if(now<0 || now>=g->hotspot_deadline)return ETIMEDOUT;
    if(g->lock<0 || g->p1_lock<0 || g->hotspot_helper_stuck)return EBUSY;
    int pair[2];
    if(demo_socketpair(pair))return errno;
    const char *const argv[]={OHC_DEMO_OBSERVER,facts?"--hotspot-sample":"--hotspot-off",NULL};
    demo_fd_map map[]={{pair[1],3},{g->lock,4},{g->p1_lock,5}};
    pid_t child=0;
    int error=demo_spawn(OHC_DEMO_OBSERVER,argv,map,3,&child);
    close(pair[1]);
    int result=0,status=0;
    int64_t end=now+750<g->hotspot_deadline?now+750:g->hotspot_deadline;
    if(!error)error=read_exact(g,pair[0],&result,sizeof(result),end,g->hotspot_startup);
    if(!error && facts)error=read_exact(g,pair[0],facts,sizeof(*facts),end,g->hotspot_startup);
    close(pair[0]);
    if(!error)error=demo_wait(&child,&status,end);
    if(child>0 && demo_terminate(&child,demo_now()+1000))g->hotspot_helper_stuck=true;
    if(error)return error;
    if(result<0 || !WIFEXITED(status) || WEXITSTATUS(status)!=(result?1:0))return EPROTO;
    return result;
}
static int64_t hotspot_now(void *unused) {(void)unused;return demo_now();}
static ohc_hotspot_facts hotspot_sample(void *context) {
    demo_guard *g=context;
    if(g->hotspot_startup)return g->hotspot_baseline.facts;
    ohc_hotspot_facts facts={0};
    int error=hotspot_observer(g,&facts);
    if(error || (unsigned)facts.state>OHC_HOTSPOT_ON || (unsigned)facts.bridge>OHC_HOTSPOT_BRIDGE_UP)
        facts=(ohc_hotspot_facts){0};
    /* The recovery sampler runs after Owner exit. This is not a timeline of
     * in-session state, and samples after our OFF cannot explain startup. */
    else if(g->hotspot_next_discovery>0 && !g->hotspot_recovery_off_requested)
        g->hotspot_pre_off_mis|=1u<<(unsigned)facts.state;
    return facts;
}
static bool hotspot_request(void *context,ohc_hotspot_state wanted) {
    demo_guard *g=context;
    if(wanted!=OHC_HOTSPOT_OFF)return false;
    g->hotspot_recovery_off_requested=true;
    return hotspot_observer(g,NULL)==0;
}
static int hotspot_record(void *context,demo_hotspot_intent intent) {
    demo_guard *g=context;
    if(g->hotspot_startup && intent!=DEMO_HOTSPOT_ON_ABORTED && cancelled(g))return ECANCELED;
    bool transition=(g->journal.hotspot==DEMO_HOTSPOT_NONE && intent==DEMO_HOTSPOT_PREPARED) ||
        (g->journal.hotspot==DEMO_HOTSPOT_PREPARED && intent==DEMO_HOTSPOT_ARMED) ||
        (g->journal.hotspot==DEMO_HOTSPOT_ARMED &&
         (intent==DEMO_HOTSPOT_OFF_ATTEMPTED || intent==DEMO_HOTSPOT_ON_ABORTED));
    if(!transition)return EPROTO;
    if(g->journal.version!=HOTSPOT_TEST_JOURNAL_VERSION)g->journal.version=3;
    g->journal.hotspot=intent;
    if(persist(g))return 0;
    g->hotspot_record_failed=true;
    return g->error;
}
static int wait_hotspot_observer(demo_guard *g,pid_t *child,int *status,int64_t end,bool drain_stop) {
    while(*child>0) {
        /* In drain mode, notice Stop even when the child exits on this same
         * tick; the reaped reply still needs to preserve that result. */
        if(drain_stop && g->hotspot_startup && !g->cancelled)(void)cancelled(g);
        pid_t result=waitpid(*child,status,WNOHANG);
        if(result==*child) {*child=0;return 0;}
        if(result<0 && errno!=EINTR)return errno;
        if(g->hotspot_startup && !g->cancelled && cancelled(g) && !drain_stop)
            return g->error?g->error:ECANCELED;
        const int64_t now=demo_now();
        if(now<0)return EIO;
        if(now>=end)return ETIMEDOUT;
        const int64_t slice=now+50<end?now+50:end;
        (void)demo_poll(g->cancelled?-1:g->app,POLLIN,slice);
    }
    return ECHILD;
}
/* Hotspot readiness can take the full startup budget. Once Stop is seen,
 * preserve a short shared deadline for the remaining reply and child exit. */
static int read_hotspot_reply(demo_guard *g,int fd,void *bytes,size_t count,int64_t *end) {
    size_t used=0;
    bool stop_sent=false;
    while(used<count) {
        const int64_t now=demo_now();
        if(now<0)return EIO;
        if(!stop_sent && (g->cancelled || cancelled(g))) {
            /* Notify the Observer while keeping its custody reply readable. */
            if(shutdown(fd,SHUT_WR) && errno!=ENOTCONN)return errno;
            stop_sent=true;
            if(now+250<*end)*end=now+250;
        }
        if(now>=*end)return ETIMEDOUT;
        const int64_t slice=now+50<*end?now+50:*end;
        const int ready=demo_poll(fd,POLLIN,slice);
        if(ready<0)return errno;
        if(!ready)continue;
        const ssize_t n=read(fd,(char *)bytes+used,count-used);
        if(n<0 && (errno==EINTR || errno==EAGAIN || errno==EWOULDBLOCK))continue;
        if(n<=0)return n==0?EPIPE:errno;
        used+=(size_t)n;
    }
    return 0;
}
static void hotspot_pause(void *unused,int64_t deadline) {
    (void)unused;
    const int64_t now=demo_now();
    if(now>=0 && now<deadline)(void)poll(NULL,0,now+50<deadline?50:(int)(deadline-now));
}
static demo_hotspot_recovery hotspot_backend(demo_guard *g) {
    return (demo_hotspot_recovery){.platform={hotspot_now,hotspot_sample,hotspot_request,g},
        .record=hotspot_record,.pause=hotspot_pause,.context=g};
}

static int test_radio_once(demo_guard *g) {
    if(!g->hotspot_test || g->recovering || g->lock<0 || g->p1_lock<0 ||
       g->journal.version!=HOTSPOT_TEST_JOURNAL_VERSION || g->journal.hotspot!=DEMO_HOTSPOT_ARMED ||
       g->hotspot_record_failed || !g->journal.generation || g->hotspot_test_radio!=DEMO_TEST_RADIO_UNSAMPLED)
        return EPROTO;
    const int64_t now=demo_now();
    if(now<0 || cancelled(g))return g->error?g->error:ECANCELED;
    const int64_t end=now+750<g->deadline?now+750:g->deadline;
    int pair[2],status=0;
    int error=0;
    pid_t child=0;
    demo_owner_test_radio reply={0};
    if(demo_socketpair(pair))error=errno;
    else {
        const char *const argv[]={OHC_DEMO_OWNER,NULL};
        /* Both custody locks follow the child if the Guard disappears. */
        const demo_fd_map map[]={{pair[1],OHC_DEMO_GUARD_FD},{g->lock,7},{g->p1_lock,8}};
        error=demo_spawn(OHC_DEMO_OWNER,argv,map,3,&child);
        close(pair[1]);
        const demo_owner_input input={.video={.generation=g->journal.generation,.deadline=end},
            .hotspot_next_discovery=DEMO_OWNER_TEST_RADIO};
        if(!error && cancelled(g))error=g->error;
        if(!error && demo_write(pair[0],&input,DEMO_OWNER_INPUT_WIRE_SIZE,end))error=errno;
        if(!error)error=read_exact(g,pair[0],&reply,sizeof(reply),end,true);
        close(pair[0]);
        if(!error)error=demo_wait(&child,&status,end);
        if(child>0 && demo_terminate(&child,demo_now()+1000)) {
            g->hotspot_helper_stuck=true;
            return EBUSY;
        }
        if(!error && (!WIFEXITED(status) || WEXITSTATUS(status) ||
           reply.stage>OHC_HOTSPOT_RADIO_CLOSE_FAILED || reply.sample>2))error=EPROTO;
    }
    if(cancelled(g))return g->error?g->error:ECANCELED;
    char line[160];
    int length;
    if(error) {
        g->hotspot_test_radio=DEMO_TEST_RADIO_UNAVAILABLE;
        length=snprintf(line,sizeof(line),"DEMO_HOTSPOT_TEST_RADIO probe_errno=%d",error);
    } else {
        g->hotspot_test_radio=reply.stage==OHC_HOTSPOT_RADIO_OK?DEMO_TEST_RADIO_READY:DEMO_TEST_RADIO_FAILED;
        length=snprintf(line,sizeof(line),"DEMO_HOTSPOT_TEST_RADIO stage=%u sample=%u rc=%d errno=%d length=%u",
            reply.stage,reply.sample,reply.rc,reply.query_errno,reply.length);
    }
    report_hotspot_diagnostic(g,line,length,sizeof(line));
    return 0;
}

static bool test_hotspot_status(demo_guard *g,demo_hotspot_test_status status) {
    const int packed=(g->hotspot_test_radio<<DEMO_TEST_STATUS_RADIO_SHIFT)|
        (status.state<<DEMO_TEST_STATUS_MIS_SHIFT)|status.bridge;
    return app_event(g,OHC_DEMO_STAGE_HOTSPOT_TEST_STATUS,0,packed);
}

static int monitor_hotspot_test(demo_guard *g,int fd,int64_t *end) {
    if(!app_event(g,OHC_DEMO_STAGE_HOTSPOT_TEST_REQUESTED,0,g->hotspot_test_disassociate_possible))return ECANCELED;
    for(;;) {
        demo_hotspot_test_status status;
        int error=read_hotspot_reply(g,fd,&status,sizeof(status),end);
        if(g->cancelled)return g->error?g->error:ECANCELED;
        if(error)return error;
        if(!demo_hotspot_test_status_valid(status))return EPROTO;
        if(status.radio_stage!=DEMO_TEST_RADIO_STAGE_UNSAMPLED) {
            if(status.state!=OHC_HOTSPOT_ON || status.bridge!=DEMO_TEST_BRIDGE_READY)return EPROTO;
            if(!g->hotspot_observer_radio_reported) {
                char line[80];
                const int length=snprintf(line,sizeof(line),"DEMO_HOTSPOT_TEST_OBSERVER_RADIO stage=%u",status.radio_stage);
                report_hotspot_diagnostic(g,line,length,sizeof(line));
                g->hotspot_observer_radio_reported=true;
            }
        }
        if(!test_hotspot_status(g,status))return ECANCELED;
        if(status.state==OHC_HOTSPOT_ON && status.bridge==DEMO_TEST_BRIDGE_READY &&
           g->hotspot_test_radio==DEMO_TEST_RADIO_UNSAMPLED) {
            error=test_radio_once(g);
            if(error)return error;
            if(!test_hotspot_status(g,status))return ECANCELED;
        }
    }
}

static int prepare_hotspot_observer(demo_guard *g) {
    const int64_t now=demo_now();
    if(now<0 || now>=g->deadline)return ETIMEDOUT;
    if(g->lock<0 || g->p1_lock<0)return EBUSY;
    int pair[2];
    if(demo_socketpair(pair))return errno;
    const char *const argv[]={OHC_DEMO_OBSERVER,g->hotspot_test?"--hotspot-test":"--hotspot-prepare",NULL};
    demo_fd_map map[]={{pair[1],3},{g->lock,4},{g->p1_lock,5}};
    pid_t child=0;
    int error=demo_spawn(OHC_DEMO_OBSERVER,argv,map,3,&child);
    close(pair[1]);
    int result=0,status=0;
    uint8_t on_attempted=1;
    bool on_granted=false;
    int64_t reply_end=g->deadline, discovery_at=-1;
    ohc_hotspot_facts facts={0};
    const int64_t sample_end=now+750<g->deadline?now+750:g->deadline;
    if(!error)error=read_exact(g,pair[0],&result,sizeof(result),sample_end,true);
    if(!error)error=read_exact(g,pair[0],&facts,sizeof(facts),sample_end,true);
    if(!error && g->hotspot_test) {
        demo_hotspot_test_status status;
        error=read_exact(g,pair[0],&status,sizeof(status),sample_end,true);
        if(!error && !demo_hotspot_test_status_valid(status))error=EPROTO;
        if(!error && !test_hotspot_status(g,status))error=ECANCELED;
    }
    const int64_t sampled=demo_now();
    const int observer_error=error?error:result;
    if(observer_error || (unsigned)facts.state>OHC_HOTSPOT_ON || (unsigned)facts.bridge>OHC_HOTSPOT_BRIDGE_UP)
        facts=(ohc_hotspot_facts){0};
    g->hotspot_baseline=(hotspot_baseline_sample){.sampled=true,.observer_error=observer_error,
        .elapsed_ms=sampled>=now?sampled-now:-1,.facts=facts};

    demo_hotspot_recovery backend=hotspot_backend(g);
    if(g->hotspot_test && observer_error)error=observer_error;
    else if(g->hotspot_test && (facts.state==OHC_HOTSPOT_ON || facts.bridge==OHC_HOTSPOT_BRIDGE_UP))error=EBUSY;
    else error=demo_hotspot_arm(g->journal.hotspot,g->deadline,&backend,&g->hotspot_borrowed);
    if(!error && !g->hotspot_borrowed) {
        /* Deadline permits a fresh pre-ON sample. A separate durable grant
         * below is required before the Observer can request ON. */
        if(cancelled(g))error=g->error;
        else if(demo_write(pair[0],&g->deadline,sizeof(g->deadline),g->deadline))error=errno;
        else {
            uint8_t request=0;
            error=read_exact(g,pair[0],&request,sizeof(request),g->deadline,true);
            if(!error && request==DEMO_HOTSPOT_RESULT_BYTE) {
                error=read_exact(g,pair[0],&result,sizeof(result),g->deadline,true);
                if(!error && result<=0)error=EPROTO;
            } else if(!error && request!=DEMO_HOTSPOT_ON_INTENT_BYTE)error=EPROTO;
            if(!error && cancelled(g))error=g->error?g->error:ECANCELED;
            if(!error && request==DEMO_HOTSPOT_ON_INTENT_BYTE) {
                error=hotspot_record(g,DEMO_HOTSPOT_ARMED);
                if(!error && cancelled(g)) {
                    /* A Stop before writing the grant proves ON is still
                     * forbidden. Record that fact before releasing custody. */
                    error=hotspot_record(g,DEMO_HOTSPOT_ON_ABORTED);
                    if(!error)error=g->error?g->error:ECANCELED;
                }
                if(!error) {
                    const uint8_t granted=1;
                    if(demo_write(pair[0],&granted,sizeof(granted),g->deadline))error=errno;
                    else {
                        on_granted=true;
                        g->hotspot_test_disassociate_possible=g->hotspot_test;
                    }
                }
            }
            if(!error && on_granted) {
                /* Tests include a disassociate byte before errno. Keep the
                 * conservative grant state if the Observer reply is lost. */
                uint8_t reply[2+sizeof(result)];
                const size_t result_offset=g->hotspot_test?2:1;
                error=read_hotspot_reply(g,pair[0],reply,result_offset+sizeof(result),&reply_end);
                if(!error && g->hotspot_test && reply[1]>1)error=EPROTO;
                if(!error) {
                    on_attempted=reply[0];
                    if(g->hotspot_test)g->hotspot_test_disassociate_possible=reply[1];
                    memcpy(&result,reply+result_offset,sizeof(result));
                    if(on_attempted==1 && !result)discovery_at=demo_now();
                }
            }
        }
    }
    if(g->hotspot_test && !error && !result && on_granted && on_attempted==1) {
        g->hotspot_startup=false;
        error=monitor_hotspot_test(g,pair[0],&reply_end);
        close(pair[0]);
        int64_t reap_end=demo_now()+250;
        if(reply_end<reap_end)reap_end=reply_end;
        if(child>0 && demo_wait(&child,&status,reap_end) && demo_terminate(&child,demo_now()+1000))
            g->hotspot_helper_stuck=true;
        return error;
    }
    close(pair[0]);
    if(!error) {
        int64_t reap_end=demo_now()+250;
        if(reply_end<reap_end)reap_end=reply_end;
        error=wait_hotspot_observer(g,&child,&status,reap_end,on_granted);
    }
    if(on_granted && !g->cancelled)(void)cancelled(g);
    if(child>0 && demo_terminate(&child,demo_now()+1000))g->hotspot_helper_stuck=true;
    if(error)return g->error?g->error:error;
    if(result<0 || !WIFEXITED(status) || WEXITSTATUS(status)!=(result?1:0))return EPROTO;
    if(on_granted) {
        if(on_attempted>1 || (!on_attempted && !result))return EPROTO;
        /* Only the fixed Observer's explicit no-call reply AND its matching
         * clean exit prove ON was never invoked. Lost replies/exits retain
         * ARMED, including a crash at this durable cancellation boundary. */
        if(!on_attempted) {
            error=hotspot_record(g,DEMO_HOTSPOT_ON_ABORTED);
            if(error)return error;
        }
    }
    if(!g->error && !result && on_granted && discovery_at>=0 && !g->hotspot_borrowed &&
       !g->hotspot_record_failed && g->journal.hotspot==DEMO_HOTSPOT_ARMED)
        g->hotspot_next_discovery=discovery_at+DEMO_HOTSPOT_DISCOVERY_FIRST_MS;
    return g->error?g->error:result;
}

static bool prepare_hotspot(demo_guard *g) {
    g->network_configured=demo_hotspot_credentials_valid(&g->network);
    if(!g->network_configured)return true;
    if(cancelled(g))return false;
    g->hotspot_startup=true;
    int error=prepare_hotspot_observer(g);
    g->hotspot_startup=false;
    g->hotspot_prepared=!error;
    if(g->hotspot_next_discovery>0) {
        char line[112];
        int length=snprintf(line,sizeof(line),"DEMO_HOTSPOT_START observer_local_ok=1 first_due_ms=%lld",
            (long long)g->hotspot_next_discovery);
        report_hotspot_diagnostic(g,line,length,sizeof(line));
    }
    if(error) {
        const hotspot_baseline_sample *s=&g->hotspot_baseline;
        if(s->sampled && g->journal.hotspot==DEMO_HOTSPOT_NONE) {
            char line[160];
            int length=snprintf(line,sizeof(line),"DEMO_HOTSPOT_BASELINE arm_errno=%d observer_errno=%d mis=%u bridge=%u elapsed_ms=%lld",
                error,s->observer_error,(unsigned)s->facts.state,(unsigned)s->facts.bridge,(long long)s->elapsed_ms);
            report_diagnostic(g,line,length,sizeof(line),false);
        }
        event(g,OHC_DEMO_STAGE_OWNER,g->error?g->error:error,0);
    }
    return !error && !cancelled(g);
}

static bool hotspot_arm_request(demo_guard *g,bool *arm_seen) {
    uint64_t generation=0;
    int64_t end=demo_now()+2000;
    if(g->deadline<end)end=g->deadline;
    int32_t error=read_exact(g,g->owner_channel,&generation,sizeof(generation),end,true);
    if(error || *arm_seen || !g->network_configured || !g->hotspot_prepared ||
       !generation || generation!=g->journal.generation) {
        event(g,OHC_DEMO_STAGE_OWNER,error?error:EPROTO,0);return false;
    }
    *arm_seen=true;
    int32_t reply=g->hotspot_borrowed?DEMO_OWNER_HOTSPOT_BORROWED_ACK:0;
    bool replied=!cancelled(g) && demo_now()<end &&
        !demo_write(g->owner_channel,&reply,sizeof(reply),end) && !g->hotspot_record_failed;
    return replied;
}

static void report_owner_hotspot(demo_guard *g,unsigned progress,unsigned bridge) {
    _Static_assert(OHC_FE35_STAGE_COUNT+DEMO_DISCOVERY_BRIDGE_STAGE_OFFSET<=128,
        "bridge code fits result flag byte");
    unsigned source=progress>>DEMO_DISCOVERY_PROGRESS_BITS;
    unsigned phase=progress&((1u<<DEMO_DISCOVERY_PROGRESS_BITS)-1);
    if(source<DEMO_DISCOVERY_WAITING || source>DEMO_DISCOVERY_AUTH_POLL ||
       phase<DEMO_DISCOVERY_DUE || phase>DEMO_DISCOVERY_RETURNED_TRUE)source=phase=0;
    const unsigned bridge_stage=bridge>=DEMO_DISCOVERY_BRIDGE_STAGE_OFFSET?
        bridge-DEMO_DISCOVERY_BRIDGE_STAGE_OFFSET:0;
    const char *bridge_result="unsampled";
    if(bridge==DEMO_DISCOVERY_BRIDGE_READY)bridge_result="ready";
    else if(bridge_stage==ohc_fe35_inbound_stage_code("WIFI_BRIDGE_ADDRESS_NOT_READY") ||
       (bridge_stage>=ohc_fe35_inbound_stage_code("WIFI_BRIDGE_INTERFACE_MISSING") &&
        bridge_stage<=ohc_fe35_inbound_stage_code("WIFI_BRIDGE_INTERFACE_CHANGED")))
        bridge_result=ohc_fe35_inbound_stages[bridge_stage];
    char line[128];
    int length=snprintf(line,sizeof(line),"DEMO_HOTSPOT_OWNER first_source=%u first_phase=%u last_poll_bridge=%s",
        source,phase,bridge_result);
    report_diagnostic(g,line,length,sizeof(line),false);
}

/* Owner reports fixed diagnostic codes or claims prepared resources, never secrets. */
static bool owner_network_report(demo_guard *g,bool *reported,bool *arm_seen) {
    uint8_t code;
    ssize_t n=recv(g->owner_channel,&code,1,0);
    if(!n || (n<0 && (errno==EAGAIN || errno==EWOULDBLOCK || errno==EINTR)))return true;
    if(n<0) {event(g,OHC_DEMO_STAGE_OWNER,errno,0);return false;}
    if(code==DEMO_OWNER_RESULT_BYTE) {
        uint8_t wire[DEMO_OWNER_RESULT_WIRE_SIZE-1];
        int error=read_exact(g,g->owner_channel,wire,sizeof(wire),demo_now()+1000,false);
        const bool self_started=g->hotspot_next_discovery>0;
        if(error || g->owner_result_reported || (!self_started && (wire[0]>1 || wire[1]>1))) {
            event(g,OHC_DEMO_STAGE_OWNER,error?error:EPROTO,0);return false;
        }
        g->owner_result_reported=true;
        uint32_t bits=demo_owner_result_get32(wire+2);
        int32_t status;
        memcpy(&status,&bits,sizeof(status));
        char line[OWNER_RESULT_RESERVE];
        int length=snprintf(line,sizeof(line),
            "DEMO_OWNER_RESULT returned=%u cleanup_confirmed=%u status=%d",
            wire[0]&1u,wire[1]&1u,status);
        report_diagnostic(g,line,length,sizeof(line),false);
        if(self_started)report_owner_hotspot(g,wire[0]>>1,wire[1]>>1);
        const uint8_t *radio=wire+DEMO_OWNER_RESULT_PREFIX_SIZE-1;
        const unsigned sample=radio[0]&~DEMO_OWNER_RADIO_CHANNEL_FLAG;
        const bool channel=(radio[0]&DEMO_OWNER_RADIO_CHANNEL_FLAG)!=0;
        if(g->network_configured && (sample==1 || sample==2)) {
            const uint32_t rc_bits=demo_owner_result_get32(radio+1), error_bits=demo_owner_result_get32(radio+5);
            int32_t rc,query_errno;
            memcpy(&rc,&rc_bits,sizeof(rc));
            memcpy(&query_errno,&error_bits,sizeof(query_errno));
            length=snprintf(line,sizeof(line),
                "DEMO_OWNER_RADIO_%s sample=%u rc=%d errno=%d length=%u",
                channel?"CHANNEL":"MODE",sample,rc,query_errno,demo_owner_result_get32(radio+9));
            report_diagnostic(g,line,length,sizeof(line),false);
        }
        return true;
    }
    if(code>=OHC_FE35_STAGE_TAG && code<OHC_FE35_STAGE_TAG+OHC_FE35_STAGE_COUNT) {
        const unsigned stage=code-OHC_FE35_STAGE_TAG;
        const bool has_header=ohc_fe35_inbound_has_rejected_header(stage);
        const bool has_meta=ohc_fe35_inbound_has_packet_meta(stage);
        uint8_t header[2],meta[OHC_FE35_PACKET_META_SIZE];
        if(has_header) {
            int error=read_exact(g,g->owner_channel,header,sizeof(header),demo_now()+1000,false);
            if(error) {event(g,OHC_DEMO_STAGE_OWNER,error,0);return false;}
        }
        if(has_meta) {
            int error=read_exact(g,g->owner_channel,meta,sizeof(meta),demo_now()+1000,false);
            if(error) {event(g,OHC_DEMO_STAGE_OWNER,error,0);return false;}
        }
        if(!g->inbound_reported && g->lock>=0) {
            g->inbound_reported=true;
            char line[192];
            int length=has_header ? snprintf(line,sizeof(line),
                "DEMO_OWNER_INBOUND stage=%s code=%u %s=%u",
                ohc_fe35_inbound_stages[stage],(unsigned)header[0],
                stage==ohc_fe35_inbound_stage_code("OPEN_RESULT_FAILED")?"status":"param_length",
                (unsigned)header[1]) :
                snprintf(line,sizeof(line),"DEMO_OWNER_INBOUND stage=%s",ohc_fe35_inbound_stages[stage]);
            if(has_meta && length>=0 && (size_t)length<sizeof(line)) {
                const unsigned type=(unsigned)meta[0]|((unsigned)meta[1]<<8);
                const unsigned size=(unsigned)meta[2]|((unsigned)meta[3]<<8);
                const unsigned event_code=(unsigned)meta[4]|((unsigned)meta[5]<<8);
                int extra=snprintf(line+length,sizeof(line)-(size_t)length,
                    " type=%u size=%u event=%u",type,size,event_code);
                length=extra<0?extra:length+extra;
            }
            report_diagnostic(g,line,length,sizeof(line),false);
        }
        return true;
    }
    if(code==DEMO_OWNER_HOTSPOT_ARM_BYTE && !*reported)
        return g->owner>0 && hotspot_arm_request(g,arm_seen);
    int error;
    switch(code) {
        case DEMO_NETWORK_DENIED_UNSET: error=ENOENT;break;
        case DEMO_NETWORK_DENIED_INPUT: error=EACCES;break;
        case DEMO_NETWORK_DENIED_INVALID: error=EINVAL;break;
        case DEMO_NETWORK_DENIED_BASELINE: error=EAGAIN;break;
        case DEMO_NETWORK_DENIED_PLATFORM: error=ENOTSUP;break;
        default: error=EPROTO;break;
    }
    if(*reported || error==EPROTO) {event(g,OHC_DEMO_STAGE_OWNER,EPROTO,0);return false;}
    *reported=true;
    return event(g,OHC_DEMO_STAGE_NEARBY_CONFIG,error,code);
}

static void owner_exit_reports(demo_guard *g,bool *reported,bool *arm_seen) {
    g->owner=0;
    /* A denial, inbound stage and completion can all follow the last poll. */
    for(unsigned i=0;i<3 && !cancelled(g);i++)
        if(!owner_network_report(g,reported,arm_seen))break;
}

static bool clear_pending(demo_guard *g) {
    if(unlinkat(g->directory,"pending",0)) {
        g->error=errno;return report_restore(g,"pending-unlink-failed",g->error);
    }
    if(fsync(g->directory)) {
        int saved=errno;
        (void)persist(g);g->error=saved;
        return report_restore(g,"pending-sync-failed",g->error);
    }
    return report_restore(g,"pending-cleared",0);
}

static bool restore_hotspot_test(demo_guard *g) {
    event(g,OHC_DEMO_STAGE_STOPPING,0,0);
    g->hotspot_deadline=demo_now()+4500;
    const demo_hotspot_recovery backend=hotspot_backend(g);
    const int error=g->hotspot_helper_stuck?EBUSY:g->hotspot_record_failed?EIO:
        demo_hotspot_recover(g->journal.hotspot,g->journal.generation,g->hotspot_deadline,&backend);
    event(g,OHC_DEMO_STAGE_HOTSPOT_OFF,error,0);
    return error?report_restore(g,"hotspot-off-unconfirmed",error):clear_pending(g);
}

static bool restore(void *context) {
    demo_guard *g=context;
    if(g->journal.version==HOTSPOT_TEST_JOURNAL_VERSION)return restore_hotspot_test(g);
    demo_network_wipe(&g->network);
    /* Revoke discovery before the potentially blocking Stop report. */
    close_fd(&g->owner_channel);
    event(g,OHC_DEMO_STAGE_STOPPING,0,0);
    int owner_status=0;
    int owner_error=g->owner>0?demo_wait(&g->owner,&owner_status,demo_now()+2500):0;
    if(owner_error)owner_error=demo_terminate(&g->owner,demo_now()+2000);
    bool clean=!owner_error;
    if(g->daemon_channel>=0) {
        char stop=OHC_DEMO_STOP_BYTE,off=0;
        int error=demo_write(g->daemon_channel,&stop,1,demo_now()+1000)?errno:0;
        if(!error || error==EPIPE || error==ECONNRESET) {
            int64_t off_deadline=demo_now()+8000;
            error=read_exact(g,g->daemon_channel,&off,1,off_deadline,false);
            /* Stop may have interrupted the startup read before it consumed
             * the daemon's ACK. Read past that one ACK, never count it as OFF. */
            if(!error && !g->daemon_ready && off==OHC_DEMO_READY_BYTE)
                error=read_exact(g,g->daemon_channel,&off,1,off_deadline,false);
        }
        if(!error && off!=OHC_DEMO_OFF_BYTE)error=EPROTO;
        if(!error) {g->journal.private_off=1;if(!persist(g))error=g->error;}
        event(g,OHC_DEMO_STAGE_PRIVATE_OFF,error,0);
        close_fd(&g->daemon_channel);
        int status=g->daemon_status;
        int waited=g->daemon_reaped?0:demo_wait(&g->daemon,&status,demo_now()+2000);
        if(waited || !WIFEXITED(status) || WEXITSTATUS(status)) {
            event(g,OHC_DEMO_STAGE_PRIVATE_OFF,waited?waited:EIO,status);
            if(waited)(void)demo_terminate(&g->daemon,demo_now()+1000);
            clean=false;
        }
        if(error)clean=false;
    }
    /* Hotspot recovery depends on the Owner being quiescent, not on the
     * Bluetooth observer. Both postconditions must hold to clear pending. */
    int hotspot_error=0;
    if(g->journal.hotspot!=DEMO_HOTSPOT_NONE) {
        g->hotspot_deadline=demo_now()+4500;
        demo_hotspot_recovery backend=hotspot_backend(g);
        hotspot_error=owner_error?owner_error:g->hotspot_record_failed?EIO:
            demo_hotspot_recover(g->journal.hotspot,g->journal.generation,g->hotspot_deadline,&backend);
        event(g,OHC_DEMO_STAGE_HOTSPOT_OFF,hotspot_error,0);
        if(g->hotspot_next_discovery>0) {
            char line[96];
            int length=snprintf(line,sizeof(line),"DEMO_HOTSPOT_RECOVERY pre_off_mis_mask=%u",g->hotspot_pre_off_mis);
            report_hotspot_diagnostic(g,line,length,sizeof(line));
        }
    }
    ohc_demo_bluetooth_sample s={0};
    int error;
    int64_t absent_deadline=demo_now()+9000;
    do {
        error=sample_until(g,&s,false,absent_deadline);
        if(!error && s.private_processes==OHC_N_ABSENT)break;
        /* launchd can transiently return UNKNOWN after an Apple unload.
         * Retry within the same recovery budget, requiring a full sample. */
        if(error!=EAGAIN && (error || !g->recovering))break;
        if(demo_now()>=absent_deadline)break;
        (void)poll(NULL,0,100);
    }while(demo_now()<absent_deadline);
    /* Never load Apple while an independent sample sees a live private stack,
     * including an orphan. No persisted PID is ever signalled. */
    if(error || s.private_processes!=OHC_N_ABSENT) {
        report_sample(g,"private-before-restore",error,&s,!error,error?0:BLOCK_PRIVATE_PROCESS);
        event(g,OHC_DEMO_STAGE_RECOVERY_REQUIRED,error?error:EBUSY,0);
        return report_restore(g,"private-absence-unconfirmed",g->error);
    }
    /* The original durable pending record was admitted only from the full
     * Apple baseline. Restore only its absent jobs, including after a crash. */
    if(s.tool_job==OHC_N_ABSENT)(void)command(g,true,APPLE_JOB_TOOL,false);
    if(s.daemon_job==OHC_N_ABSENT)(void)command(g,true,APPLE_JOB_DAEMON,false);
    if(s.le_job==OHC_N_ABSENT)(void)command(g,true,APPLE_JOB_LE,false);
    if(!s.le_running) {
        const char *const argv[]={SERVICE,"kickstart","system/com.apple.BTServer.le",NULL};
        (void)run_apple_command(g,OHC_DEMO_STAGE_START_LE,argv,false);
    }
    int64_t end=demo_now()+6000;
    unsigned complete=0,seen=0;
    do {
        error=sample(g,&s,false);
        if(!error) {
            complete++;
            seen|=blockers(&s,OHC_N_PRESENT);
            if(baseline(&s))break;
        }
    }while(demo_now()<end && (!error || error==EAGAIN));
    bool confirmed=!error && baseline(&s);
    report_sample(g,"baseline-after",error,&s,complete,seen);
    event(g,OHC_DEMO_STAGE_BASELINE_CHECK,confirmed?0:(error?error:EAGAIN),0);
    if(!confirmed || !clean || (g->journal.daemon_intent && !g->journal.private_off)) {
        if(!g->error || g->error==ECANCELED)g->error=EOWNERDEAD;
        return report_restore(g,!confirmed?"baseline-unconfirmed":"private-cleanup-unconfirmed",g->error);
    }
    if(hotspot_error) {
        g->error=hotspot_error;g->status=0;
        return report_restore(g,"hotspot-off-unconfirmed",hotspot_error);
    }
    return clear_pending(g);
}

static bool startup_pending(demo_guard *g,ohc_demo_result r) {
    if(r==OHC_DEMO_RECORD_FAILED || r==OHC_DEMO_BASELINE_UNCONFIRMED) {
        struct stat st;
        if(!fstatat(g->directory,"pending",&st,AT_SYMLINK_NOFOLLOW) || errno!=ENOENT)return true;
        if(!fstatat(g->directory,"pending.next",&st,AT_SYMLINK_NOFOLLOW) || errno!=ENOENT)return true;
    }
    return false;
}

static int run_hotspot_test(demo_guard *g) {
    if(!take(g)) {
        event(g,OHC_DEMO_STAGE_REJECTED,g->error,0);
        return 75;
    }
    int error=0;
    bool unresolved=false;
    if(!check_admission(g)) {
        error=g->error;
        unresolved=startup_pending(g,OHC_DEMO_BASELINE_UNCONFIRMED);
    } else if(cancelled(g))error=g->error;
    else {
        reset_diagnostic(g);
        g->hotspot_test=g->hotspot_startup=true;
        new_journal(g,HOTSPOT_TEST_JOURNAL_VERSION);
        error=prepare_hotspot_observer(g);
        g->hotspot_startup=false;
        if(error==ECANCELED && demo_now()>=g->deadline)error=ETIMEDOUT;
        unresolved=g->journal.hotspot!=DEMO_HOTSPOT_NONE && !restore_hotspot_test(g);
    }
    const int disassociate=g->hotspot_test_disassociate_possible;
    if(unresolved)event(g,OHC_DEMO_STAGE_RECOVERY_REQUIRED,g->error?g->error:EOWNERDEAD,disassociate);
    else if(error && error!=ECANCELED)event(g,OHC_DEMO_STAGE_REJECTED,error,disassociate);
    else event(g,OHC_DEMO_STAGE_IDLE,0,disassociate);
    release(g);
    return unresolved?74:error && error!=ECANCELED?75:0;
}

int main(int argc,char **argv) {
    bool recovery=argc==2 && !strcmp(argv[1],"--recover");
    if((argc!=1 && !recovery) || !demo_parent_is(OHC_DEMO_LAUNCHER))return 78;
    signal(SIGPIPE,SIG_IGN);signal(SIGTERM,on_signal);signal(SIGINT,on_signal);
    demo_guard g={.app=recovery?-1:3,.directory=-1,.lock=-1,.p1_directory=-1,.p1_lock=-1,
        .daemon_channel=-1,.owner_channel=-1,.recovering=recovery,.deadline=demo_now()+OHC_DEMO_TIMEOUT_MS};
    g.directory=demo_state_directory();
    if(g.directory<0)return 74;
    ohc_demo_backend backend={&g,take,release,ready,intent,handoff,receiver,restore};
    ohc_demo_lifecycle lifecycle={0};
    int result=0;
    if(recovery) {
        int64_t lock_deadline=demo_now()+10000;
        while(!take(&g)) {
            if((g.error!=EWOULDBLOCK && g.error!=EAGAIN) || demo_now()>=lock_deadline) {
                event(&g,OHC_DEMO_STAGE_RECOVERY_REQUIRED,g.error,0);return 75;
            }
            (void)poll(NULL,0,100);
        }
        int error=journal_read(&g);
        if(!error) {
            g.diagnostic_ready=true;
            if(!restore(&g)) {event(&g,OHC_DEMO_STAGE_RECOVERY_REQUIRED,g.error?g.error:EOWNERDEAD,g.status);result=74;}
        }else if(error!=ENOENT) {event(&g,OHC_DEMO_STAGE_RECOVERY_REQUIRED,error,0);result=74;}
        release(&g);
    }else {
        char start=0;
        int64_t start_deadline=demo_now()+2000;
        int error=read_exact(&g,3,&start,1,start_deadline,false);
        if(!error && (!demo_app_peer(3) || (start!=OHC_DEMO_START_BYTE && start!=OHC_DEMO_START_NETWORK_BYTE &&
           start!=OHC_DEMO_HOTSPOT_TEST_BYTE)))
            error=EPERM;
        if(!error && start==OHC_DEMO_START_NETWORK_BYTE) {
            error=read_exact(&g,3,&g.network,sizeof(g.network),start_deadline,false);
            if(!error && !demo_network_valid(&g.network))error=EPROTO;
        }
        if(error) {
            demo_network_wipe(&g.network);
            event(&g,OHC_DEMO_STAGE_REJECTED,error,0);return 77;
        }
        if(start==OHC_DEMO_HOTSPOT_TEST_BYTE) {
            result=run_hotspot_test(&g);
            close_fd(&g.app);close_fd(&g.directory);
            return result;
        }
        ohc_demo_result started=ohc_demo_start(&lifecycle,&backend);
        demo_network_wipe(&g.network);
        if(started==OHC_DEMO_OK) {
            bool reported=false,arm_seen=false;
            while(!cancelled(&g) && owner_network_report(&g,&reported,&arm_seen)) {
                int status;
                pid_t owner=waitpid(g.owner,&status,WNOHANG);
                if(owner==g.owner) {
                    owner_exit_reports(&g,&reported,&arm_seen);
                    event(&g,OHC_DEMO_STAGE_OWNER,EPIPE,status);break;
                }
                pid_t daemon=waitpid(g.daemon,&status,WNOHANG);
                if(daemon==g.daemon) {
                    g.daemon=0;g.daemon_reaped=true;g.daemon_status=status;
                    event(&g,OHC_DEMO_STAGE_DAEMON,EPIPE,status);break;
                }
                (void)demo_poll(3,POLLIN,demo_now()+50);
            }
            (void)ohc_demo_stop(&lifecycle,&backend);
        }
        const bool unresolved=startup_pending(&g,started);
        if(lifecycle.phase==OHC_DEMO_RECOVERY_REQUIRED || unresolved) {
            event(&g,OHC_DEMO_STAGE_RECOVERY_REQUIRED,g.error?g.error:EOWNERDEAD,g.status);result=74;
        }else if(started!=OHC_DEMO_OK && g.cancelled &&
            (started==OHC_DEMO_BASELINE_UNCONFIRMED || started==OHC_DEMO_BLUETOOTH_HANDOFF_FAILED ||
             started==OHC_DEMO_RECEIVER_FAILED)) {
            event(&g,OHC_DEMO_STAGE_IDLE,0,0);
        }else if(started!=OHC_DEMO_OK) {
            event(&g,OHC_DEMO_STAGE_REJECTED,g.error?g.error:EIO,g.status);result=75;
        }else event(&g,OHC_DEMO_STAGE_IDLE,0,0);
        if(lifecycle.owns_lease)release(&g);
    }
    close_fd(&g.app);close_fd(&g.directory);
    return result;
}
