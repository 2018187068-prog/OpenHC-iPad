#define _POSIX_C_SOURCE 200809L
#ifdef __APPLE__
#define _DARWIN_C_SOURCE
#endif
#include "../theos/scan-owner/ScanStartRoleIssuer.h"
#include "../theos/scan-owner/ScanRecoveryObserverChannel.h"
#include "../theos/scan-owner/ScanRecoveryJournal.h"
#include "../theos/scan-owner/ScanOwnerConfigurationGate.h"
#include <assert.h>
#include <errno.h>
#include <fcntl.h>
#include <signal.h>
#include <spawn.h>
#include <stdio.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

/* Private ABI of the separately linked inert fixture. None of these test
 * descriptors, synthetic facts or native effect substitutes are in the package. */
enum { TRUST=9, STORAGE=10, OWNER_LEASE=11, TEST_MEDIA=12 };
enum { EOF_STOP, FRAME_STOP, NO_PREARM, BAD_OBSERVER, OLD_FINAL, NO_FINAL,
    BAD_ATTEMPT, NO_CUSTODY, BAD_CUSTODY, BAD_CONFIG, OLD_JOURNAL };
typedef struct {
    ohc_guard_provision_pins pins;
    struct stat endpoints[2];
    unsigned mode;
} trust_record;
typedef struct { uint64_t generation; int64_t deadline; unsigned mode; } owner_config;
#if defined(OHC_LIVE_GUARD_OWNER) || defined(OHC_LIVE_GUARD_PROVIDER)
static bool read_all(int fd,void *buf,size_t count) {
    char *p=buf;
    while(count) {
        ssize_t n=read(fd,p,count);
        if(n<0 && errno==EINTR)continue;
        if(n<=0)return false;
        p+=n;count-=(size_t)n;
    }
    return true;
}
#endif
#if defined(OHC_LIVE_GUARD_OWNER)
int main(void) {
    owner_config config;
    assert(read_all(3,&config,sizeof(config)));
    assert(fcntl(OHC_GUARD_OBSERVER_FD,F_GETFD)<0 && fcntl(OHC_GUARD_LEASE_FD,F_GETFD)<0);
    ohc_lease_channel lease={.fd=5,.generation=config.generation,.deadline=config.deadline};
    assert(ohc_lease_exchange(&lease,OHC_L_ARM,0,0));
    int flags=fcntl(4,F_GETFL);
    assert(flags>=0 && fcntl(4,F_SETFL,flags&~O_NONBLOCK)==0);
    assert(write(4,"A",1)==1);
    char stop;
    assert(read(4,&stop,1)==1 && stop=='S');
    if(config.mode==FRAME_STOP) {
        /* An Owner cleanup claim must receive DENIED, not a restored receipt. */
        assert(signal(SIGTERM,SIG_IGN)!=SIG_ERR);
        assert(ohc_lease_exchange(&lease,OHC_L_TAKEOVER,0,0));
        assert(ohc_lease_exchange(&lease,OHC_L_COMPLETE,7,0));
        ohc_lease_frame request={.op=OHC_L_RESTORE,.sequence=4,.generation=config.generation,
            .deadline=config.deadline},reply;
        assert(ohc_lease_write(5,&request,1000) && ohc_lease_read(5,&reply,1000));
        assert(reply.op==OHC_L_DENIED && reply.sequence==request.sequence &&
               reply.generation==request.generation && reply.deadline==request.deadline);
        assert(write(4,"D",1)==1);
        return 0;
    }
    assert(close(5)==0);
    /* EOF is merely cancellation: Guard must revoke and wait this child. */
    for(;;)pause();
}
#else
static int transfer_media(int socket,int fd) {
    union { struct cmsghdr align; char data[CMSG_SPACE(sizeof(int))]; } control={0};
    char byte='M';struct iovec io={.iov_base=&byte,.iov_len=1};
    struct msghdr msg={.msg_iov=&io,.msg_iovlen=1,.msg_control=control.data,.msg_controllen=sizeof(control.data)};
#ifdef OHC_LIVE_GUARD_PROVIDER
    struct cmsghdr *c=CMSG_FIRSTHDR(&msg);
    c->cmsg_len=CMSG_LEN(sizeof(fd));c->cmsg_level=SOL_SOCKET;c->cmsg_type=SCM_RIGHTS;
    memcpy(CMSG_DATA(c),&fd,sizeof(fd));
    return sendmsg(socket,&msg,0)==1?0:-1;
#else
    if(recvmsg(socket,&msg,0)!=1 || byte!='M' || (msg.msg_flags&MSG_CTRUNC))return -1;
    struct cmsghdr *c=CMSG_FIRSTHDR(&msg);
    if(!c || c->cmsg_level!=SOL_SOCKET || c->cmsg_type!=SCM_RIGHTS || c->cmsg_len!=CMSG_LEN(sizeof(fd)))return -1;
    memcpy(&fd,CMSG_DATA(c),sizeof(fd));
    return fd;
#endif
}
#ifdef OHC_LIVE_GUARD_PROVIDER
struct ohc_native_authority { trust_record trust; int log; ohc_start_role_issuer *issuer; };
static ohc_native_authority fixture;
static bool issued;
static bool same_endpoint(int fd,const struct stat *expected) {
    struct stat s;
    return !fstat(fd,&s) && S_ISSOCK(s.st_mode) && s.st_dev==expected->st_dev && s.st_ino==expected->st_ino;
}
ohc_native_authority *ohc_native_authority_provision_guard(const ohc_guard_provision_pins *p,int l,int o) {
    trust_record grant;
    if(issued || !read_all(TRUST,&grant,sizeof(grant)))return NULL;
    assert(close(TRUST)==0);
    const ohc_guard_provision_pins *g=&grant.pins;
    if(!ohc_guard_provision_pins_valid(g,ohc_lease_now()) || p->attempt!=g->attempt ||
       !ohc_native_bindings_equal(&p->binding,&g->binding) || memcmp(p->guard_incarnation,g->guard_incarnation,16) ||
       !same_endpoint(l,&grant.endpoints[0]) || !same_endpoint(o,&grant.endpoints[1]))return NULL;
    for(int fd=STORAGE;fd<=TEST_MEDIA;fd++)assert(fcntl(fd,F_SETFD,FD_CLOEXEC)==0);
    fixture=(ohc_native_authority){.trust=grant,.log=openat(STORAGE,"trace",O_WRONLY|O_APPEND|O_CLOEXEC)};
    assert(fixture.log>=0);
    issued=true;
    return &fixture;
}
bool ohc_native_authority_binding(ohc_native_authority *a,ohc_native_binding *b) {
    if(!issued || a!=&fixture)return false;
    *b=a->trust.pins.binding;return true;
}
bool ohc_native_authority_recovery(ohc_native_authority *a,int *directory,uint8_t guard[16]) {
    if(!issued || a!=&fixture)return false;
    *directory=STORAGE;memcpy(guard,a->trust.pins.guard_incarnation,16);return true;
}
bool ohc_owner_configuration_preflight(ohc_native_authority *a,const ohc_native_binding *b,int64_t n) {
    return issued && a==&fixture && a->trust.mode!=BAD_CONFIG && n>=0 && n<b->launch.deadline &&
        ohc_native_bindings_equal(b,&a->trust.pins.binding);
}
bool ohc_native_authority_effect(ohc_native_authority *a,ohc_native_effect effect) {
    if(!issued || a!=&fixture)return false;
    if(effect!=OHC_N_REVOKE && effect!=OHC_N_FINALIZE && ohc_lease_now()>=a->trust.pins.binding.launch.deadline)
        return false;
    unsigned char e=(unsigned char)effect;
    return write(a->log,&e,1)==1;
}
bool ohc_native_authority_sample(ohc_native_authority *a,uint64_t q,ohc_native_sample *s) {
    (void)a;(void)q;(void)s;assert(!"Guard bypassed the independent observer");return false;
}
ohc_start_role_issuer *ohc_native_authority_start_roles(ohc_native_authority *a,ohc_start_role_pin *p) {
    assert(a==&fixture && issued && !a->issuer);
    if(a->trust.mode==NO_CUSTODY)return NULL;
    *p=(ohc_start_role_pin){.attempt=a->trust.pins.attempt,.binding=a->trust.pins.binding};
    memcpy(p->guard,a->trust.pins.guard_incarnation,16);
    if(a->trust.mode==BAD_CUSTODY)++p->attempt;
    ohc_lease_channel original={.fd=OWNER_LEASE,.generation=p->binding.launch.generation,
        .deadline=p->binding.launch.deadline};
    a->issuer=ohc_start_role_issuer_create(a,p,&original);
    assert(a->issuer);
    ohc_start_foreground_roles foreground=ohc_start_role_take_foreground(a->issuer,a,p);
    assert(foreground.control>=0 && foreground.media>=0);
    owner_config config={.generation=p->binding.launch.generation,.deadline=p->binding.launch.deadline,.mode=a->trust.mode};
    assert(write(foreground.control,&config,sizeof(config))==(ssize_t)sizeof(config));
    assert(transfer_media(TEST_MEDIA,foreground.media)==0);
    assert(close(foreground.control)==0 && close(foreground.media)==0);
    /* Test has no persistent owner apart from the one-shot local issuer. */
    return a->issuer;
}
#else
static void pause_ms(long ms) {
    struct timespec t={.tv_nsec=ms*1000000};(void)nanosleep(&t,NULL);
}
typedef struct {
    trust_record trust;
    int log, transport, media, directory;
    unsigned prearm, running, final;
    bool active, stop_denied;
    uint64_t last_query;
    int64_t cleanup_at, stop_requested_at, revoked_at;
} observer_fixture;
static void audit_checkpoint(const observer_fixture *c,ohc_native_state expected,ohc_recovery_child child) {
    int file=openat(c->directory,"recovery.journal",O_RDONLY|O_CLOEXEC);
    assert(file>=0);
    uint8_t bytes[OHC_RECOVERY_RECORD_SIZE];
    assert(lseek(file,-(off_t)sizeof(bytes),SEEK_END)>=0);
    assert(read(file,bytes,sizeof(bytes))==(ssize_t)sizeof(bytes));
    assert(close(file)==0);
    ohc_recovery_record latest;
    assert(ohc_recovery_record_decode(&latest,bytes) && latest.state==expected && latest.child==child && !latest.intent);
    assert(ohc_native_bindings_equal(&latest.binding,&c->trust.pins.binding));
    assert(!memcmp(latest.guard_incarnation,c->trust.pins.guard_incarnation,16));
}
static bool collect(void *context,uint64_t q,ohc_observer_phase phase,int64_t end,ohc_observer_reply *r) {
    observer_fixture *c=context;
    assert(q==++c->last_query);
    unsigned char effects[32];ssize_t n=pread(c->log,effects,sizeof(effects),0);assert(n>=0 && n<(ssize_t)sizeof(effects));
    if(phase==OHC_OBSERVE_PREARM) {
        assert(q==1 && n==0 && !c->prearm++);
        if(c->trust.mode!=BAD_ATTEMPT)audit_checkpoint(c,OHC_N_NEW,OHC_R_NOT_STARTED);
        if(c->trust.mode==NO_PREARM)return false;
        /* Force a strict time separation between PREARM and later FINAL. */
        pause_ms(2);
    } else {
        assert(c->prearm==1 && n>0 && effects[0]==OHC_N_ARM);
        if(phase==OHC_OBSERVE_RUNNING) {++c->running;assert(!c->final);}
        else {
            assert(c->running && !c->final++ && effects[n-1]==OHC_N_FINALIZE);
            audit_checkpoint(c,OHC_N_VERIFY_FINAL,OHC_R_EXITED);
        }
    }
    const ohc_guard_provision_pins *p=&c->trust.pins;
    *r=(ohc_observer_reply){.sample={.binding=p->binding,.query=q,.original=OHC_N_NOT_STARTED,
        .apple_jobs=OHC_N_PRESENT,.apple_processes=OHC_N_PRESENT,.apple_btserver_le_job=OHC_N_PRESENT,
        .stack_job=OHC_N_PRESENT,.stack_process=OHC_N_PRESENT,.recovery_helpers=OHC_N_ABSENT,
        .off=OHC_N_OFF_OBSERVED,.fence=phase==OHC_OBSERVE_PREARM?OHC_N_FENCE_PREARM:OHC_N_FENCE_ARMED}};
    memcpy(r->sample.guard_incarnation,p->guard_incarnation,16);
    bool revoked=false,started=false;
    for(ssize_t i=0;i<n;i++)switch(effects[i]) {
        case OHC_N_UNLOAD_TOOL:r->sample.apple_jobs=r->sample.apple_processes=r->sample.apple_btserver_le_job=OHC_N_ABSENT;break;
        case OHC_N_LOAD_DAEMON:r->sample.apple_jobs=r->sample.apple_processes=r->sample.apple_btserver_le_job=OHC_N_PRESENT;break;
        case OHC_N_UNLOAD_STACK:r->sample.stack_job=r->sample.stack_process=OHC_N_ABSENT;break;
        case OHC_N_LOAD_STACK:r->sample.stack_job=r->sample.stack_process=OHC_N_PRESENT;break;
        case OHC_N_START_ORIGINAL:started=true;break;
        case OHC_N_REVOKE:revoked=true;break;
        default:break;
    }
    if(started) {
        if(c->media<0) {c->media=transfer_media(c->transport,-1);assert(c->media>=0);}
        char m;
        ssize_t got=recv(c->media,&m,1,MSG_DONTWAIT);
        r->sample.original=OHC_N_CHILD_RUNNING;
        if(got==1 && m=='A') {
            assert(!c->active && !revoked);c->active=true;
            c->stop_requested_at=ohc_lease_now();
            assert(write(c->media,"S",1)==1);
        } else if(got==1) {
            assert(m=='D' && c->active && revoked);c->stop_denied=true;
        } else if(!got) {
            assert(revoked);pause_ms(10);r->sample.original=OHC_N_CHILD_EXITED;
            if(!c->cleanup_at)c->cleanup_at=ohc_lease_now();
        } else assert(errno==EAGAIN || errno==EWOULDBLOCK);
    }
    if(revoked && c->active && !c->revoked_at) {
        c->revoked_at=ohc_lease_now();
        assert(c->revoked_at>=c->stop_requested_at && c->revoked_at<p->binding.launch.deadline &&
               c->revoked_at-c->stop_requested_at<OHC_LEASE_HEARTBEAT_MS/2);
    }
    if(phase==OHC_OBSERVE_FINAL) {
        assert(c->active && revoked && r->sample.original==OHC_N_CHILD_EXITED && c->cleanup_at>0);
        if(c->trust.mode==NO_FINAL)return false;
        r->sample.fence=OHC_N_FENCE_FINALIZED;
        r->cleanup_at=c->trust.mode==OLD_FINAL?1:c->cleanup_at;
    }
    r->sampled_at=ohc_lease_now();return r->sampled_at<end;
}
static int map(posix_spawn_file_actions_t *actions,int src,int dst) {
    int high=fcntl(src,F_DUPFD_CLOEXEC,20);assert(high>=20);
    assert(posix_spawn_file_actions_adddup2(actions,high,dst)==0);
    assert(posix_spawn_file_actions_addclose(actions,high)==0);
    return high;
}
static void pair(int p[2],bool pipe_pair) {
    assert((pipe_pair?pipe(p):socketpair(AF_UNIX,SOCK_STREAM,0,p))==0);
    for(int i=0;i<2;++i)assert(fcntl(p[i],F_SETFD,FD_CLOEXEC)==0);
}
int main(int argc,char **argv) {
    const char *cases[]={"lease-eof","lease-stop","missing-prearm","wrong-observer-binding","stale-final",
        "missing-final","wrong-attempt","missing-custody","wrong-custody","wrong-config","old-journal"};
    assert(argc==4);
    observer_fixture c={.media=-1};
    assert(signal(SIGPIPE,SIG_IGN)!=SIG_ERR);
    unsigned mode=0;
    while(mode<sizeof(cases)/sizeof(*cases) && strcmp(cases[mode],argv[3]))mode++;
    assert(mode<sizeof(cases)/sizeof(*cases));c.trust.mode=mode;
    int directory=open(argv[2],O_RDONLY|O_DIRECTORY|O_CLOEXEC);
    assert(directory>=0);c.directory=directory;
    c.log=openat(directory,"trace",O_RDONLY|O_CREAT|O_CLOEXEC,0600);assert(c.log>=0);
    int64_t deadline=ohc_lease_now()+8000;
    c.trust.pins=(ohc_guard_provision_pins){.version=OHC_GUARD_PROVISION_VERSION,.size=sizeof(c.trust.pins),.attempt=11,
        .binding={.launch={.instance={1},.caller_token={2},.guard_token={3},.generation=4,
            .policy_epoch=5,.connection=6,.deadline=deadline},
            .video={.instance={1},.peer={7},.profile={8},.generation=4,.deadline=deadline}},.guard_incarnation={9}};
    ohc_guard_provision_pins pins=c.trust.pins;
    int original[2],observer[2],pin_fd[2],trust_fd[2],transport[2];
    pair(original,false);pair(observer,false);pair(transport,false);pair(pin_fd,true);pair(trust_fd,true);
    assert(!fstat(original[0],&c.trust.endpoints[0]) && !fstat(observer[0],&c.trust.endpoints[1]));
    if(mode==BAD_ATTEMPT)++pins.attempt;
    if(mode==OLD_JOURNAL) {
        ohc_recovery_journal journal;
        assert(ohc_recovery_journal_open(&journal,directory,&pins.binding,pins.guard_incarnation)==OHC_R_FRESH);
        ohc_recovery_journal_close(&journal);
    }
    assert(write(pin_fd[1],&pins,sizeof(pins))==(ssize_t)sizeof(pins));assert(close(pin_fd[1])==0);
    assert(write(trust_fd[1],&c.trust,sizeof(c.trust))==(ssize_t)sizeof(c.trust));assert(close(trust_fd[1])==0);
    posix_spawn_file_actions_t actions;assert(!posix_spawn_file_actions_init(&actions));
    int sources[]={map(&actions,observer[0],OHC_GUARD_OBSERVER_FD),map(&actions,original[0],OHC_GUARD_LEASE_FD),
        map(&actions,pin_fd[0],OHC_GUARD_PINS_FD),map(&actions,trust_fd[0],TRUST),
        map(&actions,directory,STORAGE),map(&actions,original[1],OWNER_LEASE),map(&actions,transport[0],TEST_MEDIA)};
    char *const args[]={argv[1],NULL},*const env[]={NULL};
    pid_t guard;
    assert(posix_spawn(&guard,args[0],&actions,NULL,args,env)==0);
    assert(!posix_spawn_file_actions_destroy(&actions));
    for(size_t i=0;i<sizeof(sources)/sizeof(*sources);++i)assert(close(sources[i])==0);
    assert(!close(observer[0]) && !close(original[0]) && !close(original[1]) && !close(transport[0]));
    assert(!close(pin_fd[0]) && !close(trust_fd[0]));c.transport=transport[1];
    ohc_observer_channel channel={0};
    if(mode==BAD_OBSERVER)++pins.binding.launch.connection;
    assert(ohc_observer_channel_adopt(&channel,observer[1],&pins.binding,pins.guard_incarnation));
    while(ohc_observer_channel_serve(&channel,deadline,collect,&c)) {}
    ohc_observer_channel_close(&channel);
    int status;
    assert(waitpid(guard,&status,0)==guard && WIFEXITED(status));
    bool restored=mode==EOF_STOP || mode==FRAME_STOP;
    int exit_code=restored?0:(mode==BAD_ATTEMPT || mode==BAD_CONFIG)?78:79;
    if(WEXITSTATUS(status)!=exit_code)fprintf(stderr,"%s exit=%d, expected=%d\n",argv[3],WEXITSTATUS(status),exit_code);
    assert(WEXITSTATUS(status)==exit_code);
    unsigned char effects[32];ssize_t n=pread(c.log,effects,sizeof(effects),0);
    if(restored || mode==OLD_FINAL || mode==NO_FINAL) {
        const unsigned char expected[]={OHC_N_ARM,OHC_N_UNLOAD_DAEMON,OHC_N_UNLOAD_TOOL,OHC_N_UNLOAD_STACK,
            OHC_N_LOAD_STACK,OHC_N_START_ORIGINAL,OHC_N_REVOKE,OHC_N_UNLOAD_STACK,OHC_N_LOAD_TOOL,
            OHC_N_LOAD_DAEMON,OHC_N_LOAD_STACK,OHC_N_FINALIZE};
        assert(c.active && c.revoked_at && c.prearm==1 && c.final==1 && n==(ssize_t)sizeof(expected) && !memcmp(effects,expected,sizeof(expected)));
        assert(c.stop_denied==(mode==FRAME_STOP));
    } else if(mode==NO_CUSTODY || mode==BAD_CUSTODY) {
        assert(!c.prearm && !c.running && !c.final && n==0);
    } else assert(n==0 && !c.final);
    ohc_recovery_journal journal;
    assert(ohc_recovery_journal_open(&journal,directory,&c.trust.pins.binding,c.trust.pins.guard_incarnation)==
        (restored?OHC_R_FINALIZED:(mode==BAD_ATTEMPT || mode==BAD_CONFIG)?OHC_R_FRESH:OHC_R_OUTSTANDING));
    if(restored)assert(journal.last.state==OHC_N_RESTORED && journal.last.child==OHC_R_EXITED && journal.last.revoked);
    else if(mode==NO_CUSTODY || mode==BAD_CUSTODY)assert(journal.last.state==OHC_N_NEW);
    else if(mode!=BAD_ATTEMPT && mode!=BAD_CONFIG && mode!=OLD_JOURNAL)assert(journal.last.state==OHC_N_UNRESOLVED);
    ohc_recovery_journal_close(&journal);
    printf("LIVE_GUARD_OK %s prearm=%u running=%u final=%u active=%d restored=%d\n",argv[3],c.prearm,c.running,c.final,c.active,restored);
    return 0;
}
#endif
#endif
