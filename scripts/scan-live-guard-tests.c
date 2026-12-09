#define _POSIX_C_SOURCE 200809L
#ifdef __APPLE__
#define _DARWIN_C_SOURCE
#endif
#include "../theos/scan-owner/ScanStartRoleIssuer.h"
#include "../theos/mach-receipt-candidate/IssuerLease.h"
#include "../theos/scan-owner/ScanRecoveryObserverChannel.h"
#include "../theos/scan-owner/ScanRecoveryJournal.h"
#include "../theos/scan-owner/ScanOwnerConfigurationGate.h"
#include "../theos/scan-owner/ScanGuardForegroundHandoff.h"
#include <assert.h>
#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <signal.h>
#include <spawn.h>
#include <stdio.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>
#ifdef OHC_LIVE_GUARD_MACH_DRIVER
#include "../theos/scan-owner/ScanFixedLauncherForeground.h"
#endif

/* Private ABI of the separately linked inert fixture. None of these test
 * descriptors, synthetic facts or native effect substitutes are in the package. */
enum { TRUST=9, STORAGE=10, OWNER_TRANSFER=11, TEST_OWNER_ROLE=1 };
enum { EOF_STOP, FRAME_STOP, NO_PREARM, BAD_OBSERVER, OLD_FINAL, NO_FINAL,
    BAD_ATTEMPT, NO_CUSTODY, BAD_CUSTODY, BAD_CONFIG, OLD_JOURNAL, FOREGROUND_MISSING, FOREGROUND_OWNER_SWAPPED, FOREGROUND_CANCEL,
    FOREGROUND_WRONG_PIN, FOREGROUND_CANCEL_DURING_SAMPLE, FOREGROUND_MACH };
typedef struct {
    ohc_guard_provision_pins pins;
    struct stat endpoints[3], owner_endpoints[3];
    uint64_t foreground_deadline_ns;
    unsigned mode;
    uint64_t nonce;
} trust_record;
typedef struct { uint64_t attempt, nonce; int64_t deadline; uint64_t role; } owner_offer;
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
    /* The same-transaction Mach fixture gets synthetic configuration before
     * it is allowed to possess the real foreground control role. */
    int preconfigured=open(".fixture-owner-config",O_RDONLY|O_CLOEXEC);
    assert(preconfigured>=0 || errno==ENOENT);
    if(preconfigured>=0)assert(freopen(".fixture-owner-diagnostics","w",stderr));
    assert(read_all(preconfigured>=0?preconfigured:3,&config,sizeof(config)));
    if(preconfigured>=0)assert(!close(preconfigured) && config.mode==FOREGROUND_MACH);
    assert(fcntl(OHC_GUARD_OBSERVER_FD,F_GETFD)<0 && fcntl(OHC_GUARD_LEASE_FD,F_GETFD)<0);
    ohc_lease_channel lease={.fd=5,.generation=config.generation,.deadline=config.deadline};
    if(config.mode==FOREGROUND_CANCEL_DURING_SAMPLE) {
        /* Tell the observer that ARM is queued before it lets Guard advance
         * from its first post-spawn sample to the foreground sample. */
        ohc_lease_frame request={.op=OHC_L_ARM,.sequence=1,.generation=config.generation,
            .deadline=config.deadline},reply;
        assert(ohc_lease_write(lease.fd,&request,1000));
        assert(write(4,"R",1)==1);
        assert(ohc_lease_read(lease.fd,&reply,1000) && reply.op==OHC_L_OK &&
               reply.sequence==request.sequence && reply.generation==request.generation &&
               reply.deadline==request.deadline && !reply.flags && !reply.status);
    } else assert(ohc_lease_exchange(&lease,OHC_L_ARM,0,0));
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
    for(int fd=STORAGE;fd<=OWNER_TRANSFER;fd++)assert(fcntl(fd,F_SETFD,FD_CLOEXEC)==0);
    fixture=(ohc_native_authority){.trust=grant,.log=openat(STORAGE,"trace",O_WRONLY|O_APPEND|O_CLOEXEC)};
    assert(fixture.log>=0);
    issued=true;
    return &fixture;
}
bool ohc_native_authority_verify_guard_foreground(ohc_native_authority *a,
    const ohc_guard_provision_pins *guard,int publisher,ohc_guard_foreground_pin *pin) {
    static bool taken;
    if(!issued || taken || a!=&fixture || !a->trust.foreground_deadline_ns ||
       publisher!=OHC_GUARD_FOREGROUND_FD || !same_endpoint(publisher,&a->trust.endpoints[2]))return false;
    const ohc_guard_foreground_pin original={.guard=a->trust.pins,.deadline_ns=a->trust.foreground_deadline_ns};
    if(!ohc_guard_foreground_pin_matches(&original,guard))return false;
    taken=true;
    *pin=original;
    return true;
}
bool ohc_native_authority_verify_guard_owner(ohc_native_authority *a,
    const ohc_guard_provision_pins *pins,int control,int media,int lease) {
    static bool attempted;
    assert(!attempted && issued && a==&fixture);
    attempted=true;
    const ohc_guard_foreground_pin original={.guard=a->trust.pins,.deadline_ns=a->trust.foreground_deadline_ns};
    return ohc_guard_foreground_pin_matches(&original,pins) &&
        same_endpoint(control,&a->trust.owner_endpoints[0]) &&
        same_endpoint(media,&a->trust.owner_endpoints[1]) &&
        same_endpoint(lease,&a->trust.owner_endpoints[2]);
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
    if(effect==OHC_N_FINALIZE) {
        /* Fixture only: arm the freshness clock at the simulated cleanup
         * milestone, not at media EOF before several service checkpoints. */
        const int64_t completed=ohc_lease_now();
        int stamp=openat(STORAGE,"fixture-finalize-clock",O_CREAT|O_EXCL|O_NOFOLLOW|O_WRONLY|O_CLOEXEC,0600);
        if(stamp<0)return false;
        const bool written=completed>0 && write(stamp,&completed,sizeof(completed))==(ssize_t)sizeof(completed);
        if(close(stamp) || !written)return false;
    }
    unsigned char e=(unsigned char)effect;
    return write(a->log,&e,1)==1;
}
bool ohc_native_authority_sample(ohc_native_authority *a,uint64_t q,ohc_native_sample *s) {
    (void)a;(void)q;(void)s;assert(!"Guard bypassed the independent observer");return false;
}
ohc_start_role_issuer *ohc_native_authority_start_roles(ohc_native_authority *a,ohc_start_role_pin *p) {
    assert(a==&fixture && issued && !a->issuer);
    assert(a->trust.mode!=FOREGROUND_MACH && a->trust.mode!=FOREGROUND_OWNER_SWAPPED);
    *p=(ohc_start_role_pin){.attempt=a->trust.pins.attempt,.binding=a->trust.pins.binding};
    memcpy(p->guard,a->trust.pins.guard_incarnation,16);
    owner_offer offer={0};
    int roles[3];
    bool received=ohc_issuer_rights_receive(OWNER_TRANSFER,&offer,sizeof(offer),roles,3);
    assert(close(OWNER_TRANSFER)==0); /* No second offer for this exec. */
    if(!received)return NULL;
    if(offer.attempt!=p->attempt || offer.nonce!=a->trust.nonce ||
       offer.deadline!=p->binding.launch.deadline || offer.role!=TEST_OWNER_ROLE) {
        for(unsigned i=0;i<3;i++)assert(close(roles[i])==0);
        return NULL;
    }
    ohc_start_owner_roles original={.control=roles[0],.media=roles[1],.lease=roles[2]};
    a->issuer=ohc_start_role_issuer_import_owner(a,p,&original);
    assert(original.control<0 && original.media<0 && original.lease<0);
    return a->issuer;
}
#else
#ifdef OHC_LIVE_GUARD_MACH_DRIVER
struct ohc_native_authority { ohc_start_role_pin pin; int directory; };
bool ohc_native_authority_binding(ohc_native_authority *a,ohc_native_binding *b) {
    if(!a)return false;
    *b=a->pin.binding;return true;
}
bool ohc_native_authority_recovery(ohc_native_authority *a,int *fd,uint8_t guard[16]) {
    if(!a)return false;
    *fd=a->directory;memcpy(guard,a->pin.guard,16);return true;
}
bool ohc_native_authority_sample(ohc_native_authority *a,uint64_t q,ohc_native_sample *s) {
    (void)a;(void)q;(void)s;return false;
}
bool ohc_native_fixed_apply(ohc_native_authority *a,ohc_native_effect e) {
    (void)a;(void)e;return false;
}
ohc_native_child ohc_native_fixed_original_state(ohc_native_authority *a) {(void)a;return OHC_N_CHILD_UNKNOWN;}
static audit_token_t launcher_token;
static bool launcher_peer(const audit_token_t *token,void *ctx) {
    (void)ctx;return !memcmp(token->val,launcher_token.val,sizeof(launcher_token.val));
}
bool ohc_identity_check(const audit_token_t *token,void *ctx) {
    const ohc_receipt_identity *identity=ctx;
    return identity && identity->configured && identity->hash[0]==42 && launcher_peer(token,NULL);
}
static bool launcher_guard(const audit_token_t *token,uint64_t a,uint64_t d,const uint8_t guard[16],const ohc_video_binding *video,void *ctx) {
    const ohc_guard_foreground_receiver *r=ctx;
    return launcher_peer(token,NULL) && a==r->pin.guard.attempt && d==r->pin.deadline_ns &&
        !memcmp(r->pin.guard.guard_incarnation,guard,16) && ohc_guard_foreground_live(r) &&
        !memcmp(video,&r->pin.guard.binding.video,sizeof(*video));
}
static mach_port_t capture_launcher_token(void) {
    mach_port_t service;
    assert(!mach_port_allocate(mach_task_self(),MACH_PORT_RIGHT_RECEIVE,&service));
    assert(!mach_port_insert_right(mach_task_self(),service,service,MACH_MSG_TYPE_MAKE_SEND));
    mach_msg_header_t ping={.msgh_bits=MACH_MSGH_BITS(MACH_MSG_TYPE_COPY_SEND,0),
        .msgh_size=sizeof(ping),.msgh_remote_port=service,.msgh_id=1};
    assert(!mach_msg(&ping,MACH_SEND_MSG,sizeof(ping),0,MACH_PORT_NULL,0,MACH_PORT_NULL));
    struct { mach_msg_header_t header; mach_msg_audit_trailer_t audit; } capture;
    assert(!mach_msg(&capture.header,MACH_RCV_MSG|MACH_RCV_TIMEOUT|
        MACH_RCV_TRAILER_TYPE(MACH_MSG_TRAILER_FORMAT_0)|MACH_RCV_TRAILER_ELEMENTS(MACH_RCV_TRAILER_AUDIT),
        0,sizeof(capture),service,1000,MACH_PORT_NULL));
    assert(capture.audit.msgh_trailer_size>=sizeof(capture.audit));
    launcher_token=capture.audit.msgh_audit;
    assert(launcher_token.val[5]==(uint32_t)getpid() && launcher_token.val[7]);
    return service;
}
#endif
static void pause_ms(long ms) {
    struct timespec t={.tv_nsec=ms*1000000};(void)nanosleep(&t,NULL);
}
typedef struct {
    trust_record trust;
    int log, media, directory;
    unsigned prearm, running, final;
    bool arm_queued, active, stop_denied, stop_sent;
    ohc_guard_foreground_receiver foreground;
    uint64_t last_query;
    int64_t baseline_at, stop_requested_at, revoked_at;
} observer_fixture;
static void audit_checkpoint(const observer_fixture *c,ohc_native_state expected,ohc_recovery_child child) {
    int file=openat(c->directory,"recovery.journal",O_RDONLY|O_CLOEXEC);
    assert(file>=0);
    uint8_t bytes[OHC_RECOVERY_RECORD_SIZE];
    assert(lseek(file,-(off_t)sizeof(bytes),SEEK_END)>=0);
    assert(read(file,bytes,sizeof(bytes))==(ssize_t)sizeof(bytes));
    assert(close(file)==0);
    ohc_recovery_record latest={0};
    bool decoded=ohc_recovery_record_decode(&latest,bytes);
    if(!decoded || latest.state!=expected || latest.child!=child || latest.intent) {
        fprintf(stderr,"journal decoded=%d seq=%llu state=%d expected=%d child=%d expected_child=%d intent=%u revoked=%d\n",
            decoded,(unsigned long long)latest.sequence,latest.state,expected,latest.child,child,latest.intent,latest.revoked);
        int diagnostic=openat(c->directory,".fixture-owner-diagnostics",O_RDONLY|O_CLOEXEC);
        if(diagnostic>=0) {
            char detail[512];ssize_t n=read(diagnostic,detail,sizeof(detail));
            if(n>0)(void)fwrite(detail,1,(size_t)n,stderr);
            (void)close(diagnostic);
        }
    }
    assert(decoded && latest.state==expected && latest.child==child && !latest.intent);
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
    const bool cancel_case=c->trust.mode==FOREGROUND_CANCEL_DURING_SAMPLE;
    const bool cancel_during_sample=cancel_case && !c->stop_sent && started && !revoked &&
        phase==OHC_OBSERVE_RUNNING && end==c->baseline_at+OHC_OBSERVER_WINDOW_MS;
    if(cancel_case && started && !revoked && !c->arm_queued) {
        assert(phase==OHC_OBSERVE_RUNNING);
        struct pollfd owner_ready={.fd=c->media,.events=POLLIN};
        const int64_t remaining=c->baseline_at+OHC_OBSERVER_WINDOW_MS-ohc_lease_now();
        assert(remaining>0 && remaining<=OHC_OBSERVER_WINDOW_MS);
        assert(poll(&owner_ready,1,(int)remaining)==1);
        char ready;
        assert(recv(c->media,&ready,1,MSG_DONTWAIT)==1 && ready=='R');
        c->arm_queued=true;
    }
    if(cancel_during_sample && !c->active) {
        struct pollfd owner_ready={.fd=c->media,.events=POLLIN};
        const int64_t remaining=end-ohc_lease_now();
        assert(remaining>0 && remaining<=OHC_OBSERVER_WINDOW_MS);
        assert(poll(&owner_ready,1,(int)remaining)==1);
    }
    if(started) {
        char m;
        ssize_t got;
        if(c->media>=0)got=recv(c->media,&m,1,MSG_DONTWAIT);
        else {got=-1;errno=EAGAIN;}
        r->sample.original=OHC_N_CHILD_RUNNING;
        if(got==1 && m=='A') {
            assert(!c->active && !revoked);c->active=true;
            c->stop_requested_at=ohc_lease_now();
            if(!c->trust.foreground_deadline_ns || c->trust.mode==FOREGROUND_MACH) {
                assert(write(c->media,"S",1)==1);c->stop_sent=true;
            }
        } else if(got==1) {
            assert(m=='D' && c->active && revoked);c->stop_denied=true;
        } else if(!got) {
            assert(revoked);pause_ms(10);r->sample.original=OHC_N_CHILD_EXITED;
        } else assert(errno==EAGAIN || errno==EWOULDBLOCK);
    }
    if(cancel_during_sample) {
        assert(c->active);
        /* Close our write side while the independent foreground sample is
         * still in flight. Keep the read side to prove no frame escaped. */
        audit_checkpoint(c,OHC_N_ACTIVE,OHC_R_RUNNING);
        assert(!shutdown(c->foreground.fd,SHUT_WR));
        c->stop_requested_at=ohc_lease_now();c->stop_sent=true;
    }
    if(revoked && c->active && !c->revoked_at) {
        c->revoked_at=ohc_lease_now();
        assert(c->revoked_at>=c->stop_requested_at && c->revoked_at<p->binding.launch.deadline &&
               c->revoked_at-c->stop_requested_at<OHC_LEASE_HEARTBEAT_MS/2);
    }
    if(phase==OHC_OBSERVE_FINAL) {
        if(cancel_case)assert(c->arm_queued && c->stop_sent);
        assert(c->active && revoked && r->sample.original==OHC_N_CHILD_EXITED);
        if(c->trust.mode==NO_FINAL)return false;
        r->sample.fence=OHC_N_FENCE_FINALIZED;
        int stamp=openat(c->directory,"fixture-finalize-clock",O_RDONLY|O_NOFOLLOW|O_CLOEXEC);
        assert(stamp>=0 && read(stamp,&r->cleanup_at,sizeof(r->cleanup_at))==(ssize_t)sizeof(r->cleanup_at));
        assert(!close(stamp) && r->cleanup_at>c->baseline_at);
        if(c->trust.mode==OLD_FINAL)r->cleanup_at=1;
    }
    r->sampled_at=ohc_lease_now();
    if(phase==OHC_OBSERVE_PREARM)c->baseline_at=r->sampled_at;
    return r->sampled_at<end;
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
        "missing-final","wrong-attempt","missing-custody","wrong-custody","wrong-config","old-journal",
        "foreground-missing","foreground-owner-swapped","foreground-cancel","foreground-wrong-pin","foreground-cancel-during-sample",
#ifdef OHC_LIVE_GUARD_MACH_DRIVER
        "foreground-mach",
#endif
    };
    assert(argc==4);
    observer_fixture c={.media=-1,.foreground={.fd=-1}};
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
    int original[2],observer[2],pin_fd[2],trust_fd[2],transport[2],control[2],media[2];
    pair(original,false);pair(observer,false);pair(control,false);pair(media,false);
    pair(pin_fd,true);pair(trust_fd,true);
    int admission[2]={-1,-1};
    const bool direct_owner=mode==FOREGROUND_MACH || mode==FOREGROUND_OWNER_SWAPPED;
    if(mode==EOF_STOP || mode==FRAME_STOP || direct_owner || mode>=FOREGROUND_CANCEL) {
        pair(admission,false);
        assert(!fstat(admission[0],&c.trust.endpoints[2]));
        c.trust.foreground_deadline_ns=(uint64_t)deadline*1000000+1234;
        c.foreground=(ohc_guard_foreground_receiver){.fd=admission[1],.pin={.guard=pins,
            .deadline_ns=c.trust.foreground_deadline_ns+(mode==FOREGROUND_WRONG_PIN)}};
        assert(ohc_guard_foreground_prepare(c.foreground.fd));
    }
    assert(ohc_issuer_socket_pair(SOCK_DGRAM,transport));
    c.media=media[0];c.trust.nonce=UINT64_C(0x5a8c03df35764eb1);
    owner_config config={.generation=pins.binding.launch.generation,.deadline=deadline,.mode=mode};
    int config_fd=control[0];
    if(mode==FOREGROUND_MACH) {
        assert(!fchdir(directory));
        config_fd=openat(directory,".fixture-owner-config",O_CREAT|O_EXCL|O_WRONLY|O_CLOEXEC,0600);
        assert(config_fd>=0);
    }
    assert(write(config_fd,&config,sizeof(config))==(ssize_t)sizeof(config));
    if(mode==FOREGROUND_MACH)assert(!close(config_fd));
    owner_offer offer={.attempt=pins.attempt,.nonce=c.trust.nonce,.deadline=deadline,
        .role=mode==BAD_CUSTODY?99:TEST_OWNER_ROLE};
    int transferred[]={control[1],media[1],original[1]};
#ifdef OHC_LIVE_GUARD_MACH_DRIVER
    ohc_native_authority launcher={.directory=directory,.pin={.attempt=pins.attempt,.binding=pins.binding}};
    memcpy(launcher.pin.guard,pins.guard_incarnation,16);
    ohc_start_role_issuer *issuer=NULL;
    ohc_fixed_launcher_foreground transaction={0};
    ohc_owner_attempt client={0};
    mach_port_t service=MACH_PORT_NULL;
    if(mode==FOREGROUND_MACH) {
        ohc_lease_channel lease={.fd=original[1],.generation=pins.binding.launch.generation,.deadline=deadline};
        issuer=ohc_start_role_issuer_create(&launcher,&launcher.pin,&lease);
        assert(issuer && lease.fd==-1);
        ohc_start_owner_roles owner=ohc_start_role_take_owner(issuer,&launcher,&launcher.pin);
        assert(owner.lease>=0 && owner.media>=0 && owner.control>=0);
        transferred[0]=owner.control;transferred[1]=owner.media;transferred[2]=owner.lease;
        assert(!close(control[0]) && !close(media[0]));
        control[0]=media[0]=c.media=-1;
    }
#endif
    if(direct_owner) {
        for(unsigned i=0;i<3;++i)assert(!fstat(transferred[i], &c.trust.owner_endpoints[i]));
        if(mode==FOREGROUND_MACH)assert(!close(control[1]) && !close(media[1]));
    } else {
        if(mode!=NO_CUSTODY)assert(ohc_issuer_rights_send(transport[1],&offer,sizeof(offer),transferred,3));
        assert(!close(control[1]) && !close(media[1]));
        if(mode!=NO_CUSTODY)assert(!close(transferred[2]));
    }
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
        map(&actions,directory,STORAGE),map(&actions,transport[0],OWNER_TRANSFER)};
    int direct_sources[3]={-1,-1,-1};
    if(direct_owner) {
        bool swapped=mode==FOREGROUND_OWNER_SWAPPED;
        direct_sources[0]=map(&actions,transferred[swapped?1:0],OHC_GUARD_OWNER_CONTROL_FD);
        direct_sources[1]=map(&actions,transferred[swapped?0:1],OHC_GUARD_OWNER_MEDIA_FD);
        direct_sources[2]=map(&actions,transferred[2],OHC_GUARD_OWNER_LEASE_FD);
    }
    int admission_source=-1;
    char *const args[]={argv[1],NULL},*const env[]={NULL};
    pid_t guard;
#ifdef OHC_LIVE_GUARD_MACH_DRIVER
    if(issuer) {
        service=capture_launcher_token();
        ohc_fixed_launcher_foreground_input input={.proof=c.foreground,.receive=service,.publisher=admission[0],
            .identity={.configured=true,.hash={42}},.sender=launcher_token};
        assert(ohc_fixed_launcher_foreground_adopt(&transaction,&launcher,issuer,&launcher.pin,&input));
        assert(input.proof.fd<0 && input.publisher<0 && !MACH_PORT_VALID(input.receive));
        admission[0]=ohc_fixed_launcher_foreground_take_publisher(&transaction);
        assert(admission[0]>OHC_GUARD_FOREGROUND_FD && ohc_fixed_launcher_foreground_take_publisher(&transaction)<0);
        c.foreground=(ohc_guard_foreground_receiver){.fd=-1};
        ohc_guard_foreground_receiver *proof=&transaction.input.proof;
        assert(ohc_owner_begin(&client,service,launcher.pin.attempt,proof->pin.deadline_ns,true,
            launcher_peer,launcher_guard,proof));
        ohc_owner_session empty=OHC_OWNER_SESSION_EMPTY;
        assert(ohc_fixed_launcher_foreground_pump(&transaction) && !transaction.grant.sealed);
        assert(ohc_owner_poll(&client,launcher.pin.attempt,true,&empty)==OHC_OWNER_PENDING);
    } else
#endif
    if(admission[0]>=0) {
        /* The real Guard cannot publish before exec. A launcher may already
         * poll here; that must not burn its only transaction. */
        assert(ohc_guard_foreground_poll(&c.foreground)==OHC_GUARD_FOREGROUND_PENDING &&
            !c.foreground.attempted && !ohc_guard_foreground_live(&c.foreground));
    }
    if(admission[0]>=0)admission_source=map(&actions,admission[0],OHC_GUARD_FOREGROUND_FD);
    assert(posix_spawn(&guard,args[0],&actions,NULL,args,env)==0);
    assert(!posix_spawn_file_actions_destroy(&actions));
    for(size_t i=0;i<sizeof(sources)/sizeof(*sources);++i)assert(close(sources[i])==0);
    if(direct_owner)for(unsigned i=0;i<3;i++)
        assert(!close(direct_sources[i]) && !close(transferred[i]));
    if(admission_source>=0)assert(!close(admission_source) && !close(admission[0]));
    assert(!close(observer[0]) && !close(original[0]) && !close(transport[0]));
    assert(!close(pin_fd[0]) && !close(trust_fd[0]));
    ohc_observer_channel channel={0};
    if(mode==BAD_OBSERVER)++pins.binding.launch.connection;
    assert(ohc_observer_channel_adopt(&channel,observer[1],&pins.binding,pins.guard_incarnation));
    while(ohc_observer_channel_serve(&channel,deadline,collect,&c)) {
#ifdef OHC_LIVE_GUARD_MACH_DRIVER
        if(issuer) {
            if(!transaction.grant.spent) {
                assert(ohc_fixed_launcher_foreground_pump(&transaction));
                if(transaction.grant.spent) {
                    audit_checkpoint(&c,OHC_N_ACTIVE,OHC_R_RUNNING);
                    ohc_owner_session session=OHC_OWNER_SESSION_EMPTY;
                    assert(ohc_owner_poll(&client,launcher.pin.attempt,true,&session)==OHC_OWNER_GRANTED);
                    assert(!MACH_PORT_VALID(transaction.input.receive));
                    control[0]=session.control;media[0]=c.media=session.media;
                }
            }
            continue;
        }
#endif
        if(mode==FOREGROUND_CANCEL_DURING_SAMPLE || c.foreground.fd<0 || c.stop_sent || c.foreground.attempted ||
           (!c.active && mode!=FOREGROUND_MACH))continue;
        struct pollfd input={.fd=c.foreground.fd,.events=POLLIN};
        if(poll(&input,1,0)!=1)continue;
        assert(c.active);
        audit_checkpoint(&c,OHC_N_ACTIVE,OHC_R_RUNNING);
        ohc_guard_foreground_result result=ohc_guard_foreground_poll(&c.foreground);
        bool admitted=mode!=FOREGROUND_WRONG_PIN;
        assert(result==(admitted?OHC_GUARD_FOREGROUND_ACCEPTED:OHC_GUARD_FOREGROUND_DENIED));
        assert(ohc_guard_foreground_poll(&c.foreground)==OHC_GUARD_FOREGROUND_DENIED);
        assert(ohc_guard_foreground_live(&c.foreground)==admitted);
        c.stop_sent=true;
        if(mode==FOREGROUND_CANCEL || mode==FOREGROUND_WRONG_PIN) {
            assert(!close(c.foreground.fd));c.foreground.fd=-1;
        } else assert(write(c.media,"S",1)==1);
    }
    ohc_observer_channel_close(&channel);
    int status;
    assert(waitpid(guard,&status,0)==guard && WIFEXITED(status));
    if(mode==NO_CUSTODY)assert(!close(original[1]));
#ifdef OHC_LIVE_GUARD_MACH_DRIVER
    if(issuer) {
        assert(c.active && c.stop_sent && transaction.grant.spent);
        assert(!ohc_fixed_launcher_foreground_pump(&transaction));
        ohc_fixed_launcher_foreground_close(&transaction);
        assert(!mach_port_deallocate(mach_task_self(),service));
        char unexpected;
        assert(recv(control[0],&unexpected,1,MSG_DONTWAIT)==0 && recv(media[0],&unexpected,1,MSG_DONTWAIT)==0);
        ohc_start_role_issuer_destroy(issuer);
    }
#endif
    assert(!close(control[0]) && !close(media[0]) && !close(transport[1]));
    if(c.foreground.fd>=0) {
        assert((c.stop_sent || mode==FOREGROUND_OWNER_SWAPPED) && !ohc_guard_foreground_live(&c.foreground));
        if(mode==FOREGROUND_CANCEL_DURING_SAMPLE || mode==FOREGROUND_OWNER_SWAPPED) {
            char unexpected;
            assert(!c.foreground.attempted && recv(c.foreground.fd,&unexpected,1,MSG_DONTWAIT)==0);
        } else assert(c.foreground.accepted);
        assert(!close(c.foreground.fd));
    }
    bool restored=mode==EOF_STOP || mode==FRAME_STOP || mode>=FOREGROUND_CANCEL;
    if(c.trust.foreground_deadline_ns && !direct_owner)assert(c.stop_sent &&
        c.foreground.attempted==(mode!=FOREGROUND_CANCEL_DURING_SAMPLE));
    const bool denied_before_journal=mode==BAD_ATTEMPT || mode==BAD_CONFIG ||
        mode==FOREGROUND_MISSING || mode==FOREGROUND_OWNER_SWAPPED;
    int exit_code=restored?0:denied_before_journal?78:79;
    unsigned char effects[32];ssize_t n=pread(c.log,effects,sizeof(effects),0);
    if(WEXITSTATUS(status)!=exit_code) {
        fprintf(stderr,"%s exit=%d expected=%d prearm=%u running=%u final=%u active=%d effects=",
            argv[3],WEXITSTATUS(status),exit_code,c.prearm,c.running,c.final,c.active);
        for(ssize_t i=0;i<n;i++)fprintf(stderr," %u",effects[i]);
        fputc('\n',stderr);
    }
    assert(WEXITSTATUS(status)==exit_code);
    if(restored || mode==OLD_FINAL || mode==NO_FINAL) {
        const unsigned char expected[]={OHC_N_ARM,OHC_N_UNLOAD_DAEMON,OHC_N_UNLOAD_TOOL,OHC_N_UNLOAD_STACK,
            OHC_N_LOAD_STACK,OHC_N_START_ORIGINAL,OHC_N_REVOKE,OHC_N_UNLOAD_STACK,OHC_N_LOAD_TOOL,
            OHC_N_LOAD_DAEMON,OHC_N_LOAD_STACK,OHC_N_FINALIZE};
        assert(c.active && c.revoked_at && c.prearm==1 && c.final==1 && n==(ssize_t)sizeof(expected) && !memcmp(effects,expected,sizeof(expected)));
        assert(c.stop_denied==(mode==FRAME_STOP));
    } else if(mode==NO_CUSTODY || mode==BAD_CUSTODY || mode==FOREGROUND_MISSING || mode==FOREGROUND_OWNER_SWAPPED) {
        assert(!c.prearm && !c.running && !c.final && n==0);
    } else assert(n==0 && !c.final);
    ohc_recovery_journal journal;
    assert(ohc_recovery_journal_open(&journal,directory,&c.trust.pins.binding,c.trust.pins.guard_incarnation)==
        (restored?OHC_R_FINALIZED:denied_before_journal?OHC_R_FRESH:OHC_R_OUTSTANDING));
    if(restored)assert(journal.last.state==OHC_N_RESTORED && journal.last.child==OHC_R_EXITED && journal.last.revoked);
    else if(mode==NO_CUSTODY || mode==BAD_CUSTODY)assert(journal.last.state==OHC_N_NEW);
    else if(!denied_before_journal && mode!=OLD_JOURNAL)assert(journal.last.state==OHC_N_UNRESOLVED);
    ohc_recovery_journal_close(&journal);
    printf("LIVE_GUARD_OK %s prearm=%u running=%u final=%u active=%d restored=%d\n",argv[3],c.prearm,c.running,c.final,c.active,restored);
    return 0;
}
#endif
#endif
