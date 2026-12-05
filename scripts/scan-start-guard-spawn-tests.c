#ifndef _POSIX_C_SOURCE
#define _POSIX_C_SOURCE 200809L
#endif
#ifdef __APPLE__
#define _DARWIN_C_SOURCE
#endif
#include "../theos/scan-owner/ScanStartRoleIssuer.h"
#include "../theos/scan-owner/ScanRecoveryObserverChannel.h"
#include <assert.h>
#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <spawn.h>
#include <stdio.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

static int fixture_spawn(pid_t *,const char *,const posix_spawn_file_actions_t *,
    const posix_spawnattr_t *,char *const [],char *const []);
#define posix_spawn fixture_spawn
#include "../theos/scan-owner/ScanNativeFixedCandidate.c"
#undef posix_spawn

/* This authority and the collector's fabricated radio observations belong
 * exclusively to the standalone test executable. */
struct ohc_native_authority {
    ohc_start_role_pin pin;
    int directory;
    ohc_start_role_issuer *roles;
};
static ohc_native_authority fixture;
static const char *candidate_path;
static bool fail_spawn;
static pid_t spawned=-1;
static unsigned spawn_calls,sample_calls;

static int fixture_spawn(pid_t *child,const char *path,const posix_spawn_file_actions_t *actions,
    const posix_spawnattr_t *attrs,char *const args[],char *const env[]) {
    assert(!strcmp(path,"/var/jb/usr/libexec/openhc-owner-candidate/openhc-native-guard"));
    assert(!strcmp(args[0],path) && !args[1]);
    spawn_calls++;
    const char *executable=fail_spawn?"/dev/null/absent-guard":candidate_path;
    int error=posix_spawn(child,executable,actions,attrs,args,env);
    if(error)fprintf(stderr,"fixture posix_spawn: %s\n",strerror(error));
    if(fail_spawn)assert(error==ENOTDIR || error==ENOENT);
    if(!error)spawned=*child;
    return error;
}
bool ohc_native_authority_binding(ohc_native_authority *a,ohc_native_binding *binding) {
    if(a!=&fixture)return false;
    *binding=a->pin.binding;return true;
}
bool ohc_native_authority_recovery(ohc_native_authority *a,int *directory,uint8_t guard[16]) {
    if(a!=&fixture)return false;
    *directory=a->directory;memcpy(guard,a->pin.guard,16);return true;
}
ohc_start_role_issuer *ohc_native_authority_start_roles(ohc_native_authority *a,ohc_start_role_pin *pin) {
    if(a!=&fixture)return NULL;
    *pin=a->pin;return a->roles;
}
bool ohc_native_authority_sample(ohc_native_authority *a,uint64_t query,ohc_native_sample *sample) {
    assert(a==&fixture && query==1 && sample);
    sample_calls++;return false;
}
bool ohc_native_authority_effect(ohc_native_authority *a,ohc_native_effect effect) {
    (void)a;(void)effect;
    assert(!"unexpected native effect");return false;
}
bool ohc_native_authority_owner_descriptors(ohc_native_authority *a,int64_t n,int *c,int *m) {
    (void)a;(void)n;(void)c;(void)m;
    assert(!"unexpected Owner transfer");return false;
}
int ohc_native_authority_lease_descriptor(ohc_native_authority *a,bool owner,int64_t t) {
    (void)a;(void)owner;(void)t;
    assert(!"unexpected independent lease acquisition");return -1;
}
static void configure_fd(int fd) {
    assert(fcntl(fd,F_SETFD,FD_CLOEXEC)==0);
#ifdef __APPLE__
    int one=1;
    assert(setsockopt(fd,SOL_SOCKET,SO_NOSIGPIPE,&one,sizeof(one))==0);
#endif
}
static void pair(int ends[2]) {
    assert(socketpair(AF_UNIX,SOCK_STREAM,0,ends)==0);
    configure_fd(ends[0]);configure_fd(ends[1]);
}
static void wait_exit(pid_t child,int code) {
    int status=0;
    assert(child>0 && waitpid(child,&status,0)==child);
    if(!WIFEXITED(status) || WEXITSTATUS(status)!=code)
        fprintf(stderr,"child status=%d expected exit=%d\n",status,code);
    assert(WIFEXITED(status) && WEXITSTATUS(status)==code);
}
static void eof(int fd) {
    struct pollfd p={.fd=fd,.events=POLLIN};
    assert(poll(&p,1,2000)==1);
    /* A peer closing with unread queued bytes can deliver ECONNRESET first. */
    char byte;
    ssize_t n=read(fd,&byte,1);
    if(n<0 && errno==ECONNRESET)n=read(fd,&byte,1);
    assert(n==0);
}
static void denied(ohc_start_guard_roles roles) {
    assert(roles.observer<0 && roles.lease<0 && roles.pins_fd<0 && !roles.pins.attempt);
}
static void init(int64_t lifetime) {
    int64_t now=ohc_lease_now();assert(now>=0);
    fixture=(ohc_native_authority){.directory=open(".",O_RDONLY|O_CLOEXEC),.pin={.attempt=10,.guard={9},.binding={
        .launch={.instance={1},.caller_token={2},.guard_token={3},.generation=4,
            .policy_epoch=5,.connection=6,.deadline=now+lifetime},
        .video={.instance={1},.peer={7},.profile={8},.generation=4,.deadline=now+lifetime}}}};
    assert(fixture.directory>=0);
}
static ohc_start_owner_roles provision(int leases[2],int observers[2],bool take_owner) {
    pair(leases);pair(observers);
    ohc_lease_channel lease={.fd=leases[0],.generation=fixture.pin.binding.launch.generation,
        .deadline=fixture.pin.binding.launch.deadline};
    fixture.roles=ohc_start_role_issuer_create_with_guard(&fixture,&fixture.pin,&lease,leases[1],observers[1]);
    assert(fixture.roles && lease.fd<0 && lease.failed);
    if(take_owner)return ohc_start_role_take_owner(fixture.roles,&fixture,&fixture.pin);
    return (ohc_start_owner_roles){-1,-1,-1};
}
static bool synthetic_collect(void *context,uint64_t query,ohc_observer_phase phase,int64_t limit,
    ohc_observer_reply *reply) {
    const ohc_start_role_pin *pin=context;
    assert(query==1 && phase==OHC_OBSERVE_PREARM && limit<=pin->binding.launch.deadline);
    *reply=(ohc_observer_reply){.sampled_at=ohc_lease_now(),.sample={.binding=pin->binding,.query=query,
        .original=OHC_N_NOT_STARTED,.fence=OHC_N_FENCE_PREARM,
        .apple_jobs=OHC_N_PRESENT,.apple_processes=OHC_N_PRESENT,.apple_btserver_le_job=OHC_N_PRESENT,
        .stack_job=OHC_N_PRESENT,.stack_process=OHC_N_PRESENT,.recovery_helpers=OHC_N_ABSENT,
        .off=OHC_N_OFF_OBSERVED}};
    memcpy(reply->sample.guard_incarnation,pin->guard,16);return true;
}
static pid_t separate_observer(int peer,ohc_start_owner_roles owner,const char *mode) {
    pid_t pid=fork();assert(pid>=0);
    if(pid)return pid;
    if(owner.control>=0)close(owner.control);
    if(owner.media>=0)close(owner.media);
    close(owner.lease);
    /* Drop all inherited issuer ends before serving the separately pinned peer. */
    ohc_start_role_issuer_destroy(fixture.roles);
    ohc_start_role_pin pin=fixture.pin;
    if(!strcmp(mode,"observer-binding"))pin.binding.launch.connection++;
    if(!strcmp(mode,"observer-guard"))pin.guard[0]++;
    ohc_observer_channel channel={0};
    assert(ohc_observer_channel_adopt(&channel,peer,&pin.binding,pin.guard));
    bool served=ohc_observer_channel_serve(&channel,pin.binding.launch.deadline,synthetic_collect,&pin);
    if(served)eof(peer);
    ohc_observer_channel_close(&channel);
    _exit(served?0:1);
}
static void arm_frame(int lease,bool wrong) {
    ohc_lease_frame frame={.op=OHC_L_ARM,.generation=fixture.pin.binding.launch.generation,
        .sequence=1,.deadline=fixture.pin.binding.launch.deadline};
    if(wrong)frame.generation++;
    assert(ohc_lease_write(lease,&frame,100));
}
static void expect_denied_arm(int lease) {
    ohc_lease_frame reply;
    assert(ohc_lease_read(lease,&reply,2000));
    assert(reply.op==OHC_L_DENIED && reply.generation==fixture.pin.binding.launch.generation &&
        reply.sequence==1 && reply.deadline==fixture.pin.binding.launch.deadline && !reply.flags && !reply.status);
}
static unsigned transfer_fds(void) {
    unsigned count=0;
    for(int fd=3;fd<256;fd++)if(fcntl(fd,F_GETFD)>=0)count++;
    return count;
}
static void spawn_case(const char *mode) {
    int leases[2],observers[2];
    ohc_start_owner_roles owner=provision(leases,observers,true);
    assert(owner.lease>=0);
    bool success=!strcmp(mode,"spawn"), wrong_binding=!strcmp(mode,"observer-binding"),
        wrong_guard=!strcmp(mode,"observer-guard"), wrong_lease=!strcmp(mode,"lease-binding");
    fail_spawn=!strcmp(mode,"spawn-fail");
    pid_t collector=-1;
    if(success || wrong_binding || wrong_guard) {
        collector=separate_observer(observers[0],owner,mode);
        close(observers[0]);
    }
    if(!fail_spawn)arm_frame(owner.lease,wrong_lease);
    unsigned before=transfer_fds();
    assert(!ohc_native_fixed_launch_guard(&fixture));
    /* Failed readiness revokes the three transferred sources and both untaken foreground ends. */
    assert(transfer_fds()+5==before);
    assert(spawn_calls==1 && sample_calls==(fail_spawn?0u:1u));
    denied(ohc_start_role_take_guard(fixture.roles,&fixture,&fixture.pin));
    if(fail_spawn)assert(spawned<0);
    else {
        if(!wrong_lease)expect_denied_arm(owner.lease);
        wait_exit(spawned,78);
    }
    eof(owner.lease);
    if(collector>0)wait_exit(collector,success?0:1);
    else if(fail_spawn || wrong_lease)eof(observers[0]);
    else {
        /* No actor collects. Drain the one queued query, then demand EOF. */
        struct pollfd p={.fd=observers[0],.events=POLLIN};
        assert(poll(&p,1,1000)==1);
        char query[512];assert(read(observers[0],query,sizeof(query))>0);
        eof(observers[0]);
    }
    if(collector<0)close(observers[0]);
    close(owner.lease);close(owner.control);close(owner.media);
}
static void custody_case(const char *mode) {
    int leases[2],observers[2];
    ohc_start_owner_roles owner=provision(leases,observers,true);
    assert(owner.lease>=0);
    if(!strcmp(mode,"expired")) {
        struct timespec pause={.tv_nsec=5000000};
        while(ohc_lease_now()<fixture.pin.binding.launch.deadline)nanosleep(&pause,NULL);
        denied(ohc_start_role_take_guard(fixture.roles,&fixture,&fixture.pin));
        assert(!ohc_start_role_issuer_refresh(fixture.roles));
    } else if(!strcmp(mode,"wrong-pin")) {
        ohc_start_role_pin bad=fixture.pin;
        ohc_native_authority wrong=fixture;
        denied(ohc_start_role_take_guard(fixture.roles,&wrong,&fixture.pin));
        bad.attempt++;
        denied(ohc_start_role_take_guard(fixture.roles,&fixture,&bad));
        bad=fixture.pin;bad.guard[0]++;
        denied(ohc_start_role_take_guard(fixture.roles,&fixture,&bad));
        bad=fixture.pin;bad.binding.launch.connection++;
        denied(ohc_start_role_take_guard(fixture.roles,&fixture,&bad));
    } else if(!strcmp(mode,"authority-changed")) {
        ohc_start_role_pin old=fixture.pin;
        fixture.pin.binding.launch.connection++;
        denied(ohc_start_role_take_guard(fixture.roles,&fixture,&old));
        assert(!ohc_start_role_issuer_refresh(fixture.roles));
    } else if(!strcmp(mode,"take-once")) {
        ohc_start_guard_roles roles=ohc_start_role_take_guard(fixture.roles,&fixture,&fixture.pin);
        const int fds[]={roles.observer,roles.lease,roles.pins_fd};
        for(unsigned i=0;i<sizeof(fds)/sizeof(fds[0]);i++)
            assert(fds[i]>OHC_GUARD_PINS_FD && (fcntl(fds[i],F_GETFD)&FD_CLOEXEC));
        assert(roles.pins.attempt==fixture.pin.attempt && ohc_guard_provision_pins_valid(&roles.pins,ohc_lease_now()));
        denied(ohc_start_role_take_guard(fixture.roles,&fixture,&fixture.pin));
        ohc_start_guard_roles_close(&roles);
        for(unsigned i=0;i<sizeof(fds)/sizeof(fds[0]);i++)assert(fcntl(fds[i],F_GETFD)<0 && errno==EBADF);
    }
    ohc_start_role_issuer_destroy(fixture.roles);fixture.roles=NULL;
    eof(owner.lease);eof(observers[0]);
    close(owner.lease);close(owner.control);close(owner.media);close(observers[0]);
}
static void malformed_exec(const char *mode) {
    int leases[2],observers[2],bytes[2];
    pair(leases);pair(observers);assert(pipe(bytes)==0);
    assert(fcntl(bytes[1],F_SETFD,FD_CLOEXEC)==0);
    ohc_guard_provision_pins pins={.version=OHC_GUARD_PROVISION_VERSION,.size=sizeof(pins),
        .attempt=fixture.pin.attempt,.binding=fixture.pin.binding};
    memcpy(pins.guard_incarnation,fixture.pin.guard,16);
    size_t length=sizeof(pins);
    bool valid=!strcmp(mode,"pins-valid"),open_writer=!strcmp(mode,"pins-open-writer");
    if(!strcmp(mode,"pins-version"))pins.version++;
    if(!strcmp(mode,"pins-size"))pins.size--;
    if(!strcmp(mode,"pins-attempt"))pins.attempt=0;
    if(!strcmp(mode,"pins-guard"))memset(pins.guard_incarnation,0,16);
    if(!strcmp(mode,"pins-binding"))pins.binding.video.generation++;
    if(!strcmp(mode,"pins-expired")) {
        pins.binding.launch.deadline=ohc_lease_now()-1;
        pins.binding.video.deadline=pins.binding.launch.deadline;
    }
    if(!strcmp(mode,"pins-short"))length--;
    assert(write(bytes[1],&pins,length)==(ssize_t)length);
    if(!strcmp(mode,"pins-trailing"))assert(write(bytes[1],"!",1)==1);
    if(!open_writer)close(bytes[1]);
    const int orig[]={observers[1],leases[1],bytes[0]};
    int sources[3];
    for(unsigned i=0;i<3;i++) {
        sources[i]=fcntl(orig[i],F_DUPFD_CLOEXEC,OHC_GUARD_PINS_FD+1);
        assert(sources[i]>OHC_GUARD_PINS_FD);close(orig[i]);
    }
    if(valid)arm_frame(leases[0],false);
    pid_t child=fork();assert(child>=0);
    if(!child) {
        for(int i=0;i<3;i++)if(dup2(sources[i],OHC_GUARD_OBSERVER_FD+i)<0)_exit(126);
        execl(candidate_path,candidate_path,(char *)NULL);_exit(127);
    }
    for(unsigned i=0;i<3;i++)close(sources[i]);
    if(valid) {
        ohc_start_owner_roles owner={.control=-1,.media=-1,.lease=leases[0]};
        pid_t collector=separate_observer(observers[0],owner,mode);
        close(observers[0]);
        expect_denied_arm(leases[0]);
        wait_exit(child,78);wait_exit(collector,0);
    } else {
        wait_exit(child,78);eof(observers[0]);close(observers[0]);
    }
    eof(leases[0]);
    if(open_writer)close(bytes[1]);
    close(leases[0]);
}
int main(int argc,char **argv) {
    assert(argc==3);
    alarm(12);candidate_path=argv[1];const char *mode=argv[2];
    init(!strcmp(mode,"expired")?500:5000);
    if(!strncmp(mode,"pins-",5))malformed_exec(mode);
    else if(!strncmp(mode,"spawn",5) || !strncmp(mode,"observer-",9) || !strcmp(mode,"lease-binding"))spawn_case(mode);
    else custody_case(mode);
    ohc_start_role_issuer_destroy(fixture.roles);close(fixture.directory);
    printf("PASS %s (synthetic Guard fixture)\n",mode);
    return 0;
}
