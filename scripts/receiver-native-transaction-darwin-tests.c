/* Separate inert executable: include the exact production backend, replacing
 * only posix_spawn at compile time in THIS translation unit. Fixed service
 * commands are checked then redirected to /usr/bin/true; the original is a
 * real direct child of this fixture. No deployment flag/issuer is introduced.
 * Apple/OFF observations remain synthetic and never count as target evidence. */
#include "../theos/scan-owner/ScanRecoveryJournal.h"
#include "../theos/scan-owner/ScanPrivateDescriptors.h"
#include <assert.h>
#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <spawn.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/resource.h>
#include <sys/socket.h>
#include <unistd.h>
static int fixture_spawn(pid_t *,const char *,const posix_spawn_file_actions_t *,
    const posix_spawnattr_t *,char *const [],char *const []);
#define posix_spawn fixture_spawn
#include "../theos/scan-owner/ScanNativeFixedCandidate.c"
#undef posix_spawn
struct ohc_native_authority {ohc_native_binding binding;int control,media;};
static struct ohc_native_authority issuer;
static const uint8_t incarnation[16]={7};
static ohc_private_descriptors *pairs;
static int64_t provisionerStart;
static const char *self;
static bool failSpawn,daemonPresent=true,toolPresent=true,stackPresent=true,finalized;
static unsigned assertions,commands,spawns;
#define CHECK(v) do {if(!(v)) {fprintf(stderr,"native line=%d errno=%d\n",__LINE__,errno);abort();}assertions++;} while(0)
/* fd3/fd4 retain O_NONBLOCK across exec. Readiness is not delivery; retry
 * EAGAIN/EINTR within one absolute fixture budget, never a renewed timeout. */
static bool receive_byte(int fd,char *value,int64_t deadline) {
    for(;;) {
        int64_t t=now();if(t<0 || t>=deadline)return false;
        ssize_t n=recv(fd,value,1,0);
        if(n==1)return true;
        if(n==0)return false;
        if(errno==EINTR)continue;
        if(errno!=EAGAIN && errno!=EWOULDBLOCK)return false;
        struct pollfd p={fd,POLLIN,0};
        int ready=poll(&p,1,(int)(deadline-t));
        if(ready<0 && errno==EINTR)continue;
        if(ready<=0 || (p.revents&(POLLERR|POLLNVAL)) || !(p.revents&(POLLIN|POLLHUP)))return false;
    }
}
static int fixture_spawn(pid_t *p,const char *path,const posix_spawn_file_actions_t *f,
    const posix_spawnattr_t *attr,char *const args[],char *const env[]) {
    bool owner=!strcmp(path,"/var/jb/usr/libexec/openhc-owner-candidate/openhc-scan-owner");
    if(owner) {
        CHECK(args[1]==NULL);spawns++;
        if(failSpawn)return EIO;
        char *const childArgs[]={(char *)self,"--inert-child",NULL};
        return posix_spawn(p,self,f,attr,childArgs,env);
    }
    CHECK(!strcmp(path,"/var/jb/usr/bin/launchctl"));
    CHECK(args[1] && (!strcmp(args[1],"load") || !strcmp(args[1],"unload")));
    CHECK(args[2] && args[3]==NULL);
    CHECK(!strcmp(args[2],"/System/Library/LaunchDaemons/com.apple.bluetoothd.plist") ||
          !strcmp(args[2],"/System/Library/LaunchDaemons/com.apple.BlueTool.plist") ||
          !strcmp(args[2],"/var/jb/Library/LaunchDaemons/ch.ringwald.BTstack.plist"));
    commands++;char *const inertArgs[]={"/usr/bin/true",NULL};
    return posix_spawn(p,inertArgs[0],f,attr,inertArgs,env);
}
ohc_native_authority *ohc_native_authority_acquire(void) {return NULL;}
bool ohc_native_authority_binding(ohc_native_authority *a,ohc_native_binding *b) {
    if(a!=&issuer || !b)return false;*b=a->binding;return true;
}
bool ohc_native_authority_recovery(ohc_native_authority *a,int *directory,uint8_t pin[16]) {
    if(a!=&issuer || !directory || !pin || !recoveryJournal)return false;
    *directory=recoveryJournal->directory;memcpy(pin,incarnation,16);return true;
}
bool ohc_native_authority_owner_descriptors(ohc_native_authority *a,int64_t t,int *c,int *m) {
    if(c)*c=-1;if(m)*m=-1;
    if(a!=&issuer || t<provisionerStart)return false;
    if(!ohc_private_descriptors_take_owner_pair(pairs,a,t,c,m))return false;
    a->control=*c;a->media=*m;return true;
}
int ohc_native_authority_lease_descriptor(ohc_native_authority *a,bool owner,int64_t t) {
    return ohc_private_descriptors_take(pairs,a,owner?OHC_P_OWNER_LEASE:OHC_P_GUARD_LEASE,t);
}
bool ohc_native_authority_effect(ohc_native_authority *a,ohc_native_effect e) {
    CHECK(a==&issuer && recoveryJournal!=NULL);
    CHECK(recoveryJournal->last.intent==(unsigned)e+1);
    if(e==OHC_N_UNLOAD_DAEMON)daemonPresent=false;
    if(e==OHC_N_UNLOAD_TOOL)toolPresent=false;
    if(e==OHC_N_UNLOAD_STACK)stackPresent=false;
    if(e==OHC_N_LOAD_STACK)stackPresent=true;
    if(e==OHC_N_LOAD_TOOL)toolPresent=true;
    if(e==OHC_N_LOAD_DAEMON)daemonPresent=true;
    if(e==OHC_N_FINALIZE)finalized=true;
    if(e==OHC_N_REVOKE)ohc_private_descriptors_revoke(pairs);
    return true;
}
bool ohc_native_authority_sample(ohc_native_authority *a,uint64_t q,ohc_native_sample *s) {
    if(a!=&issuer)return false;
    *s=(ohc_native_sample){.binding=a->binding,.query=q,
        .original=ohc_native_fixed_original_state(a),
        .fence=finalized?OHC_N_FENCE_FINALIZED:OHC_N_FENCE_ARMED,
        .apple_jobs=daemonPresent&&toolPresent?OHC_N_PRESENT:OHC_N_ABSENT,
        .apple_processes=daemonPresent&&toolPresent?OHC_N_PRESENT:OHC_N_ABSENT,
        .apple_btserver_le_job=daemonPresent?OHC_N_PRESENT:OHC_N_ABSENT,
        .stack_job=stackPresent?OHC_N_PRESENT:OHC_N_ABSENT,
        .stack_process=stackPresent?OHC_N_PRESENT:OHC_N_ABSENT,
        .recovery_helpers=OHC_N_ABSENT,.off=OHC_N_OFF_OBSERVED};
    memcpy(s->guard_incarnation,incarnation,16);return true;
}
int main(int argc,char **argv) {
    alarm(15);
    if(argc==2 && !strcmp(argv[1],"--inert-child")) {
        if(!ohc_private_connected_stream(3) || !ohc_private_connected_stream(4) || !ohc_private_connected_stream(5))return 81;
        if((fcntl(3,F_GETFD)&FD_CLOEXEC) || (fcntl(4,F_GETFD)&FD_CLOEXEC) || (fcntl(5,F_GETFD)&FD_CLOEXEC))return 84;
        for(int fd=6;fd<256;fd++)if(fcntl(fd,F_GETFD)>=0)return 82;
        char input=0;
        /* Parent cannot send C until W: deterministically exercise the empty
         * nonblocking read that the former single-recv child treated as exit. */
        if(recv(3,&input,1,0)!=-1 || (errno!=EAGAIN && errno!=EWOULDBLOCK))return 88;
        /* Announce readiness before the parent sends C; late scheduling of
         * either peer must not turn a nonblocking empty read into exit. */
        if(send(4,"W",1,0)!=1)return 86;
        int64_t begin=now();if(begin<0)return 87;
        if(!receive_byte(3,&input,begin+3000) || input!='C')return 85;
        if(send(4,"R",1,0)!=1)return 83;
        for(;;)pause();
    }
    CHECK(argc==2);self=argv[0];failSpawn=!strcmp(argv[1],"spawn-failure");
    struct rlimit descriptorLimit={256,256};CHECK(!setrlimit(RLIMIT_NOFILE,&descriptorLimit));
    struct sigaction disposition={0};disposition.sa_handler=SIG_DFL;sigemptyset(&disposition.sa_mask);
    CHECK(!sigaction(SIGCHLD,&disposition,NULL));
    int64_t start=now();CHECK(start>=0);ohc_native_binding *b=&issuer.binding;
    memset(b->launch.instance,1,16);memset(b->launch.caller_token,2,32);memset(b->launch.guard_token,3,32);
    b->launch.generation=9;b->launch.policy_epoch=11;b->launch.connection=13;b->launch.deadline=start+10000;
    memcpy(b->video.instance,b->launch.instance,16);b->video.generation=9;b->video.deadline=b->launch.deadline;
    memset(b->video.peer,4,32);memset(b->video.profile,5,32);
    provisionerStart=start;
    /* A previously consumed media role makes the owner-pair issue partial.
     * The adapter must close its newly consumed control endpoint and return
     * no descriptor to the caller. */
    int expectedPartialControl=8;while(fcntl(expectedPartialControl,F_GETFD)>=0)expectedPartialControl++;
    ohc_private_descriptors *partialPairs=ohc_private_descriptors_create(&issuer,start);CHECK(partialPairs!=NULL);
    int partialPeer=ohc_private_descriptors_take(partialPairs,&issuer,OHC_P_FOREGROUND_CONTROL,now());
    CHECK(partialPeer>=8 && ohc_private_connected_stream(partialPeer));
    int consumedMedia=ohc_private_descriptors_take(partialPairs,&issuer,OHC_P_OWNER_MEDIA,now());CHECK(consumedMedia>=8);
    pairs=partialPairs;int partialControl=-1,partialMedia=-1;
    CHECK(!ohc_native_authority_owner_descriptors(&issuer,now(),&partialControl,&partialMedia));
    CHECK(partialControl==-1 && partialMedia==-1);
    CHECK(fcntl(expectedPartialControl,F_GETFD)<0 && errno==EBADF);
    ohc_private_descriptors_destroy(partialPairs);close(partialPeer);close(consumedMedia);
    pairs=ohc_private_descriptors_create(&issuer,start);CHECK(pairs!=NULL);
    int foregroundControl=ohc_private_descriptors_take(pairs,&issuer,OHC_P_FOREGROUND_CONTROL,now());
    int foreground=ohc_private_descriptors_take(pairs,&issuer,OHC_P_FOREGROUND_MEDIA,now());
    CHECK(foregroundControl>4 && foreground>4);
    char directoryPath[]="/tmp/ohc-native-fixed-inert-XXXXXX";CHECK(mkdtemp(directoryPath)!=NULL);
    CHECK(!chmod(directoryPath,0700));int directory=open(directoryPath,O_RDONLY|O_DIRECTORY|O_CLOEXEC);CHECK(directory>=0);
    ohc_recovery_journal journal;
    CHECK(ohc_recovery_journal_open(&journal,directory,b,incarnation)==OHC_R_FRESH);
    CHECK(ohc_native_fixed_attach_recovery(&issuer,&journal));
    ohc_native_candidate candidate={0};CHECK(ohc_native_begin(&candidate,&issuer,journal.last.guard_incarnation,now()));
    CHECK(ohc_native_fixed_checkpoint(&issuer,&candidate));
    for(unsigned i=0;i<3;i++) {
        bool tick=ohc_native_tick(&candidate,now());
        if(i==2 && failSpawn)CHECK(!tick && candidate.state==OHC_N_UNRESOLVED);
        else CHECK(tick);
        CHECK(ohc_native_fixed_checkpoint(&issuer,&candidate));
    }
    if(spawns==1) {
        CHECK(fcntl(issuer.control,F_GETFD)<0 && errno==EBADF);
        CHECK(fcntl(issuer.media,F_GETFD)<0 && errno==EBADF);
    }
    if(!failSpawn) {
        CHECK(candidate.state==OHC_N_ACTIVE && spawns==1);
        int againControl=-1,againMedia=-1;
        CHECK(!ohc_native_authority_owner_descriptors(&issuer,now(),&againControl,&againMedia));
        CHECK(againControl==-1 && againMedia==-1);
        int64_t handshake=now();CHECK(handshake>=0);
        char ready=0;CHECK(receive_byte(foreground,&ready,handshake+3000) && ready=='W');
        CHECK(send(foregroundControl,"C",1,0)==1);
        CHECK(receive_byte(foreground,&ready,handshake+3000) && ready=='R'); /* real exec/fd allowlist */
        if(!strcmp(argv[1],"storage-failure")) {
            close(journal.file);journal.file=-1;
            CHECK(!ohc_native_stop(&candidate,b->launch.generation));
            CHECK(journal.failed && candidate.state==OHC_N_UNRESOLVED);
            CHECK(ohc_native_fixed_quiesce(&issuer));
        } else if(!strcmp(argv[1],"binding-mutation")) {
            issuer.binding.launch.caller_token[0]++;
            CHECK(!ohc_native_tick(&candidate,now()));CHECK(candidate.state==OHC_N_UNRESOLVED);
            CHECK(ohc_native_fixed_checkpoint(&issuer,&candidate));
            CHECK(ohc_native_fixed_quiesce(&issuer));
        } else {
            CHECK(!strcmp(argv[1],"restore"));CHECK(ohc_native_stop(&candidate,b->launch.generation));
            CHECK(ohc_native_fixed_checkpoint(&issuer,&candidate));
            while(candidate.state!=OHC_N_RESTORED && now()-start<8000) {
                (void)ohc_native_tick(&candidate,now());CHECK(candidate.state!=OHC_N_UNRESOLVED);
                CHECK(ohc_native_fixed_checkpoint(&issuer,&candidate));(void)poll(NULL,0,1);
            }
            CHECK(candidate.state==OHC_N_RESTORED && journal.last.child==OHC_R_EXITED && finalized);
            ohc_launch_observation result;CHECK(ohc_native_recovery_observation(&candidate,99,now(),&result));
            CHECK(result.query==99 && !memcmp(result.guard_incarnation,incarnation,16) &&
                result.original_execution_exited && result.guard_finalized);
            CHECK(commands==8 && spawns==1);
        }
    } else CHECK(spawns==1 && journal.last.child==OHC_R_SPAWN_INTENT && journal.last.state==OHC_N_UNRESOLVED);
    ohc_recovery_record saved=journal.last;ohc_recovery_journal_close(&journal);
    ohc_recovery_open_result reopened=ohc_recovery_journal_open(&journal,directory,b,incarnation);
    CHECK(reopened==(!strcmp(argv[1],"restore")?OHC_R_FINALIZED:OHC_R_OUTSTANDING));
    CHECK(!journal.writable && ohc_native_bindings_equal(&saved.binding,&journal.last.binding));
    ohc_recovery_journal_close(&journal);ohc_private_descriptors_destroy(pairs);
    close(foregroundControl);close(foreground);
    CHECK(!unlinkat(directory,"recovery.journal",0));CHECK(!unlinkat(directory,"recovery.lock",0));
    close(directory);CHECK(!rmdir(directoryPath));
    printf("NATIVE_FIXED_TRANSACTION=%s;ASSERTIONS=%u;REAL_EXEC_WAIT_FD_JOURNAL;SYNTHETIC_SERVICE_OBSERVERS\n",argv[1],assertions);
    return 0;
}
