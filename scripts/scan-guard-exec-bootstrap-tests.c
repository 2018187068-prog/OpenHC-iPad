#define _DARWIN_C_SOURCE 1
#include "../theos/scan-owner/ScanGuardExecBootstrap.h"
#include "../theos/scan-owner/ScanLeaseChannel.h"
#include <assert.h>
#include <fcntl.h>
#include <poll.h>
#include <spawn.h>
#include <stdio.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/wait.h>
#include <unistd.h>

#ifdef OHC_EXEC_BOOTSTRAP_UI_PROBE
int main(void) {
    alarm(8);
    assert(write(3,"U",1)==1);
    char byte=0;
    return read(3,&byte,1)==1 && byte=='S'?0:78;
}
#elif defined(OHC_EXEC_BOOTSTRAP_GUARD_PROBE)
int main(void) {
    alarm(8);
    /* Fixture-only source. An installed Guard must load its own independent
     * signed policy, never select expected identities from inherited bytes. */
    ohc_start_trust_policy policy;
    ohc_private_stack_peer_identity launcher;
    assert(read(4,&policy,sizeof(policy))==(ssize_t)sizeof(policy) && !close(4));
    assert(ohc_guard_exec_announce(3,&policy,&launcher));
    char byte=0;
    return read(3,&byte,1)==1 && byte=='S'?0:78;
}
#else
static pid_t start(const char *binary,int stream,int config) {
    posix_spawn_file_actions_t actions;
    posix_spawnattr_t attr;
    assert(!posix_spawn_file_actions_init(&actions) && !posix_spawnattr_init(&attr));
    int high=fcntl(stream,F_DUPFD_CLOEXEC,16);
    assert(high>=16 && !posix_spawn_file_actions_adddup2(&actions,high,3));
    int other=-1;
    if(config>=0) {
        other=fcntl(config,F_DUPFD_CLOEXEC,16);
        assert(other>=16 && !posix_spawn_file_actions_adddup2(&actions,other,4));
    }
    assert(!posix_spawnattr_setflags(&attr,POSIX_SPAWN_CLOEXEC_DEFAULT));
    pid_t pid=-1;
    char *const argv[]={(char *)binary,NULL},*const env[]={NULL};
    assert(!posix_spawn(&pid,binary,&actions,&attr,argv,env) && pid>0);
    posix_spawn_file_actions_destroy(&actions);posix_spawnattr_destroy(&attr);
    close(high);if(other>=0)close(other);
    return pid;
}
static void stop(pid_t child,int stream) {
    assert(write(stream,"S",1)==1);
    close(stream);
    int status=0;
    assert(waitpid(child,&status,0)==child && WIFEXITED(status) && WEXITSTATUS(status)==0);
}
static ohc_private_stack_peer_identity ui_ready(int fd) {
    char byte;
    struct pollfd event={.fd=fd,.events=POLLIN};
    assert(poll(&event,1,1000)==1 && read(fd,&byte,1)==1 && byte=='U');
    ohc_private_stack_peer_identity peer={0};
    assert(ohc_private_stack_peer_identity_read(fd,&peer));
    return peer;
}
enum { GOOD, PREFILLED, WRONG_IMAGE, WRONG_CHILD, CALLER_EXITED, WRONG_DEADLINE, WRONG_EPOCH, MODES };
static void run(int mode,const char *ui,const char *guard,const ohc_start_trust_policy *verified) {
    int stream[2],exec_pair[2],pipefd[2];
    assert(!socketpair(AF_UNIX,SOCK_STREAM,0,stream));
    pid_t ui_pid=start(ui,stream[1],-1);close(stream[1]);
    ohc_private_stack_peer_identity caller=ui_ready(stream[0]);
    assert(caller.token[5]==(uint32_t)ui_pid);
    const int64_t end=ohc_lease_now()+4000;
    uint64_t ns=(uint64_t)end*UINT64_C(1000000)+17;
    ohc_guard_provision_pins draft={.version=OHC_GUARD_PROVISION_VERSION,.size=sizeof(draft),
        .attempt=42,.guard_incarnation={8},.binding={
            .launch={.instance={1},.generation=2,.connection=3,.policy_epoch=verified->epoch,.deadline=end},
            .video={.instance={1},.generation=2,.peer={6},.profile={7},.deadline=end}}};
    if(mode==PREFILLED)draft.binding.launch.guard_token[5]=12;
    if(mode==WRONG_DEADLINE)ns+=UINT64_C(1000000);
    if(mode==WRONG_EPOCH)draft.binding.launch.policy_epoch++;
    ohc_start_trust_policy policy=*verified;
    if(mode==WRONG_IMAGE)policy.hash[OHC_START_GUARD][0]^=1;
    ohc_guard_exec_bootstrap b={0};
    const bool can_seed=mode!=PREFILLED && mode!=WRONG_DEADLINE && mode!=WRONG_EPOCH;
    assert(ohc_guard_exec_begin(&b,&policy,caller.token,&draft,ns)==can_seed);
    assert(!ohc_guard_exec_begin(&b,&policy,caller.token,&draft,ns));
    if(!can_seed){stop(ui_pid,stream[0]);return;}
    if(mode==CALLER_EXITED)stop(ui_pid,stream[0]);
    assert(!socketpair(AF_UNIX,SOCK_STREAM,0,exec_pair) && !pipe(pipefd));
    assert(write(pipefd[1],verified,sizeof(*verified))==(ssize_t)sizeof(*verified));close(pipefd[1]);
    pid_t child=start(guard,exec_pair[1],pipefd[0]);close(pipefd[0]);close(exec_pair[1]);
    ohc_guard_provision_pins final={0};
    assert(ohc_guard_exec_capture(&b,exec_pair[0],mode==WRONG_CHILD?ui_pid:child,&final)==(mode==GOOD));
    if(mode==GOOD) {
        assert(final.attempt==draft.attempt && b.deadline_ns==ns && final.binding.launch.deadline==end);
        assert(final.binding.video.deadline==end && final.binding.launch.policy_epoch==verified->epoch &&
            final.binding.launch.guard_token[5]==(uint32_t)child &&
            !memcmp(final.binding.launch.caller_token,caller.token,sizeof(caller.token)) &&
            !memcmp(final.guard_incarnation,draft.guard_incarnation,sizeof(final.guard_incarnation)));
    } else assert(!final.attempt);
    assert(!ohc_guard_exec_capture(&b,exec_pair[0],child,&final) && !final.attempt);
    stop(child,exec_pair[0]);
    if(mode!=CALLER_EXITED)stop(ui_pid,stream[0]);
}
int main(int argc,char **argv) {
    assert(argc==4);
    FILE *p=fopen(argv[3],"rb");assert(p);
    ohc_start_trust_policy policy={.epoch=42};
    for(int role=OHC_START_UI;role<=OHC_START_GUARD;role++)
        assert(fread(policy.hash[role],1,OHC_START_CDHASH_SIZE,p)==OHC_START_CDHASH_SIZE);
    assert(fgetc(p)==EOF && !fclose(p));
    for(int mode=0;mode<MODES;mode++)run(mode,argv[1],argv[2],&policy);
    puts("GUARD_EXEC_AUTHENTICATED_FINAL_BINDING_OK=7;REAL_DARWIN_PEERTOKEN_DIRECT_CHILD;NO_AUTHORITY_OR_RADIO");
    return 0;
}
#endif
