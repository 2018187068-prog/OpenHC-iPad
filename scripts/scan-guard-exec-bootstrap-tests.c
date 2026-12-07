#define _DARWIN_C_SOURCE 1
#include "../theos/scan-owner/ScanGuardExecCustody.h"
#include "../theos/scan-owner/ScanGuardForegroundHandoff.h"
#include "../theos/scan-owner/ScanLeaseChannel.h"
#include <assert.h>
#include <fcntl.h>
#include <errno.h>
#include <poll.h>
#include <spawn.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <unistd.h>

typedef struct {ohc_start_trust_policy policy;int transfer;} test_config;
#if !defined(OHC_EXEC_BOOTSTRAP_UI_PROBE) && !defined(OHC_EXEC_BOOTSTRAP_OBSERVER_PROBE)
static const ohc_private_stack_session_pin private_session={.device=2,.inode=3,.name="ohc-0123456789abcdef01234567"};
#endif

#ifdef OHC_EXEC_BOOTSTRAP_UI_PROBE
int main(void) {
    alarm(8);
    assert(write(3,"U",1)==1);
    char byte=0;
    return read(3,&byte,1)==1 && byte=='S'?0:78;
}
#elif defined(OHC_EXEC_BOOTSTRAP_OBSERVER_PROBE)
int main(void) {
    alarm(8);
    assert(write(3,"O",1)==1);
    char request=0;
    if(read(3,&request,1)!=1)return 78;
    if(request=='S')return 0;
    if(request!='T')return 78;
    const char payload='a'+OHC_EXEC_OBSERVER;
    assert(write(3,&payload,1)==1);
    char reply=0;
    if(read(3,&reply,1)!=1 || reply!='A'+OHC_EXEC_OBSERVER)return 78;
    return read(3,&request,1)==1 && request=='S'?0:78;
}
#elif defined(OHC_EXEC_BOOTSTRAP_GUARD_PROBE)
int main(void) {
    alarm(8);
    /* Fixture-only source. An installed Guard must load its own independent
     * signed policy, never select expected identities from inherited bytes. */
    test_config config;
    ohc_private_stack_peer_identity launcher;
    assert(read(4,&config,sizeof(config))==(ssize_t)sizeof(config) && !close(4));
    if(config.transfer) {
        ohc_guard_exec_custody offer=OHC_GUARD_EXEC_CUSTODY_EMPTY;
        const bool accepted=config.transfer==1 || config.transfer==5 || config.transfer==7 || config.transfer==8;
        assert(ohc_guard_exec_accept(3,&config.policy,&offer)==accepted);
        if(!accepted) {
            const uint8_t empty_digest[OHC_START_CONFIG_DIGEST_SIZE]={0};
            assert(!offer.pins.attempt && !offer.deadline_ns);
            assert(!memcmp(offer.receiver_config_digest,empty_digest,sizeof(empty_digest)));
            for(int i=0;i<OHC_EXEC_ROLE_COUNT;i++)assert(offer.roles.fd[i]==-1);
            return 0;
        }
        assert(offer.bluetooth_baseline==OHC_N_PRESENT);
        assert(offer.reply_fd>=0 && (fcntl(offer.reply_fd,F_GETFD)&FD_CLOEXEC));
        assert(offer.private_session.device==private_session.device && offer.private_session.inode==private_session.inode &&
            !strcmp(offer.private_session.name,private_session.name));
        assert(!memcmp(offer.receiver_config_digest,config.policy.receiver_config_digest,
            sizeof(offer.receiver_config_digest)));
        assert(offer.pins.attempt==42 && offer.pins.binding.launch.guard_token[5]==(uint32_t)getpid());
        const int directory=offer.roles.fd[OHC_EXEC_RECOVERY_DIRECTORY];
        int marker=openat(directory,"marker",O_RDONLY|O_CLOEXEC|O_NOFOLLOW);
        char value=0;
        assert(marker>=0 && read(marker,&value,1)==1 && value=='D' && !close(marker));
        if(config.transfer==5) {
            assert(!ohc_guard_exec_complete(&offer,OHC_GUARD_EXEC_UNKNOWN));
            assert(offer.reply_fd<0);
            ohc_guard_exec_roles_close(&offer.roles);
            return 0;
        }
        if(config.transfer==7 || config.transfer==8) {
            const ohc_guard_exec_result result=config.transfer==7?OHC_GUARD_EXEC_CONFIGURATION_REJECTED:
                OHC_GUARD_EXEC_RECOVERY_BACKEND_UNAVAILABLE;
            assert(ohc_guard_exec_complete(&offer,result));
            assert(!ohc_guard_exec_complete(&offer,OHC_GUARD_EXEC_READY));
            ohc_guard_exec_roles_close(&offer.roles);
            return 0;
        }
        assert(ohc_guard_exec_complete(&offer,OHC_GUARD_EXEC_READY));
        assert(!ohc_guard_exec_complete(&offer,OHC_GUARD_EXEC_READY));
        for(int i=0;i<OHC_EXEC_RECOVERY_DIRECTORY;i++) {
            char byte=0;
            assert(fcntl(offer.roles.fd[i],F_GETFD)&FD_CLOEXEC);
            if(i==OHC_EXEC_PUBLISHER) {
                const int fd=offer.roles.fd[i];
                const ohc_guard_foreground_pin pin={.guard=offer.pins,.deadline_ns=offer.deadline_ns};
                ohc_private_stack_peer_identity wrong=offer.launcher;
                wrong.code_hash[0]^=1;
                assert(!ohc_guard_foreground_take_issuer(fd,&pin,ohc_private_stack_peer_identity_matches,&wrong));
                assert(ohc_guard_foreground_take_issuer(fd,&pin,ohc_private_stack_peer_identity_matches,&offer.launcher));
                assert(ohc_guard_foreground_issuer_live(fd,ohc_private_stack_peer_identity_matches,&offer.launcher));
                byte='A'+i;
                assert(write(fd,&byte,1)==1);
                struct pollfd closure={.fd=fd,.events=POLLIN};
                assert(poll(&closure,1,1000)==1 && read(fd,&byte,1)==0);
                assert(!ohc_guard_foreground_issuer_live(fd,ohc_private_stack_peer_identity_matches,&offer.launcher));
                continue;
            }
            assert(read(offer.roles.fd[i],&byte,1)==1 && byte=='a'+i);
            byte='A'+i;
            assert(write(offer.roles.fd[i],&byte,1)==1);
        }
        ohc_guard_exec_roles_close(&offer.roles);
        return 0;
    }
    assert(ohc_guard_exec_announce(3,&config.policy,&launcher));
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
    /* Match the fixed launcher: low stdio slots are occupied, so incoming
     * SCM_RIGHTS cannot be allocated as stdin/stdout/stderr. Keep stderr for
     * the fixture's child-side expectations only. */
    assert(!posix_spawn_file_actions_addopen(&actions,0,"/dev/null",O_RDONLY,0));
    assert(!posix_spawn_file_actions_addopen(&actions,1,"/dev/null",O_WRONLY,0));
    assert(!posix_spawn_file_actions_addinherit_np(&actions,2));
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
static ohc_private_stack_peer_identity probe_ready(int fd,char marker) {
    char byte;
    struct pollfd event={.fd=fd,.events=POLLIN};
    assert(poll(&event,1,1000)==1 && read(fd,&byte,1)==1 && byte==marker);
    ohc_private_stack_peer_identity peer={0};
    assert(ohc_private_stack_peer_identity_read(fd,&peer));
    return peer;
}
enum { GOOD, PREFILLED, WRONG_IMAGE, WRONG_CHILD, CALLER_EXITED, WRONG_DEADLINE, WRONG_EPOCH, TRANSFER, TRANSFER_DUP,
    TRANSFER_OTHER_OBSERVER, TRANSFER_OTHER_CONFIG, TRANSFER_NOT_READY, TRANSFER_BAD_SESSION,
    TRANSFER_CONFIGURATION_REFUSED, TRANSFER_RECOVERY_REFUSED, MODES };
static void run(int mode,const char *ui,const char *guard,const char *observer_binary,const ohc_start_trust_policy *verified) {
    int stream[2],exec_pair[2],pipefd[2];
    assert(!socketpair(AF_UNIX,SOCK_STREAM,0,stream));
    pid_t ui_pid=start(ui,stream[1],-1);close(stream[1]);
    ohc_private_stack_peer_identity caller=probe_ready(stream[0],'U');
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
    const int transfer=mode>=TRANSFER?mode-TRANSFER+1:0;
    test_config config={.policy=*verified,.transfer=transfer};
    if(mode==TRANSFER_OTHER_CONFIG)config.policy.receiver_config_digest[0]^=1;
    assert(write(pipefd[1],&config,sizeof(config))==(ssize_t)sizeof(config));close(pipefd[1]);
    pid_t child=start(guard,exec_pair[1],pipefd[0]);close(pipefd[0]);close(exec_pair[1]);
    ohc_guard_provision_pins final={0};
    assert(ohc_guard_exec_capture(&b,exec_pair[0],mode==WRONG_CHILD?ui_pid:child,&final)==(mode==GOOD || transfer));
    if(mode==GOOD || transfer) {
        assert(final.attempt==draft.attempt && b.deadline_ns==ns && final.binding.launch.deadline==end);
        assert(final.binding.video.deadline==end && final.binding.launch.policy_epoch==verified->epoch &&
            final.binding.launch.guard_token[5]==(uint32_t)child &&
            !memcmp(final.binding.launch.caller_token,caller.token,sizeof(caller.token)) &&
            !memcmp(final.guard_incarnation,draft.guard_incarnation,sizeof(final.guard_incarnation)));
    } else assert(!final.attempt);
    assert(!ohc_guard_exec_capture(&b,exec_pair[0],child,&final) && !final.attempt);
    if(transfer) {
        ohc_guard_exec_roles roles=OHC_GUARD_EXEC_ROLES_EMPTY;
        char path[]="/tmp/ohc-exec-recovery-XXXXXX";
        assert(mkdtemp(path));
        const int directory=open(path,O_RDONLY|O_DIRECTORY|O_CLOEXEC);
        assert(directory>=0);
        int marker=openat(directory,"marker",O_CREAT|O_EXCL|O_WRONLY|O_CLOEXEC,0600);
        assert(marker>=0 && write(marker,"D",1)==1 && !close(marker));
        roles.fd[OHC_EXEC_RECOVERY_DIRECTORY]=fcntl(directory,F_DUPFD_CLOEXEC,9);
        assert(roles.fd[OHC_EXEC_RECOVERY_DIRECTORY]>=0);
        int peers[OHC_EXEC_RECOVERY_DIRECTORY];
        pid_t observer_child=-1;
        int observer_control=-1;
        int expected_peer=-1;
        pid_t expected_child=-1;
        ohc_private_stack_peer_identity observer={0};
        for(int i=0;i<OHC_EXEC_RECOVERY_DIRECTORY;i++) {
            int endpoints[2];
            assert(!socketpair(AF_UNIX,SOCK_STREAM,0,endpoints));
            roles.fd[i]=endpoints[0];peers[i]=endpoints[1];
            if(i==OHC_EXEC_OBSERVER) {
                observer_child=start(observer_binary,peers[i],-1);
                close(peers[i]);
                peers[i]=-1;
                observer=probe_ready(roles.fd[i],'O');
                assert(observer.token[5]==(uint32_t)observer_child);
                assert(!memcmp(observer.code_hash,policy.hash[OHC_START_OBSERVER],sizeof(observer.code_hash)));
                if(transfer==1) {
                    /* Keep the observed process live until Launcher finishes its post-ACK check. */
                    observer_control=fcntl(roles.fd[i],F_DUPFD_CLOEXEC,16);
                    assert(observer_control>=16 && write(roles.fd[i],"T",1)==1);
                } else if(transfer==4 || transfer==5 || transfer==7 || transfer==8) {
                    observer_control=fcntl(roles.fd[i],F_DUPFD_CLOEXEC,16);
                    assert(observer_control>=16);
                } else if(transfer!=3)assert(write(roles.fd[i],"S",1)==1);
                continue;
            }
            if(i==OHC_EXEC_PUBLISHER && transfer==1) {
                const ohc_guard_foreground_pin pin={.guard=b.final,.deadline_ns=b.deadline_ns};
                assert(ohc_guard_foreground_prepare(peers[i]));
                assert(ohc_guard_foreground_offer_issuer(peers[i],&pin));
            } else if(i!=OHC_EXEC_PUBLISHER || (transfer!=7 && transfer!=8)) {
                char byte='a'+i;
                assert(write(peers[i],&byte,1)==1);
            }
        }
        if(transfer==2) {close(roles.fd[1]);roles.fd[1]=roles.fd[0];}
        if(transfer==3) {
            int endpoints[2];
            assert(!socketpair(AF_UNIX,SOCK_STREAM,0,endpoints));
            expected_child=start(observer_binary,endpoints[1],-1);
            close(endpoints[1]);
            expected_peer=endpoints[0];
            const ohc_private_stack_peer_identity expected=probe_ready(expected_peer,'O');
            assert(expected.token[5]==(uint32_t)expected_child && expected_child!=observer_child);
            assert(!memcmp(expected.code_hash,observer.code_hash,sizeof(observer.code_hash)));
            observer_control=fcntl(roles.fd[OHC_EXEC_OBSERVER],F_DUPFD_CLOEXEC,16);
            assert(observer_control>=16);
            observer=expected;
        }
        const ohc_guard_exec_roles original=roles;
        ohc_private_stack_session_pin offered_pin=private_session;
        if(transfer==6)offered_pin.name[7]='/';
        assert(ohc_guard_exec_offer(&b,&roles,observer,OHC_N_PRESENT,&offered_pin)==
            (transfer==1?OHC_GUARD_EXEC_READY:transfer==7?OHC_GUARD_EXEC_CONFIGURATION_REJECTED:
                transfer==8?OHC_GUARD_EXEC_RECOVERY_BACKEND_UNAVAILABLE:OHC_GUARD_EXEC_UNKNOWN));
        for(int i=0;i<OHC_EXEC_ROLE_COUNT;i++)assert(roles.fd[i]<0 && fcntl(original.fd[i],F_GETFD)<0 && errno==EBADF);
        assert(ohc_guard_exec_offer(&b,&roles,observer,OHC_N_PRESENT,&private_session)==OHC_GUARD_EXEC_UNKNOWN);
        close(exec_pair[0]);
        for(int i=0;i<OHC_EXEC_RECOVERY_DIRECTORY;i++) {
            if(peers[i]<0)continue;
            if(transfer==1) {
                struct pollfd read_ack={.fd=peers[i],.events=POLLIN};char byte=0;
                assert(poll(&read_ack,1,1000)==1 && read(peers[i],&byte,1)==1 && byte=='A'+i);
            }
            close(peers[i]);
        }
        int status=0;
        assert(waitpid(child,&status,0)==child && WIFEXITED(status) && WEXITSTATUS(status)==0);
        if(observer_control>=0)stop(observer_child,observer_control);
        else assert(waitpid(observer_child,&status,0)==observer_child && WIFEXITED(status) && WEXITSTATUS(status)==0);
        if(expected_child>0)stop(expected_child,expected_peer);
        assert(!unlinkat(directory,"marker",0) && !close(directory) && !rmdir(path));
    } else stop(child,exec_pair[0]);
    if(mode!=CALLER_EXITED)stop(ui_pid,stream[0]);
}
int main(int argc,char **argv) {
    assert(argc==5);
    FILE *p=fopen(argv[4],"rb");assert(p);
    ohc_start_trust_policy policy={.epoch=42,.receiver_config_digest={0xA5}};
    for(int role=OHC_START_UI;role<=OHC_START_OBSERVER;role++)
        assert(fread(policy.hash[role],1,OHC_START_CDHASH_SIZE,p)==OHC_START_CDHASH_SIZE);
    assert(fgetc(p)==EOF && !fclose(p));
    for(int mode=0;mode<MODES;mode++)run(mode,argv[1],argv[2],argv[3],&policy);
    puts("GUARD_EXEC_AUTHENTICATED_FINAL_BINDING_OK=15;TYPED_REFUSAL_ONCE;INVALID_PRIVATE_SESSION_PIN_DENIED;GUARD_NOT_READY_NO_ACK;OTHER_CONFIG_DIGEST_REJECTED;SAME_CDHASH_OTHER_OBSERVER_REJECTED;SEVEN_STREAMS_AND_RESERVED_DIRECTORY_ONE_SHOT;ORIGINAL_ISSUER_EXACT_PEERTOKEN_AND_EOF;REAL_DARWIN_PEERTOKEN_DIRECT_CHILD;NO_AUTHORITY_OR_RADIO");
    return 0;
}
#endif
