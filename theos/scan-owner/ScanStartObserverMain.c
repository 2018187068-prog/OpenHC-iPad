#define _DARWIN_C_SOURCE 1
#include "ScanTargetRecoveryFacts.h"
#include "ScanTargetRecoveryFactsOS.h"
#include "ScanRecoveryJournal.h"
#include "ScanDevicePrivateStackRoot.h"
#include "ScanStartObserver.h"
#include "ScanPrivateStackPeerIdentity.h"
#include "ScanLeaseChannel.h"
#include "../mach-receipt-candidate/StartTrustPolicy.h"
#include <string.h>
#include <limits.h>
#include <stdlib.h>
#include <syslog.h>
#include "ScanStartDiagnostic.h"
#include <fcntl.h>
#include <poll.h>
#include <sys/stat.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <unistd.h>

typedef struct {
    const ohc_guard_provision_pins *pins;
    const ohc_private_stack_peer_identity *guard;
    const ohc_private_stack_session *session;
    const ohc_start_trust_policy *policy;
    const char *program;
    int journal_directory;
    ohc_private_stack_peer_identity daemon;
} device_observer_peer;

static bool verify_private_peer(int fd,uint32_t pid,int64_t cutoff,void *context) {
    device_observer_peer *p=context;
    const int64_t begin=ohc_lease_now();
    ohc_private_stack_peer_identity peer,guard;
    ohc_recovery_record record;
    char executable[OHC_T_PATH_BYTES];
    if(begin<0 || begin>=cutoff || !pid || !ohc_private_stack_peer_identity_read(fd,&peer) || peer.token[1]!=0 ||
       peer.token[5]!=pid || memcmp(peer.code_hash,p->policy->hash[OHC_START_BTDAEMON],sizeof(peer.code_hash)) ||
       !ohc_private_stack_identity_from_token(p->guard->token,&guard) || !ohc_private_stack_peer_identity_equal(p->guard,&guard) ||
       !ohc_private_stack_identity_direct_child(&peer,p->guard) ||
       !ohc_t_os_path(pid,executable,cutoff) || strcmp(executable,p->program) ||
       !ohc_recovery_journal_read_bound(p->journal_directory,&p->pins->binding,p->pins->guard_incarnation,&record) ||
       record.intent || record.stack_child!=OHC_R_RUNNING || record.stack_session_device!=p->session->device ||
       record.stack_session_inode!=p->session->inode ||
       (ohc_private_stack_peer_identity_valid(&p->daemon) && !ohc_private_stack_peer_identity_equal(&p->daemon,&peer)) ||
       !ohc_private_stack_peer_identity_matches(fd,&peer))return false;
    const int64_t after=ohc_lease_now();
    if(after<begin || after>=cutoff)return false;
    p->daemon=peer;
    return true;
}

static bool namespace_clean(void *context) {
    const device_observer_peer *p=context;
    return ohc_private_stack_parent_exclusive(p->session->parent_fd,p->session->name);
}

static int serve_private(ohc_observer_channel *channel,int directory,const ohc_start_observer_binding *binding,
    const ohc_private_stack_peer_identity *guard,const ohc_start_trust_policy *policy,ohc_native_presence baseline) {
    char executable[PATH_MAX];
    struct stat program;
    if(!realpath(OHC_DEVICE_STACK_DAEMON,executable) || lstat(executable,&program) || !S_ISREG(program.st_mode) ||
       program.st_uid!=0 || (program.st_mode&0022) || !(program.st_mode&S_IXUSR)) {
        syslog(LOG_NOTICE,"OPENHC_START_PRIVATE_BTDAEMON_IMAGE_UNAVAILABLE");
        return 78;
    }
    ohc_private_stack_session session={0};
    if(!ohc_device_stack_reopen_session(&session,&binding->private_session)) {
        syslog(LOG_NOTICE,"OPENHC_START_PRIVATE_STACK_PIN_DENIED");return 78;
    }
    device_observer_peer peer={.pins=&binding->pins,.guard=guard,.session=&session,.policy=policy,
        .program=executable,.journal_directory=directory};
    const ohc_target_private_stack stack={.directory=session.directory_fd,.canonical_directory=session.path,
        .authenticated_program=executable,.device=session.device,.inode=session.inode,
        .verify_peer=verify_private_peer,.context=&peer,.namespace_clean=namespace_clean};
    const bool finished=ohc_target_recovery_service(channel,directory,&stack,baseline,guard->token[5]);
    ohc_private_stack_session_release(&session);
    return finished?0:78;
}

static int handshake_denied(const char *reason) {
    ohc_start_diagnostic("observer_handshake",reason,78);
    return 78;
}
int main(void) {
    const int channel = 3;
    ohc_private_stack_peer_identity self, launcher;
    ohc_start_trust_policy policy;
    if (!ohc_start_trust_policy_load(&policy)) return handshake_denied("policy_load");
    if (!ohc_private_stack_identity_self(&self) ||
        memcmp(self.code_hash, policy.hash[OHC_START_OBSERVER], sizeof(self.code_hash))) return handshake_denied("self_identity");
    if (!ohc_private_stack_peer_identity_read(channel, &launcher) ||
        launcher.token[5] != (uint32_t)getppid() ||
        memcmp(launcher.code_hash, policy.hash[OHC_START_LAUNCHER], sizeof(launcher.code_hash))) return handshake_denied("launcher_identity");
    int one=1;
    struct timeval timeout = {.tv_sec=2};
    if (setsockopt(channel, SOL_SOCKET, SO_NOSIGPIPE, &one, sizeof(one)) || setsockopt(channel, SOL_SOCKET, SO_RCVTIMEO, &timeout, sizeof(timeout)))
        return handshake_denied("socket_options");
    int64_t deadline;
    if (recv(channel, &deadline, sizeof(deadline), MSG_WAITALL) != sizeof(deadline)) return handshake_denied("deadline_receive");
    int64_t now = ohc_lease_now();
    if (now < 0 || deadline <= now || deadline - now > 1500) return handshake_denied("deadline_invalid");
    uint8_t baseline = (uint8_t)ohc_target_bluetooth_baseline(deadline);
    if (baseline != OHC_N_ABSENT && baseline != OHC_N_PRESENT) return 78;
    if (send(channel, &baseline, sizeof(baseline), 0) != 1) return handshake_denied("baseline_send");
    /* Keep the original child alive while the Launcher authenticates the responder. */
    uint8_t ack = 0;
    if (recv(channel, &ack, sizeof(ack), 0) != 1 || ack != 'A') return handshake_denied("launcher_ack");
    /* Receive the original transaction after the Guard has started. */
    timeout = (struct timeval){.tv_sec=OHC_LEASE_MAX_MS/1000+1};
    if (setsockopt(channel, SOL_SOCKET, SO_RCVTIMEO, &timeout, sizeof(timeout))) return 78;
    ohc_start_observer_binding binding = {0};
    ssize_t received = recv(channel, &binding, sizeof(binding), MSG_WAITALL);
    if (received == 0) return 0;
    const ohc_guard_provision_pins pins = binding.pins;
    ohc_private_stack_peer_identity guard, caller;
    if (received != (ssize_t)sizeof(binding) || !ohc_guard_provision_pins_valid(&pins, ohc_lease_now()) ||
        pins.binding.launch.policy_epoch != policy.epoch ||
        !ohc_private_stack_peer_identity_matches(channel, &launcher) ||
        !ohc_private_stack_identity_from_token(pins.binding.launch.guard_token, &guard) ||
        memcmp(guard.code_hash, policy.hash[OHC_START_GUARD], sizeof(guard.code_hash)) ||
        !ohc_private_stack_identity_from_token(pins.binding.launch.caller_token, &caller) ||
        memcmp(caller.code_hash, policy.hash[OHC_START_UI], sizeof(caller.code_hash))) return 78;
    const int database=open("/var/jb/var/db",O_RDONLY|O_DIRECTORY|O_NOFOLLOW|O_CLOEXEC);
    if(database<0)return handshake_denied("journal_database");
    const int root=ohc_recovery_open_start_root(database);
    close(database);
    if(root<0)return handshake_denied("journal_root");
    const char *const slots[]={"active","maintenance-v1.active"};
    int directory=-1;
    for(size_t i=0;i<sizeof(slots)/sizeof(slots[0]);i++) {
        const int candidate=openat(root,slots[i],O_RDONLY|O_DIRECTORY|O_NOFOLLOW|O_CLOEXEC);
        if(candidate<0)continue;
        struct stat held;
        if(!fstat(candidate,&held) && held.st_uid==geteuid() && (held.st_mode&07777)==0700 &&
           (uint64_t)held.st_dev==binding.directory_device && (uint64_t)held.st_ino==binding.directory_inode) {
            if(directory>=0) {
                close(candidate);close(directory);close(root);
                return handshake_denied("journal_slot_ambiguous");
            }
            directory=candidate;
        } else close(candidate);
    }
    close(root);
    if(directory<0)return handshake_denied("journal_slot_mismatch");
    if(!ohc_guard_provision_pins_valid(&pins,ohc_lease_now()) || send(channel,"G",1,0)!=1) {
        close(directory);
        return handshake_denied("journal_ack");
    }
    /* No effect can occur before Guard gets independent PREARM evidence.
     * Check the original actor after it writes, not the inherited socket's
     * Launcher token before its first use. */
    now=ohc_lease_now();
    struct pollfd turn={.fd=channel,.events=POLLIN};
    if(!ohc_guard_provision_pins_valid(&pins,now) ||
       poll(&turn,1,(int)(pins.binding.launch.deadline-now))!=1) {close(directory);return 78;}
    received=recv(channel,&ack,sizeof(ack),MSG_DONTWAIT);
    if(received==0) {close(directory);return 0;}
    if(received!=1 || ack!=OHC_START_OBSERVER_TURN[0] ||
       !ohc_guard_provision_pins_valid(&pins,ohc_lease_now())) {close(directory);return 78;}
    ohc_observer_channel observation={0};
    if(!ohc_observer_channel_adopt_verified_on_demand(&observation,channel,&pins.binding,
        pins.guard_incarnation,ohc_private_stack_peer_identity_matches,&guard)) {close(directory);return 78;}
    const int result=serve_private(&observation,directory,&binding,&guard,&policy,(ohc_native_presence)baseline);
    ohc_observer_channel_close(&observation);
    close(directory);
    return result;
}
