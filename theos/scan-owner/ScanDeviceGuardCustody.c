#define _DARWIN_C_SOURCE 1
#include "ScanGuardExecCustody.h"
#include "ScanDevicePrivateStackRoot.h"
#include "ScanGuardForegroundHandoff.h"
#include "ScanOnDemandGuard.h"
#include "ScanOwnerExecConfig.h"
#include "ScanLeaseChannel.h"
#include "ScanStartReceiverKeychain.h"
#include "ScanOwnerConfigurationGate.h"
#include <fcntl.h>
#include <string.h>
#include <sys/stat.h>
#include <syslog.h>
#include <unistd.h>

/* Guard-local, one original request per process. The fixed authority for
 * changing Bluetooth services is separate from these received IPC roles. */
struct ohc_native_authority {
    ohc_guard_provision_pins pins;
    int directory;
    struct stat owner[3], issuer_socket;
    ohc_private_stack_peer_identity issuer, caller;
    ohc_config_record receiver;
    ohc_private_stack_session private_session;
    int64_t received_at;
    uint64_t deadline_ns;
    uint8_t receiver_config_digest[OHC_START_CONFIG_DIGEST_SIZE];
    uint8_t owner_hash[OHC_START_CDHASH_SIZE];
    uint8_t daemon_hash[OHC_START_CDHASH_SIZE];
    bool configuration_preflight, owner_config_offered;
};
static struct ohc_native_authority original = {.directory=-1};

static bool same_file(const struct stat *a,const struct stat *b) {
    return a->st_dev==b->st_dev && a->st_ino==b->st_ino;
}

ohc_native_authority *ohc_native_authority_provision_guard_custody(const ohc_guard_exec_custody *c,
    ohc_guard_exec_result *result) {
    if(result)*result=OHC_GUARD_EXEC_UNKNOWN;
    if(!c || original.directory>=0 || !ohc_guard_provision_pins_valid(&c->pins,ohc_lease_now()))return NULL;
    ohc_start_trust_policy policy;
    ohc_private_stack_peer_identity self,caller;
    if(!ohc_start_trust_policy_load(&policy) || policy.epoch!=c->pins.binding.launch.policy_epoch ||
       !ohc_start_trust_policy_has_receiver_config(&policy) ||
       memcmp(policy.receiver_config_digest,c->receiver_config_digest,sizeof(c->receiver_config_digest)) ||
       !policy.has_media_parameters ||
       memcmp(policy.media_peer,c->pins.binding.video.peer,sizeof(policy.media_peer)) ||
       memcmp(policy.media_profile,c->pins.binding.video.profile,sizeof(policy.media_profile)) ||
       !ohc_private_stack_identity_self(&self) ||
       memcmp(self.token,c->pins.binding.launch.guard_token,sizeof(self.token)) ||
       memcmp(self.code_hash,policy.hash[OHC_START_GUARD],sizeof(self.code_hash)) ||
       !ohc_private_stack_identity_from_token(c->pins.binding.launch.caller_token,&caller) ||
       memcmp(caller.code_hash,policy.hash[OHC_START_UI],sizeof(caller.code_hash)) ||
       !ohc_private_stack_peer_identity_matches(c->reply_fd,(void *)&c->launcher) ||
       memcmp(c->launcher.code_hash,policy.hash[OHC_START_LAUNCHER],sizeof(c->launcher.code_hash)) ||
       !ohc_private_stack_peer_identity_matches(c->roles.fd[OHC_EXEC_OBSERVER],(void *)&c->observer) ||
       memcmp(c->observer.code_hash,policy.hash[OHC_START_OBSERVER],sizeof(c->observer.code_hash)))return NULL;
    struct ohc_native_authority next={.pins=c->pins,.directory=-1,
        .issuer=c->launcher,.caller=caller};
    const int issuer_fd=c->roles.fd[OHC_EXEC_PUBLISHER];
    const ohc_guard_foreground_pin issuer_pin={.guard=c->pins,.deadline_ns=c->deadline_ns};
    if(fstat(issuer_fd,&next.issuer_socket) || !S_ISSOCK(next.issuer_socket.st_mode) ||
       !ohc_guard_foreground_take_issuer(issuer_fd,&issuer_pin,ohc_private_stack_peer_identity_matches,&next.issuer))
        return NULL;
    const int roles[]={OHC_EXEC_OWNER_CTL,OHC_EXEC_OWNER_MEDIA,OHC_EXEC_OWNER_LEASE};
    for(unsigned i=0;i<3;i++) {
        if(fstat(c->roles.fd[roles[i]],&next.owner[i]) || !S_ISSOCK(next.owner[i].st_mode) || !next.owner[i].st_ino)return NULL;
        for(unsigned j=0;j<i;j++)if(same_file(&next.owner[i],&next.owner[j]))return NULL;
    }
    int directory=open("/var/jb/var/db/openhc-owner-candidate/active",O_RDONLY|O_DIRECTORY|O_NOFOLLOW|O_CLOEXEC);
    if(directory<0)return NULL;
    struct stat actual,received;
    if(fstat(directory,&actual) || actual.st_uid!=geteuid() || (actual.st_mode & 07777)!=0700 ||
       fstat(c->roles.fd[OHC_EXEC_RECOVERY_DIRECTORY],&received) || !same_file(&actual,&received)) {
        close(directory);
        return NULL;
    }
    const int64_t received_at=ohc_lease_now();
    const bool media_gate_live=ohc_guard_provision_pins_valid(&c->pins,received_at);
    if(!media_gate_live || !ohc_start_guard_media_matches(&policy)) {
        syslog(LOG_ERR,"OPENHC_START_GUARD_SIGNED_MEDIA_DENIED");
        if(result && media_gate_live)*result=OHC_GUARD_EXEC_CONFIGURATION_REJECTED;
        close(directory);
        return NULL;
    }
    const int64_t media_checked=ohc_lease_now();
    const bool trust_gate_live=media_checked>=received_at && ohc_guard_provision_pins_valid(&c->pins,media_checked);
    if(!trust_gate_live || !ohc_start_guard_protected_trust_available()) {
        syslog(LOG_ERR,"OPENHC_START_GUARD_PROTECTED_TRUST_DENIED");
        if(result && trust_gate_live)*result=OHC_GUARD_EXEC_CONFIGURATION_REJECTED;
        close(directory);
        return NULL;
    }
    const int64_t trust_checked=ohc_lease_now();
    if(trust_checked<media_checked || !ohc_guard_provision_pins_valid(&c->pins,trust_checked)) {
        close(directory);
        return NULL;
    }
    /* Read the protected item once, after authenticating every participant.
     * Do not publish a binding if Keychain I/O outlasted the original lease. */
    if(!ohc_start_guard_receiver_identity_preflight(&policy,c->pins.binding.launch.deadline,&next.receiver)) {
        syslog(LOG_ERR,"OPENHC_START_GUARD_RECEIVER_IDENTITY_DENIED");
        if(result)*result=OHC_GUARD_EXEC_CONFIGURATION_REJECTED;
        close(directory);
        return NULL;
    }
    const int64_t now=ohc_lease_now();
    if(now<trust_checked || !ohc_guard_provision_pins_valid(&c->pins,now)) {
        fe35_bridge_input_wipe(&next.receiver,sizeof(next.receiver));
        close(directory);
        return NULL;
    }
    const int root=ohc_device_stack_open_root(false);
    const bool session_ok=root>=0 && ohc_private_stack_parent_exclusive(root,c->private_session.name) &&
        ohc_private_stack_session_reopen(&next.private_session,root,OHC_DEVICE_STACK_ROOT,&c->private_session);
    if(root>=0)close(root);
    if(!session_ok || !ohc_guard_provision_pins_valid(&c->pins,ohc_lease_now())) {
        syslog(LOG_NOTICE,"OPENHC_START_GUARD_PRIVATE_STACK_PIN_DENIED");
        ohc_private_stack_session_release(&next.private_session);
        fe35_bridge_input_wipe(&next.receiver,sizeof(next.receiver));
        close(directory);
        return NULL;
    }
    next.directory=directory;
    next.received_at=now;
    next.deadline_ns=c->deadline_ns;
    memcpy(next.receiver_config_digest,policy.receiver_config_digest,sizeof(next.receiver_config_digest));
    memcpy(next.owner_hash,policy.hash[OHC_START_OWNER],sizeof(next.owner_hash));
    memcpy(next.daemon_hash,policy.hash[OHC_START_BTDAEMON],sizeof(next.daemon_hash));
    original=next;
    fe35_bridge_input_wipe(&next.receiver,sizeof(next.receiver));
    return &original;
}

bool ohc_native_authority_binding(ohc_native_authority *a,ohc_native_binding *out) {
    if(!out)return false;
    *out=(ohc_native_binding){0};
    if(a!=&original || original.directory<0)return false;
    *out=original.pins.binding;
    return true;
}

static bool identity_live(const ohc_private_stack_peer_identity *expected) {
    ohc_private_stack_peer_identity peer={0};
    return ohc_private_stack_identity_from_token(expected->token,&peer) &&
        ohc_private_stack_peer_identity_equal(&peer,expected);
}

bool ohc_device_guard_original_launcher_live(ohc_native_authority *a) {
    struct stat current;
    const int fd=OHC_GUARD_FOREGROUND_FD;
    const int64_t now=ohc_lease_now();
    return a==&original && a->directory>=0 && now>=a->received_at &&
        ohc_guard_provision_pins_valid(&a->pins,now) &&
        a->issuer.token[5]==(uint32_t)getppid() && identity_live(&a->caller) &&
        !fstat(fd,&current) && S_ISSOCK(current.st_mode) && same_file(&a->issuer_socket,&current) &&
        ohc_guard_foreground_issuer_live(fd,ohc_private_stack_peer_identity_matches,&a->issuer) &&
        ohc_guard_provision_pins_valid(&a->pins,ohc_lease_now());
}

bool ohc_native_authority_effect(ohc_native_authority *a,ohc_native_effect effect) {
    /* This recovery link can cancel an original attempt that never launched
     * an Owner. A private daemon/Owner start still needs its own authority. */
    if(a!=&original || a->directory<0 || effect!=OHC_N_REVOKE ||
       !ohc_on_demand_guard_recovery_ready(a,&a->pins.binding))return false;
    ohc_recovery_record record;
    const int64_t now=ohc_lease_now(),deadline=a->pins.binding.launch.deadline;
    return now>=a->received_at && (now<deadline || now-deadline<60000) &&
        ohc_recovery_journal_read_bound(a->directory,&a->pins.binding,a->pins.guard_incarnation,&record) &&
        record.absent_baseline_query && record.revoked && record.intent==OHC_N_REVOKE+1 &&
        record.state<OHC_N_WAIT_EXIT && record.child==OHC_R_NOT_STARTED;
}

bool ohc_native_authority_recovery(ohc_native_authority *a,int *directory,uint8_t incarnation[16]) {
    if(directory)*directory=-1;
    if(incarnation)memset(incarnation,0,16);
    if(!directory || !incarnation || a!=&original || original.directory<0)return false;
    *directory=original.directory;
    memcpy(incarnation,original.pins.guard_incarnation,16);
    return true;
}

bool ohc_native_authority_verify_guard_owner(ohc_native_authority *a,const ohc_guard_provision_pins *pins,
                                            int control,int media,int lease) {
    if(a!=&original || original.directory<0 || !ohc_guard_provision_pins_valid(pins,ohc_lease_now()) ||
       pins->attempt!=original.pins.attempt || memcmp(pins->guard_incarnation,original.pins.guard_incarnation,16) ||
       !ohc_native_bindings_equal(&pins->binding,&original.pins.binding))return false;
    const int roles[]={control,media,lease};
    for(unsigned i=0;i<3;i++) {
        struct stat current;
        if(fstat(roles[i],&current) || !S_ISSOCK(current.st_mode) || !same_file(&current,&original.owner[i]))return false;
    }
    return true;
}

bool ohc_device_guard_configuration_preflight(ohc_native_authority *a,const ohc_native_binding *binding,
        int64_t now) {
    /* Only the original, authentic custody constructor stores a validated
     * receiver, media and trust preflight. No second asset lookup in Guard. */
    if(a!=&original || a->directory<0 || a->configuration_preflight || !a->receiver.size ||
       !binding || now<a->received_at || !ohc_guard_provision_pins_valid(&a->pins,now) ||
       !ohc_native_bindings_equal(binding,&a->pins.binding))return false;
    /* QR / FE36 use Bluetooth only. The original Owner checks hotspot
     * eligibility at authenticated Nearby entry, before any network effect. */
    const int64_t checked=ohc_lease_now();
    if(checked<now || !ohc_guard_provision_pins_valid(&a->pins,checked))return false;
    a->configuration_preflight=true;
    return true;
}

/* The Guard keeps its preflight copy until transaction cleanup. */
bool ohc_owner_configuration_custody(ohc_native_authority *a,const ohc_native_binding *binding,
        bool owner,const fe35_bridge_input *offered,fe35_bridge_input *checked) {
    if(!checked)return false;
    fe35_bridge_input_wipe(checked,sizeof(*checked));
    const int64_t now=ohc_lease_now();
    if(a!=&original || a->directory<0 || owner || !binding || !offered || now<a->received_at ||
       !ohc_guard_provision_pins_valid(&a->pins,now) ||
       !ohc_native_bindings_equal(binding,&a->pins.binding))return false;
    if(fe35_bridge_input_decode(a->receiver.bytes,a->receiver.size,checked) &&
       ohc_config_input_matches(offered,checked)) {
        const int64_t finished=ohc_lease_now();
        if(finished>=now && finished<a->pins.binding.launch.deadline)return true;
    }
    fe35_bridge_input_wipe(checked,sizeof(*checked));
    return false;
}

bool ohc_device_guard_owner_config_offer(ohc_native_authority *a,const ohc_recovery_journal *journal,
        ohc_owner_exec_config_header *header,const uint8_t owner_hash[OHC_START_CDHASH_SIZE],
        const ohc_private_stack_peer_identity *stack_daemon,const ohc_config_record **record) {
    const int64_t now=ohc_lease_now();
    if(!journal || !header || !record || !owner_hash || a!=&original || a->directory<0 ||
       a->owner_config_offered || !a->configuration_preflight || !a->receiver.size ||
       now<a->received_at || !ohc_guard_provision_pins_valid(&a->pins,now) ||
       memcmp(owner_hash,a->owner_hash,sizeof(a->owner_hash)) ||
       !ohc_native_bindings_equal(&journal->last.binding,&a->pins.binding) ||
       memcmp(journal->last.guard_incarnation,a->pins.guard_incarnation,sizeof(a->pins.guard_incarnation)))return false;
    const ohc_recovery_record *state=&journal->last;
    ohc_private_stack_session_pin session={0};
    if(!ohc_private_stack_peer_identity_valid(stack_daemon) ||
       memcmp(stack_daemon->code_hash,a->daemon_hash,sizeof(a->daemon_hash)) ||
       state->stack_child!=OHC_R_RUNNING || !state->stack_endpoint_inode ||
       !ohc_private_stack_session_export(&a->private_session,&session) ||
       session.device!=state->stack_session_device || session.inode!=state->stack_session_inode)return false;
    a->owner_config_offered=true;
    *header=(ohc_owner_exec_config_header){.version=OHC_OWNER_EXEC_CONFIG_VERSION,
        .record_size=(uint32_t)a->receiver.size,.deadline_ns=a->deadline_ns,.pins=a->pins,
        .stack_session=session,.stack_daemon=*stack_daemon,.stack_endpoint_inode=state->stack_endpoint_inode};
    memcpy(header->receiver_config_digest,a->receiver_config_digest,sizeof(header->receiver_config_digest));
    for(unsigned i=0;i<3;i++) {
        header->roles[i].device=(uint64_t)a->owner[i].st_dev;
        header->roles[i].inode=(uint64_t)a->owner[i].st_ino;
    }
    *record=&a->receiver;
    return true;
}

const ohc_private_stack_session *ohc_device_guard_private_session(ohc_native_authority *a) {
    return a==&original && a->directory>=0 && a->private_session.active?&a->private_session:NULL;
}

void ohc_device_guard_custody_close(void) {
    ohc_private_stack_session_release(&original.private_session);
    fe35_bridge_input_wipe(&original.receiver,sizeof(original.receiver));
    if(original.directory>=0)close(original.directory);
    original.directory=-1;
}
