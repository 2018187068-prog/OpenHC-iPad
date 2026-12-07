#define _DARWIN_C_SOURCE 1
#include "ScanGuardExecCustody.h"
#include "ScanLeaseChannel.h"
#include "ScanStartReceiverKeychain.h"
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
    struct stat owner[3];
};
static struct ohc_native_authority original = {.directory=-1};

static bool same_file(const struct stat *a,const struct stat *b) {
    return a->st_dev==b->st_dev && a->st_ino==b->st_ino;
}

ohc_native_authority *ohc_native_authority_provision_guard_custody(const ohc_guard_exec_custody *c) {
    if(!c || original.directory>=0 || !ohc_guard_provision_pins_valid(&c->pins,ohc_lease_now()))return NULL;
    ohc_start_trust_policy policy;
    ohc_private_stack_peer_identity self,caller;
    if(!ohc_start_trust_policy_load(&policy) || policy.epoch!=c->pins.binding.launch.policy_epoch ||
       !ohc_start_trust_policy_has_receiver_config(&policy) ||
       memcmp(policy.receiver_config_digest,c->receiver_config_digest,sizeof(c->receiver_config_digest)) ||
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
    struct ohc_native_authority next={.pins=c->pins,.directory=-1};
    const int roles[]={OHC_EXEC_OWNER_CTL,OHC_EXEC_OWNER_MEDIA,OHC_EXEC_OWNER_LEASE};
    for(unsigned i=0;i<3;i++) {
        if(fstat(c->roles.fd[roles[i]],&next.owner[i]) || !S_ISSOCK(next.owner[i].st_mode))return NULL;
    }
    int directory=open("/var/jb/var/db/openhc-owner-candidate/active",O_RDONLY|O_DIRECTORY|O_NOFOLLOW|O_CLOEXEC);
    if(directory<0)return NULL;
    struct stat actual,received;
    if(fstat(directory,&actual) || actual.st_uid!=geteuid() || (actual.st_mode & 07777)!=0700 ||
       fstat(c->roles.fd[OHC_EXEC_RECOVERY_DIRECTORY],&received) || !same_file(&actual,&received)) {
        close(directory);
        return NULL;
    }
    /* Read the protected item once, after authenticating every participant.
     * Do not publish a binding if Keychain I/O outlasted the original lease. */
    if(!ohc_start_guard_receiver_identity_preflight(&policy,c->pins.binding.launch.deadline)) {
        syslog(LOG_ERR,"OPENHC_START_GUARD_RECEIVER_IDENTITY_DENIED");
        close(directory);
        return NULL;
    }
    if(!ohc_guard_provision_pins_valid(&c->pins,ohc_lease_now())) {
        close(directory);
        return NULL;
    }
    next.directory=directory;
    original=next;
    return &original;
}

bool ohc_native_authority_binding(ohc_native_authority *a,ohc_native_binding *out) {
    if(!out)return false;
    *out=(ohc_native_binding){0};
    if(a!=&original || original.directory<0)return false;
    *out=original.pins.binding;
    return true;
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
