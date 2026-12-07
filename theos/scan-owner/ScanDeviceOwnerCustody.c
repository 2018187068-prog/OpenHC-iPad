#include "ScanOwnerExecConfig.h"
#include "ScanLeaseChannel.h"
#include "ScanOwnerOriginal.h"
#include "ScanPrivateDescriptors.h"
#include "ScanDevicePrivateStackRoot.h"
#include "ScanPrivateStackEndpoint.h"
#include <sys/stat.h>
#include <unistd.h>

struct ohc_native_authority {
    ohc_owner_exec_config_header header;
    ohc_config_record record;
    ohc_private_stack_peer_identity guard, caller;
    bool released, stack_attempted;
};
static struct ohc_native_authority original;
static bool attempted;

ohc_native_authority *ohc_device_owner_import(int fd) {
    if(attempted) {
        if(fd>=0)close(fd);
        return NULL;
    }
    attempted=true;
    const bool received=ohc_owner_exec_receive_config(fd,&original.header,&original.record,
        &original.guard,&original.caller);
    const bool closed=fd>=0 && close(fd)==0;
    if(!received || !closed || !ohc_guard_provision_pins_valid(&original.header.pins,ohc_lease_now())) {
        ohc_device_owner_custody_close();
        return NULL;
    }
    original.released=true;
    return &original;
}

bool ohc_native_authority_binding(ohc_native_authority *a,ohc_native_binding *out) {
    if(!out)return false;
    *out=(ohc_native_binding){0};
    if(a!=&original || !a->released || !ohc_guard_provision_pins_valid(&a->header.pins,ohc_lease_now()))return false;
    *out=a->header.pins.binding;
    return true;
}

static bool identity_live(const ohc_private_stack_peer_identity *expected) {
    ohc_private_stack_peer_identity current;
    return ohc_private_stack_identity_from_token(expected->token,&current) &&
        ohc_private_stack_peer_identity_equal(expected,&current);
}

static bool owner_stack_live(ohc_native_authority *authority,const ohc_native_binding *binding,int64_t now) {
    ohc_native_binding retained;
    return binding && ohc_native_authority_binding(authority,&retained) && ohc_native_bindings_equal(binding,&retained) &&
        ohc_guard_provision_pins_valid(&authority->header.pins,now) &&
        authority->guard.token[5]==(uint32_t)getppid() && identity_live(&authority->guard) && identity_live(&authority->caller);
}

bool ohc_native_authority_owner_btstack_descriptor(ohc_native_authority *authority,
        const ohc_native_binding *binding,int64_t now,int *out) {
    if(!out)return false;
    *out=-1;
    if(!owner_stack_live(authority,binding,now) || authority->stack_attempted)return false;
    authority->stack_attempted=true;
    const ohc_private_stack_session_pin *pin=&authority->header.stack_session;
    ohc_private_stack_session session={0};
    const int root=ohc_device_stack_open_root(false);
    if(root<0)return false;
    const bool opened=ohc_private_stack_session_reopen(&session,root,OHC_DEVICE_STACK_ROOT,pin) &&
        ohc_private_stack_parent_exclusive(root,pin->name);
    close(root);
    int fd=-1;
    if(opened)fd=ohc_private_stack_endpoint_connect_pinned(session.directory_fd,session.path,
        authority->header.stack_endpoint_inode,ohc_private_stack_peer_identity_matches,&authority->header.stack_daemon);
    ohc_private_stack_session_release(&session);
    const int64_t finished=ohc_lease_now();
    if(fd<0)return false;
    if(finished<now || !owner_stack_live(authority,binding,finished) ||
       !ohc_private_stack_peer_identity_matches(fd,&authority->header.stack_daemon)) {
        close(fd);
        return false;
    }
    *out=fd;
    return true;
}

bool ohc_native_authority_owner_validate(ohc_native_authority *a,const ohc_native_binding *binding,
        int control,int media,int lease,int64_t now,ohc_owner_peer *peer) {
    if(!peer)return false;
    *peer=(ohc_owner_peer){0};
    ohc_native_binding current;
    if(!binding || !ohc_native_authority_binding(a,&current) || !ohc_native_bindings_equal(binding,&current) ||
       !ohc_guard_provision_pins_valid(&a->header.pins,now) || a->guard.token[5]!=(uint32_t)getppid() ||
       !identity_live(&a->guard) || !identity_live(&a->caller))return false;
    const int roles[]={control,media,lease};
    for(unsigned i=0;i<3;i++) {
        struct stat actual;
        if(!ohc_private_connected_stream(roles[i]) || fstat(roles[i],&actual) ||
           (uint64_t)actual.st_dev!=a->header.roles[i].device ||
           (uint64_t)actual.st_ino!=a->header.roles[i].inode)return false;
    }
    const int64_t finished=ohc_lease_now();
    if(finished<now || finished>=current.launch.deadline)return false;
    *peer=(ohc_owner_peer){.connection=current.launch.connection,.policy_epoch=current.launch.policy_epoch,
        .endpoint_device=a->header.roles[0].device,.endpoint_inode=a->header.roles[0].inode,
        .kernel_verified=true,.endpoint_verified=true};
    memcpy(peer->token,a->caller.token,sizeof(peer->token));
    return true;
}

bool ohc_device_owner_config_digest(ohc_native_authority *a,const ohc_native_binding *binding,
        uint8_t *digest) {
    if(!digest)return false;
    memset(digest,0,OHC_START_CONFIG_DIGEST_SIZE);
    ohc_native_binding current;
    if(!binding || !ohc_native_authority_binding(a,&current) || !a->record.size ||
       !ohc_native_bindings_equal(binding,&current) || a->guard.token[5]!=(uint32_t)getppid() ||
       !identity_live(&a->guard) || !identity_live(&a->caller) ||
       !ohc_native_authority_binding(a,&current))return false;
    memcpy(digest,a->header.receiver_config_digest,OHC_START_CONFIG_DIGEST_SIZE);
    return true;
}

bool ohc_owner_configuration_custody(ohc_native_authority *a,const ohc_native_binding *binding,
        bool owner,const fe35_bridge_input *offered,fe35_bridge_input *checked) {
    if(!checked)return false;
    fe35_bridge_input_wipe(checked,sizeof(*checked));
    if(a!=&original || !owner)return false;
    ohc_native_binding current;
    const bool ok=binding && offered && ohc_native_authority_binding(a,&current) &&
        ohc_native_bindings_equal(binding,&current) &&
        fe35_bridge_input_decode(a->record.bytes,a->record.size,checked) &&
        ohc_config_input_matches(offered,checked) && ohc_native_authority_binding(a,&current);
    fe35_bridge_input_wipe(&a->record,sizeof(a->record));
    if(!ok)fe35_bridge_input_wipe(checked,sizeof(*checked));
    return ok;
}

void ohc_device_owner_custody_close(void) {
    fe35_bridge_input_wipe(&original,sizeof(original));
}
