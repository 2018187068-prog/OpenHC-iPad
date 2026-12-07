#include "ScanPrivateStackDaemonAdmission.h"
#include "ScanPrivateStackGuardChannel.h"

void ohc_private_stack_daemon_admission_revoke(ohc_private_stack_daemon_admission *admission) {
    if(!admission)return;
    admission->attempted=true;
    if(admission->owner_channel) {
        ohc_private_stack_owner_channel_close(admission->owner_channel);
        admission->owner_channel=NULL;
    }
    ohc_private_stack_peer_roles_revoke(&admission->roles);
}
static bool guard_live(ohc_private_stack_daemon_admission *admission) {
    if(!admission || !admission->attempted || !admission->roles.active)return false;
    if(ohc_private_stack_guard_channel_live(admission->guard) &&
       ohc_private_stack_peer_identity_matches(admission->guard,&admission->roles.pins.guard) &&
       ohc_private_stack_guard_channel_live(admission->guard))return true;
    ohc_private_stack_daemon_admission_revoke(admission);
    return false;
}
bool ohc_private_stack_daemon_admission_refresh(ohc_private_stack_daemon_admission *admission) {
    if(guard_live(admission) && ohc_private_stack_peer_roles_refresh(&admission->roles) &&
       guard_live(admission)) {
        if(admission->owner_channel && !admission->roles.work_revoked) {
            /* Consume and acknowledge the owner publication before the owner
             * is released to connect. Failure fences only the owner role. */
            ohc_private_stack_peer_identity ignored;
            (void)ohc_private_stack_owner_channel_lookup(admission->owner_channel,&admission->roles.pins,&ignored);
        }
        return guard_live(admission);
    }
    ohc_private_stack_daemon_admission_revoke(admission);
    return false;
}
static ohc_private_stack_client_role client_role(int fd,void *context) {
    ohc_private_stack_daemon_admission *admission=context;
    if(!guard_live(admission))return OHC_PRIVATE_STACK_DENIED;
    const ohc_private_stack_client_role role=ohc_private_stack_peer_role(fd,&admission->roles);
    return guard_live(admission)?role:OHC_PRIVATE_STACK_DENIED;
}
static bool owner_request(int fd,uint16_t type,uint16_t channel,
    const uint8_t *payload,uint16_t length,void *context) {
    ohc_private_stack_daemon_admission *admission=context;
    return guard_live(admission) &&
        ohc_private_stack_peer_owner_request(fd,type,channel,payload,length,&admission->roles) &&
        guard_live(admission);
}
bool ohc_private_stack_daemon_admission_begin(ohc_private_stack_daemon_admission *admission,int guard,
    const ohc_private_stack_role_pins *pins,ohc_private_stack_role_source source) {
    if(!admission || admission->attempted)return false;
    admission->attempted=true;admission->guard=guard;
    ohc_private_stack_peer_identity self={0};
    if(!pins || !ohc_private_stack_identity_self(&self) ||
       !ohc_private_stack_peer_identity_equal(&self,&pins->daemon) ||
       !ohc_private_stack_peer_identity_matches(guard,(void *)&pins->guard) ||
       !ohc_private_stack_peer_roles_begin(&admission->roles,pins,source) || !guard_live(admission) ||
       !ohc_private_stack_client_admission_install_roles(client_role,owner_request,admission)) {
        ohc_private_stack_daemon_admission_revoke(admission);
        return false;
    }
    return true;
}
bool ohc_private_stack_daemon_admission_begin_with_owner_channel(ohc_private_stack_daemon_admission *admission,int guard,
    const ohc_private_stack_role_pins *pins,ohc_private_stack_role_source source,ohc_private_stack_owner_channel *channel) {
    if(!admission || admission->attempted)return false;
    if(!channel || channel->fd==guard || source.owner_identity || source.owner_identity_context ||
       !source.owner_request || !ohc_private_stack_owner_channel_matches(channel,pins)) {
        ohc_private_stack_daemon_admission_revoke(admission);return false;
    }
    source.owner_identity=ohc_private_stack_owner_channel_lookup;
    source.owner_identity_context=channel;
    if(!ohc_private_stack_daemon_admission_begin(admission,guard,pins,source))return false;
    admission->owner_channel=channel;return true;
}
