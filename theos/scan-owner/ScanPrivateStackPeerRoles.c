#include "ScanPrivateStackPeerRoles.h"
#include <string.h>
static bool live(ohc_private_stack_peer_roles *roles,bool owner) {
    if(!roles || !roles->active)return false;
    const int64_t now=ohc_private_stack_peer_now();
    const int64_t deadline=roles->pins.transaction.binding.launch.deadline;
    if(now<0 || now<roles->last_now) {roles->active=false;return false;}
    roles->last_now=now;
    if(now>=deadline)roles->work_revoked=true;
    bool accepted=false;
    int64_t cutoff=deadline;
    if(!roles->work_revoked) {
        accepted=roles->source.live(roles->source.context,&roles->pins,now);
        if(!accepted)roles->work_revoked=true;
    }
    if(!accepted && !owner && roles->source.recovery_live && now<roles->pins.recovery_not_after) {
        cutoff=roles->pins.recovery_not_after;
        accepted=roles->source.recovery_live(roles->source.context,&roles->pins,now);
    }
    if(!accepted) {
        if(!owner)roles->active=false;
        return false;
    }
    const int64_t after=ohc_private_stack_peer_now();
    if(!roles->active || after<now) {roles->active=false;return false;}
    roles->last_now=after;
    if(after>=cutoff) {
        roles->work_revoked=true;
        if(cutoff==roles->pins.recovery_not_after || !roles->source.recovery_live)roles->active=false;
        return false;
    }
    return true;
}
bool ohc_private_stack_peer_roles_refresh(ohc_private_stack_peer_roles *roles) {
    return live(roles,false);
}
void ohc_private_stack_peer_roles_revoke(ohc_private_stack_peer_roles *roles) {
    if(roles){roles->attempted=true;roles->active=false;}
}
bool ohc_private_stack_peer_roles_begin(ohc_private_stack_peer_roles *roles,
    const ohc_private_stack_role_pins *pins,ohc_private_stack_role_source source) {
    if(!roles || roles->attempted)return false;
    roles->attempted=true;
    if(!pins || !source.live)return false;
    roles->pins=*pins;roles->source=source;
    const ohc_start_role_pin *transaction=&roles->pins.transaction;
    if(!transaction->attempt || !ohc_guard_incarnation_valid(transaction->guard) ||
       !ohc_private_stack_peer_identity_valid(&pins->issuer) ||
       !ohc_private_stack_peer_identity_valid(&pins->guard) ||
       !ohc_private_stack_peer_identity_valid(&pins->daemon) ||
       !ohc_private_stack_peer_identity_valid(&pins->observer) ||
       memcmp(pins->guard.token,transaction->binding.launch.guard_token,sizeof(pins->guard.token)) ||
       (source.owner_identity && (!source.owner_request ||
           memcmp(&pins->owner,&(ohc_private_stack_peer_identity){0},sizeof(pins->owner)))) ||
       (!source.owner_identity && source.owner_request && (!ohc_private_stack_peer_identity_valid(&pins->owner) ||
           !memcmp(pins->owner.token,pins->observer.token,sizeof(pins->owner.token)))))return false;
    const int64_t now=ohc_private_stack_peer_now(),deadline=transaction->binding.launch.deadline;
    if(now<0 || deadline<=0 || (deadline>now && deadline-now>OHC_LEASE_MAX_MS) ||
       (pins->recovery_not_after && (!source.recovery_live || pins->recovery_not_after<=deadline ||
           pins->recovery_not_after-deadline>60000)) ||
       (source.recovery_live && !pins->recovery_not_after))return false;
    roles->last_now=now;roles->active=true;return live(roles,false);
}
static bool separate_owner(const ohc_private_stack_role_pins *pins,const ohc_private_stack_peer_identity *owner) {
    return ohc_private_stack_peer_identity_valid(owner) &&
        owner->token[5]!=pins->observer.token[5] && owner->token[5]!=pins->daemon.token[5] &&
        owner->token[5]!=pins->guard.token[5] && owner->token[5]!=pins->issuer.token[5];
}
static bool is_owner(ohc_private_stack_peer_roles *roles,const ohc_private_stack_peer_identity *peer) {
    if(!roles->source.owner_request || roles->owner_revoked)return false;
    if(!roles->source.owner_identity)
        return ohc_private_stack_peer_identity_equal(peer,&roles->pins.owner) && live(roles,true);
    if(!live(roles,true))return false;
    ohc_private_stack_peer_identity expected={0};
    void *context=roles->source.owner_identity_context?roles->source.owner_identity_context:roles->source.context;
    const ohc_stack_owner_state state=roles->source.owner_identity(context,&roles->pins,&expected);
    if(!live(roles,true))return false;
    const bool already_bound=ohc_private_stack_peer_identity_valid(&roles->late_owner);
    if(!already_bound && state==OHC_STACK_OWNER_PENDING)return false;
    if(state!=OHC_STACK_OWNER_BOUND || !separate_owner(&roles->pins,&expected) ||
       (already_bound && !ohc_private_stack_peer_identity_equal(&roles->late_owner,&expected))) {
        roles->owner_revoked=true;
        return false;
    }
    if(!already_bound)roles->late_owner=expected;
    return ohc_private_stack_peer_identity_equal(peer,&expected);
}
ohc_private_stack_client_role ohc_private_stack_peer_role(int fd,void *context) {
    ohc_private_stack_peer_roles *roles=context;
    ohc_private_stack_peer_identity peer={0};
    if(fd<0 || !live(roles,false) || !ohc_private_stack_peer_identity_read(fd,&peer) || !live(roles,false))
        return OHC_PRIVATE_STACK_DENIED;
    if(ohc_private_stack_peer_identity_equal(&peer,&roles->pins.observer))return OHC_PRIVATE_STACK_OBSERVER;
    if(is_owner(roles,&peer))
        return OHC_PRIVATE_STACK_OWNER;
    return OHC_PRIVATE_STACK_DENIED;
}
bool ohc_private_stack_peer_owner_request(int fd,uint16_t type,uint16_t channel,
    const uint8_t *payload,uint16_t length,void *context) {
    ohc_private_stack_peer_roles *roles=context;
    return payload && ohc_private_stack_peer_role(fd,roles)==OHC_PRIVATE_STACK_OWNER &&
        roles->source.owner_request(fd,type,channel,payload,length,roles->source.context) &&
        ohc_private_stack_peer_role(fd,roles)==OHC_PRIVATE_STACK_OWNER;
}

bool ohc_private_stack_peer_daemon(int fd,uint32_t pid,int64_t not_after,void *context) {
    ohc_private_stack_peer_roles *roles=context;
    const int64_t before=ohc_private_stack_peer_now();
    if(before<0 || before>=not_after || !live(roles,false) ||
       pid!=roles->pins.daemon.token[5] ||
       !ohc_private_stack_peer_identity_matches(fd,&roles->pins.daemon) || !live(roles,false))return false;
    const int64_t after=ohc_private_stack_peer_now();
    return after>=roles->last_now && after>=before && after<not_after;
}
