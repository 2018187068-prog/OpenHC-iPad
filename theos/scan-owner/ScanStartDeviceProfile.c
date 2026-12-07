#include "ScanStartDevicePlatform.h"
#include "ScanPrivateStackPeerIdentity.h"
#include "ScanStartRoleIssuer.h"
#include <fcntl.h>
#include <sys/socket.h>
#include <unistd.h>
#include <stdlib.h>
#include <string.h>

/* Retained facts for the original request. Only bind may issue authority. */
struct ohc_native_authority {
    ohc_start_role_pin pin;
    ohc_private_stack_peer_identity guard, caller, observer;
    int directory;
    ohc_start_role_issuer *issuer;
};
struct ohc_start_device_platform {
    struct ohc_native_authority authority;
    bool attempted;
    ohc_private_stack_peer_identity caller;
    ohc_start_trust_policy policy;
};

ohc_start_device_platform *ohc_start_device_platform_pin(const ohc_start_trust_policy *policy,
    const audit_token_t *ui,ohc_start_device_profile *out) {
    if(!out)return NULL;
    *out=(ohc_start_device_profile){0};
    if(!policy || !ui || !policy->video_width || !policy->video_height)return NULL;
    ohc_private_stack_peer_identity caller={0};
    if(!ohc_private_stack_identity_from_token(ui->val,&caller) ||
       memcmp(caller.code_hash,policy->hash[OHC_START_UI],sizeof(caller.code_hash)))return NULL;
    ohc_start_device_platform *platform=calloc(1,sizeof(*platform));
    if(!platform)return NULL;
    platform->authority.directory=-1;
    platform->caller=caller;
    platform->policy=*policy;
    memcpy(out->peer,policy->media_peer,sizeof(out->peer));
    memcpy(out->profile,policy->media_profile,sizeof(out->profile));
    out->width=policy->video_width;
    out->height=policy->video_height;
    return platform;
}

static bool live_identity(const ohc_private_stack_peer_identity *expected) {
    ohc_private_stack_peer_identity live;
    return ohc_private_stack_identity_from_token(expected->token,&live) &&
        ohc_private_stack_peer_identity_equal(expected,&live);
}
static bool launcher_current(ohc_native_authority *a) {
    int64_t now=ohc_lease_now();
    return a && a->directory>=0 && now>=0 && now<a->pin.binding.launch.deadline &&
        live_identity(&a->caller) && live_identity(&a->guard) && live_identity(&a->observer);
}
bool ohc_native_authority_binding(ohc_native_authority *a,ohc_native_binding *out) {
    if(!out)return false;
    *out=(ohc_native_binding){0};
    if(!launcher_current(a))return false;
    *out=a->pin.binding;
    return true;
}
bool ohc_native_authority_recovery(ohc_native_authority *a,int *directory,uint8_t incarnation[16]) {
    if(directory)*directory=-1;
    if(incarnation)memset(incarnation,0,16);
    if(!directory || !incarnation || !launcher_current(a))return false;
    *directory=a->directory;
    memcpy(incarnation,a->pin.guard,16);
    return true;
}
ohc_start_role_issuer *ohc_native_authority_start_roles(ohc_native_authority *a,ohc_start_role_pin *out) {
    if(!out)return NULL;
    *out=(ohc_start_role_pin){0};
    if(!launcher_current(a) || !a->issuer)return NULL;
    *out=a->pin;
    return a->issuer;
}
ohc_native_authority *ohc_start_device_platform_bind(ohc_start_device_platform *p,
    const ohc_guard_provision_pins *pins,const ohc_private_stack_peer_identity *guard,uint64_t ns,
    int directory,int channel,const ohc_private_stack_peer_identity *observer) {
    if(!p || p->attempted)return NULL;
    p->attempted=true;
    if(!guard || !observer || !ohc_guard_provision_pins_valid(pins,ohc_lease_now()) ||
       pins->binding.launch.policy_epoch!=p->policy.epoch || ns/1000000!=(uint64_t)pins->binding.launch.deadline ||
       memcmp(guard->token,pins->binding.launch.guard_token,sizeof(guard->token)) ||
       memcmp(p->caller.token,pins->binding.launch.caller_token,sizeof(p->caller.token)) ||
       memcmp(guard->code_hash,p->policy.hash[OHC_START_GUARD],sizeof(guard->code_hash)) ||
       memcmp(observer->code_hash,p->policy.hash[OHC_START_OBSERVER],sizeof(observer->code_hash)) ||
       !ohc_private_stack_peer_identity_matches(channel,(void *)observer))return NULL;
    ohc_native_authority *a=&p->authority;
    a->directory=fcntl(directory,F_DUPFD_CLOEXEC,9);
    a->caller=p->caller;
    a->guard=*guard;
    a->observer=*observer;
    a->pin=(ohc_start_role_pin){.attempt=pins->attempt,.binding=pins->binding};
    memcpy(a->pin.guard,pins->guard_incarnation,sizeof(a->pin.guard));
    if(!launcher_current(a))return NULL;
    int leased[2];
    if(socketpair(AF_UNIX,SOCK_STREAM,0,leased))return NULL;
    int observer_fd=fcntl(channel,F_DUPFD_CLOEXEC,9);
    ohc_lease_channel owner={.fd=leased[0],.generation=pins->binding.launch.generation,.deadline=pins->binding.launch.deadline};
    a->issuer=ohc_start_role_issuer_create_with_guard(a,&a->pin,&owner,leased[1],observer_fd);
    return a->issuer?a:NULL;
}
void ohc_start_device_platform_close(ohc_start_device_platform *platform) {
    if(!platform)return;
    ohc_start_role_issuer_destroy(platform->authority.issuer);
    if(platform->authority.directory>=0)close(platform->authority.directory);
    free(platform);
}
