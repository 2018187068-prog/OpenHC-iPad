#if defined(__linux__) && !defined(_POSIX_C_SOURCE)
#define _POSIX_C_SOURCE 200809L
#endif
#include "ScanStartRoleIssuer.h"
#include "ScanPrivateDescriptors.h"
#include "ScanRecoveryJournal.h"
#include <fcntl.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>

struct ohc_start_role_issuer {
    ohc_native_authority *authority;
    ohc_start_role_pin pin;
    int64_t last_now;
    bool revoked;
    ohc_start_owner_roles owner;
    ohc_start_foreground_roles foreground;
};
static const ohc_start_owner_roles no_owner={-1,-1,-1};
static const ohc_start_foreground_roles no_foreground={-1,-1};

static void close_owned(int *fd) {
    int old=*fd;
    *fd=-1;
    if(old>=0)(void)close(old);
}
void ohc_start_role_issuer_revoke(ohc_start_role_issuer *issuer) {
    if(!issuer || issuer->revoked)return;
    issuer->revoked=true;
    close_owned(&issuer->owner.control);
    close_owned(&issuer->owner.media);
    close_owned(&issuer->owner.lease);
    close_owned(&issuer->foreground.control);
    close_owned(&issuer->foreground.media);
}
void ohc_start_role_issuer_destroy(ohc_start_role_issuer *issuer) {
    ohc_start_role_issuer_revoke(issuer);
    free(issuer);
}
static bool time_valid(ohc_start_role_issuer *issuer) {
    const int64_t now=ohc_lease_now(),deadline=issuer->pin.binding.launch.deadline;
    if(now<0 || now<issuer->last_now || deadline<=now || deadline-now>OHC_LEASE_MAX_MS)return false;
    issuer->last_now=now;
    return true;
}
static bool authority_current(const ohc_start_role_issuer *issuer) {
    ohc_native_binding fresh;
    int directory=-1;
    uint8_t guard[16]={0};
    return ohc_native_authority_binding(issuer->authority,&fresh) &&
        ohc_native_bindings_equal(&issuer->pin.binding,&fresh) &&
        ohc_native_authority_recovery(issuer->authority,&directory,guard) && directory>=0 &&
        !memcmp(issuer->pin.guard,guard,sizeof(guard));
}
bool ohc_start_role_issuer_refresh(ohc_start_role_issuer *issuer) {
    if(!issuer || issuer->revoked)return false;
    if(time_valid(issuer) && authority_current(issuer) && time_valid(issuer))return true;
    ohc_start_role_issuer_revoke(issuer);
    return false;
}
static bool prepare(int *fd) {
    /* Relocating an open end does not make a new channel. No fixed 3/4/5
     * source collision even if the launcher's standard FDs were closed. */
    if(*fd<8) {
        int moved=fcntl(*fd,F_DUPFD_CLOEXEC,8);
        if(moved<0)return false;
        close_owned(fd);
        *fd=moved;
    }
    int flags=fcntl(*fd,F_GETFL);
    if(flags<0 || fcntl(*fd,F_SETFD,FD_CLOEXEC)<0 ||
       fcntl(*fd,F_SETFL,flags|O_NONBLOCK)<0)return false;
#ifdef __APPLE__
    int one=1;
    if(setsockopt(*fd,SOL_SOCKET,SO_NOSIGPIPE,&one,sizeof(one))<0)return false;
#endif
    return true;
}
static bool control_or_media_pair(int *owner,int *foreground) {
    int pair[2];
    if(socketpair(AF_UNIX,SOCK_STREAM,0,pair)<0)return false;
    /* Record both immediately so teardown owns both on partial setup. */
    *owner=pair[0];*foreground=pair[1];
    return prepare(owner) && prepare(foreground);
}
ohc_start_role_issuer *ohc_start_role_issuer_create(ohc_native_authority *authority,
    const ohc_start_role_pin *pin,ohc_lease_channel *original) {
    if(!original)return NULL;
    ohc_lease_channel lease=*original;
    *original=(ohc_lease_channel){.fd=-1,.failed=true};
    if(!authority || !pin || !pin->attempt || lease.failed || lease.sequence ||
       lease.generation!=pin->binding.launch.generation || lease.deadline!=pin->binding.launch.deadline ||
       !ohc_private_connected_stream(lease.fd))goto deny;
    /* Same structural pin validation as the Guard journal, not an auth check. */
    ohc_recovery_record check={.binding=pin->binding,.sequence=1};
    memcpy(check.guard_incarnation,pin->guard,sizeof(pin->guard));
    uint8_t bytes[OHC_RECOVERY_RECORD_SIZE];
    if(!ohc_recovery_record_encode(&check,bytes))goto deny;
    ohc_start_role_issuer *issuer=malloc(sizeof(*issuer));
    if(!issuer)goto deny;
    *issuer=(ohc_start_role_issuer){.authority=authority,.pin=*pin,
        .owner=no_owner,.foreground=no_foreground};
    issuer->owner.lease=lease.fd;
    if(!ohc_start_role_issuer_refresh(issuer) || !prepare(&issuer->owner.lease) ||
       !control_or_media_pair(&issuer->owner.control,&issuer->foreground.control) ||
       !control_or_media_pair(&issuer->owner.media,&issuer->foreground.media) ||
       !ohc_start_role_issuer_refresh(issuer)) {
        ohc_start_role_issuer_destroy(issuer);
        return NULL;
    }
    return issuer;
deny:
    ohc_lease_close(&lease);
    return NULL;
}
static bool same_attempt(ohc_start_role_issuer *issuer,ohc_native_authority *authority,
    const ohc_start_role_pin *pin) {
    if(!ohc_start_role_issuer_refresh(issuer) || authority!=issuer->authority || !pin ||
       pin->attempt!=issuer->pin.attempt || memcmp(pin->guard,issuer->pin.guard,sizeof(pin->guard)) ||
       !ohc_native_bindings_equal(&pin->binding,&issuer->pin.binding))return false;
    if(time_valid(issuer))return true;
    ohc_start_role_issuer_revoke(issuer);
    return false;
}
ohc_start_owner_roles ohc_start_role_take_owner(ohc_start_role_issuer *issuer,
    ohc_native_authority *authority,const ohc_start_role_pin *pin) {
    if(!same_attempt(issuer,authority,pin) || issuer->owner.lease<0)return no_owner;
    ohc_start_owner_roles roles=issuer->owner;
    issuer->owner=no_owner;
    return roles;
}
ohc_start_foreground_roles ohc_start_role_take_foreground(ohc_start_role_issuer *issuer,
    ohc_native_authority *authority,const ohc_start_role_pin *pin) {
    if(!same_attempt(issuer,authority,pin) || issuer->foreground.control<0)return no_foreground;
    ohc_start_foreground_roles roles=issuer->foreground;
    issuer->foreground=no_foreground;
    return roles;
}
