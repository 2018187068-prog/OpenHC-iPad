#if defined(__linux__) && !defined(_POSIX_C_SOURCE)
#define _POSIX_C_SOURCE 200809L
#endif
#include "ScanStartRoleIssuer.h"
#include "ScanPrivateDescriptors.h"
#include "ScanRecoveryJournal.h"
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>

struct ohc_start_role_issuer {
    ohc_native_authority *authority;
    ohc_start_role_pin pin;
    int64_t last_now;
    int recovery_directory;
    bool revoked;
    unsigned references;
    ohc_start_owner_roles owner;
    ohc_start_foreground_roles foreground;
    ohc_start_guard_roles guard;
};
static const ohc_start_owner_roles no_owner={-1,-1,-1};
static const ohc_start_foreground_roles no_foreground={-1,-1};

static const ohc_start_guard_roles no_guard={.observer=-1,.lease=-1,.pins_fd=-1};

static void close_owned(int *fd) {
    int old=*fd;
    *fd=-1;
    if(old>=0)(void)close(old);
}
void ohc_start_guard_roles_close(ohc_start_guard_roles *roles) {
    if(!roles)return;
    close_owned(&roles->observer);
    close_owned(&roles->lease);
    close_owned(&roles->pins_fd);
    *roles=no_guard;
}
void ohc_start_role_issuer_revoke(ohc_start_role_issuer *issuer) {
    if(!issuer || issuer->revoked)return;
    issuer->revoked=true;
    close_owned(&issuer->owner.control);
    close_owned(&issuer->owner.media);
    close_owned(&issuer->owner.lease);
    close_owned(&issuer->foreground.control);
    close_owned(&issuer->foreground.media);
    ohc_start_guard_roles_close(&issuer->guard);
}
bool ohc_start_role_issuer_retain(ohc_start_role_issuer *issuer) {
    if(!issuer || issuer->revoked || issuer->references==UINT_MAX)return false;
    issuer->references++;
    return true;
}
void ohc_start_role_issuer_release(ohc_start_role_issuer *issuer) {
    if(issuer && !--issuer->references) {
        ohc_start_role_issuer_revoke(issuer);
        free(issuer);
    }
}
void ohc_start_role_issuer_destroy(ohc_start_role_issuer *issuer) {
    ohc_start_role_issuer_revoke(issuer);
    ohc_start_role_issuer_release(issuer);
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
        ohc_native_authority_recovery(issuer->authority,&directory,guard) && directory==issuer->recovery_directory &&
        !memcmp(issuer->pin.guard,guard,sizeof(guard));
}
bool ohc_start_role_issuer_refresh(ohc_start_role_issuer *issuer) {
    if(!issuer || issuer->revoked)return false;
    if(time_valid(issuer) && authority_current(issuer) && !issuer->revoked && time_valid(issuer))return true;
    ohc_start_role_issuer_revoke(issuer);
    return false;
}
static bool prepare(int *fd,int minimum,bool stream) {
    /* Keep transfer sources outside the corresponding fixed exec slots,
     * even if the launcher started with its standard FDs closed. */
    if(*fd<minimum) {
        int moved=fcntl(*fd,F_DUPFD_CLOEXEC,minimum);
        if(moved<0)return false;
        close_owned(fd);
        *fd=moved;
    }
    int flags=fcntl(*fd,F_GETFL);
    if(flags<0 || fcntl(*fd,F_SETFD,FD_CLOEXEC)<0 ||
       fcntl(*fd,F_SETFL,flags|O_NONBLOCK)<0)return false;
#ifdef __APPLE__
    int one=1;
    if(stream && setsockopt(*fd,SOL_SOCKET,SO_NOSIGPIPE,&one,sizeof(one))<0)return false;
#else
    (void)stream;
#endif
    return true;
}
static bool control_or_media_pair(int *owner,int *foreground) {
    int pair[2];
    if(socketpair(AF_UNIX,SOCK_STREAM,0,pair)<0)return false;
    /* Record both immediately so teardown owns both on partial setup. */
    *owner=pair[0];*foreground=pair[1];
    return prepare(owner,8,true) && prepare(foreground,8,true);
}
bool ohc_guard_provision_pins_valid(const ohc_guard_provision_pins *pins,int64_t now) {
    if(!pins || pins->version!=OHC_GUARD_PROVISION_VERSION || pins->size!=sizeof(*pins) ||
       !pins->attempt || now<0 || pins->binding.launch.deadline<=now ||
       pins->binding.launch.deadline-now>OHC_LEASE_MAX_MS)return false;
    ohc_recovery_record record={.binding=pins->binding,.sequence=1};
    memcpy(record.guard_incarnation,pins->guard_incarnation,sizeof(record.guard_incarnation));
    uint8_t bytes[OHC_RECOVERY_RECORD_SIZE];
    return ohc_recovery_record_encode(&record,bytes);
}
static bool seal_pins(ohc_start_guard_roles *guard) {
    _Static_assert(sizeof(ohc_guard_provision_pins)<=_POSIX_PIPE_BUF,"pins must fit one pipe write");
    int pair[2];
    if(pipe(pair)<0)return false;
    guard->pins_fd=pair[0];
    ssize_t n=-1;
    if(fcntl(pair[1],F_SETFD,FD_CLOEXEC)==0 && prepare(&guard->pins_fd,OHC_GUARD_PINS_FD+1,false)) {
        do n=write(pair[1],&guard->pins,sizeof(guard->pins));while(n<0 && errno==EINTR);
    }
    (void)close(pair[1]);
    return n==(ssize_t)sizeof(guard->pins);
}
static ohc_start_role_issuer *create(ohc_native_authority *authority,const ohc_start_role_pin *pin,
    ohc_lease_channel *original,ohc_start_guard_roles guard,bool with_guard) {
    ohc_lease_channel lease={.fd=-1,.failed=true};
    if(original) {
        lease=*original;
        *original=(ohc_lease_channel){.fd=-1,.failed=true};
    }
    /* Reject aliased transfer arguments and close each descriptor only once. */
    if(guard.observer>=0 && (guard.observer==guard.lease || guard.observer==lease.fd)) {
        guard.observer=-1;goto deny;
    }
    if(guard.lease>=0 && guard.lease==lease.fd) {guard.lease=-1;goto deny;}
    if(!authority || !pin || lease.failed || lease.sequence ||
       lease.generation!=pin->binding.launch.generation || lease.deadline!=pin->binding.launch.deadline ||
       !ohc_private_connected_stream(lease.fd))goto deny;
    guard.pins=(ohc_guard_provision_pins){.version=OHC_GUARD_PROVISION_VERSION,
        .size=sizeof(guard.pins),.attempt=pin->attempt,.binding=pin->binding};
    memcpy(guard.pins.guard_incarnation,pin->guard,sizeof(pin->guard));
    int directory=-1;
    uint8_t incarnation[16]={0};
    if(!ohc_guard_provision_pins_valid(&guard.pins,ohc_lease_now()) ||
       !ohc_native_authority_recovery(authority,&directory,incarnation) || directory<0 ||
       memcmp(pin->guard,incarnation,sizeof(incarnation)))goto deny;
    if(with_guard && (!ohc_private_connected_stream(guard.observer) ||
                      !ohc_private_connected_stream(guard.lease)))goto deny;
    ohc_start_role_issuer *issuer=malloc(sizeof(*issuer));
    if(!issuer)goto deny;
    *issuer=(ohc_start_role_issuer){.authority=authority,.pin=*pin,.recovery_directory=directory,
        .references=1,.owner=no_owner,.foreground=no_foreground,.guard=guard};
    issuer->owner.lease=lease.fd;
    if(!ohc_start_role_issuer_refresh(issuer) || !prepare(&issuer->owner.lease,8,true) ||
       !control_or_media_pair(&issuer->owner.control,&issuer->foreground.control) ||
       !control_or_media_pair(&issuer->owner.media,&issuer->foreground.media) ||
       (with_guard && (!prepare(&issuer->guard.observer,OHC_GUARD_PINS_FD+1,true) ||
                       !prepare(&issuer->guard.lease,OHC_GUARD_PINS_FD+1,true) || !seal_pins(&issuer->guard))) ||
       !ohc_start_role_issuer_refresh(issuer)) {
        ohc_start_role_issuer_destroy(issuer);
        return NULL;
    }
    return issuer;
deny:
    if(guard.lease==lease.fd)guard.lease=-1;
    ohc_start_guard_roles_close(&guard);
    ohc_lease_close(&lease);
    return NULL;
}
ohc_start_role_issuer *ohc_start_role_issuer_create(ohc_native_authority *authority,
    const ohc_start_role_pin *pin,ohc_lease_channel *original) {
    return create(authority,pin,original,no_guard,false);
}
ohc_start_role_issuer *ohc_start_role_issuer_create_with_guard(ohc_native_authority *authority,
    const ohc_start_role_pin *pin,ohc_lease_channel *original,int guard_lease,int observer) {
    return create(authority,pin,original,
        (ohc_start_guard_roles){.lease=guard_lease,.observer=observer,.pins_fd=-1},true);
}
ohc_start_role_issuer *ohc_start_role_issuer_import_owner(ohc_native_authority *authority,
    const ohc_start_role_pin *pin,ohc_start_owner_roles *transfer) {
    if(!transfer)return NULL;
    ohc_start_owner_roles owner=*transfer;
    *transfer=no_owner;
    if(owner.media==owner.control)owner.media=-1;
    if(owner.lease==owner.control || owner.lease==owner.media)owner.lease=-1;
    ohc_start_role_issuer *issuer=NULL;
    int directory=-1;
    uint8_t guard[16]={0};
    if(!authority || !pin || !ohc_private_connected_stream(owner.control) ||
       !ohc_private_connected_stream(owner.media) || !ohc_private_connected_stream(owner.lease))goto deny;
    ohc_guard_provision_pins pins={.version=OHC_GUARD_PROVISION_VERSION,.size=sizeof(pins),
        .attempt=pin->attempt,.binding=pin->binding};
    memcpy(pins.guard_incarnation,pin->guard,sizeof(pin->guard));
    if(!ohc_guard_provision_pins_valid(&pins,ohc_lease_now()) ||
       !ohc_native_authority_recovery(authority,&directory,guard) || directory<0 ||
       memcmp(guard,pin->guard,sizeof(guard)))goto deny;
    issuer=malloc(sizeof(*issuer));
    if(!issuer)goto deny;
    *issuer=(ohc_start_role_issuer){.authority=authority,.pin=*pin,.recovery_directory=directory,
        .references=1,.owner=owner,.foreground=no_foreground,.guard=no_guard};
    if(!ohc_start_role_issuer_refresh(issuer) || !prepare(&issuer->owner.control,8,true) ||
       !prepare(&issuer->owner.media,8,true) || !prepare(&issuer->owner.lease,8,true) ||
       !ohc_start_role_issuer_refresh(issuer)) {
        ohc_start_role_issuer_destroy(issuer);
        return NULL;
    }
    return issuer;
deny:
    close_owned(&owner.control);close_owned(&owner.media);close_owned(&owner.lease);
    return NULL;
}
bool ohc_start_role_issuer_pinned(const ohc_start_role_issuer *issuer,
    const ohc_native_authority *authority,const ohc_start_role_pin *pin) {
    return issuer && !issuer->revoked && authority==issuer->authority && pin &&
        pin->attempt==issuer->pin.attempt && !memcmp(pin->guard,issuer->pin.guard,sizeof(pin->guard)) &&
        ohc_native_bindings_equal(&pin->binding,&issuer->pin.binding);
}
static bool same_attempt(ohc_start_role_issuer *issuer,ohc_native_authority *authority,
    const ohc_start_role_pin *pin) {
    if(!ohc_start_role_issuer_refresh(issuer) || !ohc_start_role_issuer_pinned(issuer,authority,pin))return false;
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
ohc_start_guard_roles ohc_start_role_take_guard(ohc_start_role_issuer *issuer,
    ohc_native_authority *authority,const ohc_start_role_pin *pin) {
    if(!same_attempt(issuer,authority,pin) || issuer->guard.pins_fd<0)return no_guard;
    ohc_start_guard_roles roles=issuer->guard;
    issuer->guard=no_guard;
    return roles;
}
