#define _DARWIN_C_SOURCE 1
#include "ScanPrivateStackDaemonAdmission.h"
#ifdef OHC_START_BTDAEMON_POLICY
#include "../mach-receipt-candidate/StartTrustPolicy.h"
#include "ScanDevicePrivateStackRoot.h"
#include "ScanPrivateStackIssuer.h"
#include "ScanPrivateStackGuardChannel.h"
#include <fcntl.h>
#include <stdio.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

#define OHC_DAEMON_ISSUER_FD 4
#define OHC_DAEMON_OWNER_CHANNEL_FD 5

static ohc_stack_issuer_offer issued;
static ohc_private_stack_owner_channel owner_reader;
static uint8_t owner_hash[OHC_START_CDHASH_SIZE];
static int64_t start_end;
static bool listen_pending;

static bool session_matches(const char *session,const ohc_private_stack_session_pin *pin) {
    char expected[OHC_PRIVATE_STACK_SESSION_PATH_MAX];
    struct stat directory;
    if(!session || pin->name[28] || memcmp(pin->name,"ohc-",4))return false;
    for(size_t i=4;i<28;i++)
        if(!strchr("0123456789abcdef",pin->name[i]) || !pin->name[i])return false;
    const int size=snprintf(expected,sizeof(expected),OHC_DEVICE_STACK_ROOT "/%s",pin->name);
    return size>0 && (size_t)size<sizeof(expected) && !strcmp(session,expected) &&
        !lstat(session,&directory) && S_ISDIR(directory.st_mode) && directory.st_uid==0 &&
        (directory.st_mode&07777)==0700 && (uint64_t)directory.st_dev==pin->device &&
        (uint64_t)directory.st_ino==pin->inode;
}
static bool same_offer(const ohc_stack_issuer_offer *guard,const ohc_stack_issuer_offer *issuer) {
    const ohc_private_stack_role_pins *g=&guard->roles,*i=&issuer->roles;
    /* Both binding structs are contiguous fixed-width fields in this local
     * ABI. Do not compare padding in the containing offer or session pin. */
    _Static_assert(sizeof(ohc_native_binding)==208,"stack binding layout");
    return !memcmp(guard->tag,OHC_STACK_ISSUER_TAG,sizeof(guard->tag)) && !memcmp(issuer->tag,guard->tag,sizeof(guard->tag)) &&
        guard->session.device==issuer->session.device && guard->session.inode==issuer->session.inode &&
        !memcmp(guard->session.name,issuer->session.name,sizeof(guard->session.name)) &&
        g->transaction.attempt==i->transaction.attempt && !memcmp(g->transaction.guard,i->transaction.guard,16) &&
        !memcmp(&g->transaction.binding,&i->transaction.binding,sizeof(ohc_native_binding)) &&
        ohc_private_stack_peer_identity_equal(&g->issuer,&i->issuer) &&
        ohc_private_stack_peer_identity_equal(&g->guard,&i->guard) &&
        ohc_private_stack_peer_identity_equal(&g->daemon,&i->daemon) &&
        ohc_private_stack_peer_identity_equal(&g->observer,&i->observer) &&
        g->recovery_not_after==i->recovery_not_after &&
        !memcmp(&g->owner,&(ohc_private_stack_peer_identity){0},sizeof(g->owner)) &&
        !memcmp(&i->owner,&(ohc_private_stack_peer_identity){0},sizeof(i->owner));
}
static bool original_recovery(void *context,const ohc_private_stack_role_pins *pins,int64_t now) {
    const ohc_private_stack_daemon_admission *admission=context;
    return pins==&admission->roles.pins && now>=0 && now<issued.roles.recovery_not_after &&
        ohc_private_stack_peer_identity_matches(admission->guard,&issued.roles.guard) &&
        ohc_private_stack_guard_channel_live(admission->guard);
}
static bool original_work(void *context,const ohc_private_stack_role_pins *pins,int64_t now) {
    return original_recovery(context,pins,now) && now<issued.roles.transaction.binding.launch.deadline &&
        ohc_private_stack_peer_identity_matches(OHC_DAEMON_ISSUER_FD,&issued.roles.issuer) &&
        ohc_private_stack_guard_channel_live(OHC_DAEMON_ISSUER_FD);
}
static bool authenticate_offer(int guard,const char *session,int64_t end) {
    const int issuer=OHC_DAEMON_ISSUER_FD;
    const char request=OHC_STACK_ISSUER_REQUEST;
    ohc_start_trust_policy policy;
    ohc_private_stack_peer_identity self={0},parent={0},observer={0};
    ohc_stack_issuer_offer expected={0};
    if(!ohc_start_trust_policy_load(&policy) || !policy.has_media_parameters ||
       !ohc_start_trust_policy_has_receiver_config(&policy) ||
       !ohc_private_stack_identity_self(&self) || self.token[1]!=0 ||
       memcmp(self.code_hash,policy.hash[OHC_START_BTDAEMON],sizeof(self.code_hash)) ||
       !ohc_private_stack_peer_identity_read(guard,&parent) || parent.token[1]!=0 ||
       parent.token[5]!=(uint32_t)getppid() || memcmp(parent.code_hash,policy.hash[OHC_START_GUARD],sizeof(parent.code_hash)) ||
       !ohc_stack_issuer_read(guard,&expected,sizeof(expected),end) ||
       !ohc_private_stack_peer_identity_equal(&parent,&expected.roles.guard) ||
       !ohc_private_stack_peer_identity_equal(&self,&expected.roles.daemon) ||
       expected.roles.issuer.token[1]!=0 || expected.roles.observer.token[1]!=0 ||
       memcmp(expected.roles.issuer.code_hash,policy.hash[OHC_START_LAUNCHER],sizeof(self.code_hash)) ||
       memcmp(expected.roles.observer.code_hash,policy.hash[OHC_START_OBSERVER],sizeof(self.code_hash)) ||
       !ohc_private_stack_identity_from_token(expected.roles.observer.token,&observer) ||
       !ohc_private_stack_peer_identity_equal(&expected.roles.observer,&observer) ||
       expected.roles.transaction.binding.launch.policy_epoch!=policy.epoch ||
       !session_matches(session,&expected.session) || fcntl(issuer,F_SETFD,FD_CLOEXEC) ||
       !ohc_stack_issuer_write(issuer,&request,1,end) || !ohc_stack_issuer_read(issuer,&issued,sizeof(issued),end) ||
       !same_offer(&expected,&issued) || !ohc_private_stack_peer_identity_matches(issuer,&expected.roles.issuer) ||
       !ohc_private_stack_peer_identity_matches(guard,&parent))return false;
    memcpy(owner_hash,policy.hash[OHC_START_OWNER],sizeof(owner_hash));
    return true;
}
static bool owner_request(int fd,uint16_t type,uint16_t channel,const uint8_t *payload,uint16_t length,void *context) {
    (void)fd;(void)context;
    return ohc_private_stack_scan_owner_request(type,channel,payload,length);
}
static bool adopt_owner_channel(int64_t end) {
    const int fd=OHC_DAEMON_OWNER_CHANNEL_FD;
    const char ready=OHC_STACK_OWNER_CHANNEL_READY;
    return ohc_stack_issuer_marker(fd,OHC_STACK_OWNER_CHANNEL_TURN,end) &&
        ohc_private_stack_owner_channel_adopt_guard(&owner_reader,fd,&issued.roles,owner_hash,false) &&
        ohc_stack_issuer_write(fd,&ready,1,end);
}
#endif
bool ohc_private_stack_daemon_provision_session(ohc_private_stack_daemon_admission *admission,int guard,const char *session) {
#ifdef OHC_START_BTDAEMON_POLICY
    const int64_t now=ohc_private_stack_peer_now();
    const char accepted=OHC_STACK_ADMITTED;
    if(admission && !admission->attempted && guard==3 && now>=0 && now<=INT64_MAX-2000 &&
       authenticate_offer(guard,session,now+2000)) {
        const int64_t deadline=issued.roles.transaction.binding.launch.deadline;
        start_end=deadline<now+2000?deadline:now+2000;
        const ohc_private_stack_role_source source={.live=original_work,.recovery_live=original_recovery,
            .owner_request=owner_request,.context=admission};
        if(adopt_owner_channel(start_end) &&
           ohc_private_stack_daemon_admission_begin_with_owner_channel(admission,guard,&issued.roles,source,&owner_reader) &&
           original_work(admission,&admission->roles.pins,ohc_private_stack_peer_now()) &&
           ohc_stack_issuer_write(guard,&accepted,1,start_end) && ohc_stack_issuer_marker(guard,OHC_STACK_ACTIVATE,start_end) &&
           original_work(admission,&admission->roles.pins,ohc_private_stack_peer_now())) {
            listen_pending=true;
            return true;
        }
    }
    ohc_private_stack_owner_channel_close(&owner_reader);
#else
    (void)guard;(void)session;
#endif
    ohc_private_stack_daemon_admission_revoke(admission);
    return false;
}
bool ohc_private_stack_daemon_listening(ohc_private_stack_daemon_admission *admission) {
#ifdef OHC_START_BTDAEMON_POLICY
    if(!listen_pending || !admission)return false;
    listen_pending=false;
    const char marker=OHC_STACK_LISTENING;
    return original_work(admission,&admission->roles.pins,ohc_private_stack_peer_now()) &&
        ohc_stack_issuer_write(admission->guard,&marker,1,start_end);
#else
    (void)admission;return false;
#endif
}
bool ohc_private_stack_daemon_provision(ohc_private_stack_daemon_admission *admission,int guard) {
    (void)guard;
    ohc_private_stack_daemon_admission_revoke(admission);
    return false;
}
