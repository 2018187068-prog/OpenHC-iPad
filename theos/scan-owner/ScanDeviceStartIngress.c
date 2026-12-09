#define _DARWIN_C_SOURCE 1
#include "ScanStartDevicePlatform.h"
#include "ScanStartReceiverKeychain.h"
#include "../mach-receipt-candidate/StartIngressMach.h"
#include "../mach-receipt-candidate/Rendezvous.h"
#include "ScanLeaseChannel.h"
#include "ScanRecoveryJournal.h"
#include "ScanStartObserver.h"
#include "ScanStartDiagnostic.h"
#include <fcntl.h>
#include <errno.h>
#include <stdint.h>
#include <syslog.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>

#define DEVICE_RECOVERY_DATABASE "/var/jb/var/db"
#define START_WAIT_NS UINT64_C(1200000000)
#define START_BASELINE_MS INT64_C(1500)
#define WORK_NS UINT64_C(180000000000)
#define NS_PER_MS UINT64_C(1000000)
#define NS_PER_S UINT64_C(1000000000)
struct ohc_device_start_ingress {
    ohc_start_trust_policy policy;
    ohc_start_observer observer;
    ohc_start_request request;
    audit_token_t caller;
    ohc_start_device_platform *platform;
    ohc_guard_provision_pins draft,sealed;
    uint64_t deadline_ns;
    uint32_t width,height;
    mach_port_t cancel;
    int recovery_root,recovery_lock,recovery_directory,legacy_lock;
    int arm_history[2],post_history[3];
    ohc_native_presence arm_baseline;
    bool arm_retry,post_release;
    bool bind_attempted,bound,guard_offer_attempted,offer_attempted,offered,cancelled;
};
static uint64_t read_ns(void) {
    struct timespec t;
    if(clock_gettime(CLOCK_MONOTONIC,&t) || t.tv_sec<0 || (uint64_t)t.tv_sec>=UINT64_MAX/NS_PER_S)return 0;
    return (uint64_t)t.tv_sec*NS_PER_S+(uint64_t)t.tv_nsec;
}
static bool not_empty(const uint8_t *bytes,size_t size) {
    uint8_t v=0;for(size_t i=0;i<size;i++)v|=bytes[i];return v!=0;
}
static uint64_t random_positive(void) {
    uint64_t n;arc4random_buf(&n,sizeof(n));return n&INT64_MAX;
}
static void drop_receive(mach_port_t port) {
    if(MACH_PORT_VALID(port))(void)mach_port_mod_refs(mach_task_self(),port,MACH_PORT_RIGHT_RECEIVE,-1);
}
static bool make_send(mach_port_t receive,mach_port_t *out) {
    mach_msg_type_name_t kind=0;
    return MACH_PORT_VALID(receive) &&
        !mach_port_extract_right(mach_task_self(),receive,MACH_MSG_TYPE_MAKE_SEND,out,&kind) &&
        kind==MACH_MSG_TYPE_PORT_SEND && MACH_PORT_VALID(*out);
}
void ohc_device_start_ingress_close(ohc_device_start_ingress *s,bool guard_reaped) {
    if(!s)return;
    ohc_start_request_close(&s->request);drop_receive(s->cancel);
    if(s->platform)ohc_start_device_platform_close(s->platform);
    bool clear_stack=!s->arm_retry && !s->post_release && !s->guard_offer_attempted;
    if(!s->arm_retry && !s->post_release && !clear_stack && guard_reaped && s->recovery_directory>=0) {
        ohc_recovery_record record;
        struct stat entry;
        const bool no_journal=fstatat(s->recovery_directory,"recovery.journal",&entry,AT_SYMLINK_NOFOLLOW)<0 && errno==ENOENT;
        clear_stack=no_journal || (ohc_recovery_journal_read_bound(s->recovery_directory,&s->sealed.binding,
            s->sealed.guard_incarnation,&record) && record.state==OHC_N_RESTORED);
    }
    const bool stack_disposed=ohc_start_observer_close(&s->observer,clear_stack);
    if(s->recovery_directory>=0) {
        /* The Start slot is the last application-owned reservation to go.
         * Keep it on uncertain Observer cleanup, even before any journal. */
        if(clear_stack && stack_disposed)
            (void)ohc_recovery_start_discard_checked(s->recovery_root,s->recovery_lock,s->recovery_directory,s->legacy_lock);
        close(s->recovery_directory);
    }
    ohc_recovery_arm_retry_unlock(s->arm_history);
    ohc_recovery_post_release_unlock(s->post_history);
    if(s->legacy_lock>=0)close(s->legacy_lock);
    if(s->recovery_lock>=0)close(s->recovery_lock);
    if(s->recovery_root>=0)close(s->recovery_root);
    free(s);
}
ohc_device_start_ingress *ohc_device_start_ingress_take(const ohc_start_trust_policy *policy,
    ohc_guard_provision_pins *draft,uint32_t caller_trailer[8],uint64_t *original_ns,
    ohc_native_presence *bluetooth_baseline) {
    if(bluetooth_baseline)*bluetooth_baseline=OHC_N_UNKNOWN;
    if(!policy || !draft || !caller_trailer || !original_ns || !bluetooth_baseline)return NULL;
    *draft=(ohc_guard_provision_pins){0};memset(caller_trailer,0,8*sizeof(*caller_trailer));*original_ns=0;
    ohc_private_stack_peer_identity self={0};
    if(!policy->epoch || !ohc_start_trust_policy_has_receiver_config(policy) ||
       !ohc_private_stack_identity_self(&self) ||
       memcmp(policy->hash[OHC_START_LAUNCHER],self.code_hash,sizeof(self.code_hash))) {
        ohc_start_diagnostic("ingress","launcher_policy_or_identity",0);return NULL;
    }
    const uint64_t begin=read_ns();
    if(!begin || begin>UINT64_MAX-WORK_NS-START_WAIT_NS) {
        ohc_start_diagnostic("ingress","clock",0);return NULL;
    }
    mach_port_t service=MACH_PORT_NULL;
    const kern_return_t check_in=bootstrap_check_in(bootstrap_port,OHC_START_SERVICE,&service);
    if(check_in!=KERN_SUCCESS) {
        ohc_start_diagnostic("ingress","check_in",check_in);return NULL;
    }
    ohc_start_request request={0};
    ohc_start_mach_diagnostic diagnostic={0};
    const struct timespec turn={.tv_nsec=10000000};
    uint64_t now;
    while((now=read_ns())>=begin && now-begin<START_WAIT_NS) {
        if(ohc_start_mach_take_checked(service,policy,&request,&diagnostic))break;
        (void)nanosleep(&turn,NULL);
    }
    /* Transaction launcher handles only one original request. A new endpoint
     * is not a retry or renewal for a half-open transaction. */
    drop_receive(service);
    if(!MACH_PORT_VALID(request.reply)) {
        ohc_start_diagnostic("mach_ingress",diagnostic.reason?diagnostic.reason:"no_request",diagnostic.status);
        return NULL;
    }
    ohc_device_start_ingress *s=calloc(1,sizeof(*s));
    if(!s) {ohc_start_request_close(&request);return NULL;}
    s->recovery_root=s->recovery_lock=s->recovery_directory=s->legacy_lock=-1;
    s->arm_history[0]=s->arm_history[1]=-1;
    s->post_history[0]=s->post_history[1]=s->post_history[2]=-1;
    s->request=request;s->policy=*policy;s->caller=request.ui;
    if(now<begin || now-begin>=START_WAIT_NS)goto fail;
    s->deadline_ns=now+WORK_NS;
    /* Acquire exclusive recovery custody before sampling the device. */
    if(geteuid()!=0)goto fail;
    const int database=open(DEVICE_RECOVERY_DATABASE,O_RDONLY|O_DIRECTORY|O_NOFOLLOW|O_CLOEXEC);
    if(database>=0) {
        s->recovery_root=ohc_recovery_open_start_root(database);
        close(database);
    }
    if(s->recovery_root<0) {
        syslog(LOG_ERR,"OPENHC_START_RECOVERY_ROOT_DENIED");
        ohc_start_diagnostic("ingress","recovery_root",0);
        goto fail;
    }
    s->recovery_lock=ohc_recovery_start_lock(s->recovery_root);
    if(s->recovery_lock<0) {
        syslog(LOG_ERR,"OPENHC_START_RECOVERY_LOCK_DENIED");
        ohc_start_diagnostic("ingress","recovery_lock",0);
        goto fail;
    }
    if (!ohc_start_receiver_keychain_matches(policy)) {
        syslog(LOG_ERR,"OPENHC_START_RECEIVER_KEYCHAIN_DENIED");
        ohc_start_diagnostic("ingress","receiver_keychain",0);
        (void)ohc_start_mach_refuse(&s->request,policy,OHC_START_ERROR_CONFIGURATION_REJECTED);
        goto fail;
    }
    /* Bind the foreground dimensions and commitments to the signed receiver
     * deployment. The platform still independently checks live custody. */
    if (!policy->video_width || !policy->video_height) {
        syslog(LOG_ERR,"OPENHC_START_SIGNED_PRESENTATION_MISSING");
        ohc_start_diagnostic("ingress","signed_presentation",0);
        goto fail;
    }
    ohc_start_device_profile profile={0};
    s->platform=ohc_start_device_platform_pin(policy,&s->caller,&profile);
    if(!s->platform || !profile.width || !profile.height || profile.width>4096 || profile.height>4096 ||
       !not_empty(profile.peer,sizeof(profile.peer)) || !not_empty(profile.profile,sizeof(profile.profile))) {
        syslog(LOG_ERR,"OPENHC_START_DEVICE_PROFILE_DENIED");
        ohc_start_diagnostic("ingress","device_profile",0);
        goto fail;
    }
    /* Observe the actual service baseline under Start custody. Guard must
     * independently sample again before applying any service effect. */
    const int64_t end=(int64_t)(s->deadline_ns/NS_PER_MS);
    const int64_t baseline_start=ohc_lease_now();
    if(baseline_start<0 || baseline_start>=end)goto fail;
    const int64_t baseline_end=end-baseline_start>START_BASELINE_MS?
        baseline_start+START_BASELINE_MS:end;
    const ohc_native_presence baseline=ohc_start_observer_baseline(policy,baseline_end,&s->observer);
    if(baseline!=OHC_N_PRESENT && baseline!=OHC_N_ABSENT) {
        syslog(LOG_ERR,"OPENHC_START_BLUETOOTH_BASELINE_UNKNOWN");
        ohc_start_diagnostic("ingress","baseline_unknown",0);
        goto fail;
    }
    s->width=profile.width;s->height=profile.height;
    const uint64_t attempt=random_positive(),generation=random_positive(),connection=random_positive();
    s->draft=(ohc_guard_provision_pins){.version=OHC_GUARD_PROVISION_VERSION,.size=sizeof(s->draft),.attempt=attempt,
        .binding={.launch={.generation=generation,.policy_epoch=policy->epoch,.connection=connection,.deadline=end},
        .video={.generation=generation,.deadline=end}}};
    arc4random_buf(s->draft.guard_incarnation,sizeof(s->draft.guard_incarnation));
    arc4random_buf(s->draft.binding.launch.instance,sizeof(s->draft.binding.launch.instance));
    if(!attempt || !generation || !connection || !ohc_guard_incarnation_valid(s->draft.guard_incarnation) ||
       !not_empty(s->draft.binding.launch.instance,sizeof(s->draft.binding.launch.instance)))goto fail;
    memcpy(s->draft.binding.video.instance,s->draft.binding.launch.instance,sizeof(s->draft.binding.video.instance));
    memcpy(s->draft.binding.video.peer,profile.peer,sizeof(profile.peer));
    memcpy(s->draft.binding.video.profile,profile.profile,sizeof(profile.profile));
    const uint64_t checked=read_ns();
    if(checked<now || checked>=s->deadline_ns)goto fail;
    /* Refuse outstanding recovery before spawning a Guard. The lock and
     * fresh idle pin already exist. Retry lanes retain any created slot. */
    s->post_release=ohc_recovery_post_release_selected(s->recovery_root);
    s->arm_retry=!s->post_release && ohc_recovery_arm_retry_selected(s->recovery_root);
    if(s->post_release) {
        if(!ohc_device_stack_post_release_ready())goto fail;
        s->recovery_directory=ohc_recovery_post_release_reserve(s->recovery_root,s->recovery_lock,
            s->post_history,baseline,ohc_start_trust_post_release_verify,policy);
    } else if(s->arm_retry) {
        s->arm_baseline=baseline;
        s->recovery_directory=ohc_recovery_arm_retry_reserve(s->recovery_root,s->recovery_lock,
            s->arm_history,baseline,ohc_start_trust_arm_retry_verify,policy);
    } else s->recovery_directory=ohc_recovery_start_reserve_checked(s->recovery_root,s->recovery_lock,
        &s->legacy_lock,ohc_start_trust_maintenance_verify,policy);
    const uint64_t reserved_at=read_ns();
    if(s->recovery_directory<0 || reserved_at<checked || reserved_at>=s->deadline_ns) {
        syslog(LOG_ERR,"OPENHC_START_RECOVERY_RESERVATION_DENIED");
        ohc_start_diagnostic("ingress","reservation_denied",0);
        goto fail;
    }
    *draft=s->draft;memcpy(caller_trailer,s->caller.val,sizeof(s->caller.val));*original_ns=s->deadline_ns;
    *bluetooth_baseline=baseline;
    return s;
fail:
    ohc_device_start_ingress_close(s,false);return NULL;
}
ohc_native_authority *ohc_device_start_ingress_finalize(ohc_device_start_ingress *s,
    const ohc_guard_provision_pins *sealed,const ohc_private_stack_peer_identity *guard,
    ohc_private_stack_peer_identity *observer) {
    if(observer)*observer=(ohc_private_stack_peer_identity){0};
    if(!s || s->bind_attempted || !observer)return NULL;
    s->bind_attempted=true;
    ohc_private_stack_peer_identity live_ui={0},live_guard={0};
    const uint64_t now=read_ns();
    if(!now || now>=s->deadline_ns || !sealed || !guard || sealed->attempt!=s->draft.attempt ||
       memcmp(sealed->guard_incarnation,s->draft.guard_incarnation,sizeof(s->draft.guard_incarnation)) ||
       !ohc_guard_provision_pins_valid(sealed,(int64_t)(now/NS_PER_MS)) ||
       !ohc_private_stack_identity_from_token(s->caller.val,&live_ui) ||
       memcmp(live_ui.code_hash,s->policy.hash[OHC_START_UI],sizeof(live_ui.code_hash)) ||
       !ohc_private_stack_identity_from_token(guard->token,&live_guard) ||
       !ohc_private_stack_peer_identity_equal(guard,&live_guard) ||
       memcmp(live_guard.code_hash,s->policy.hash[OHC_START_GUARD],sizeof(live_guard.code_hash)))return NULL;
    ohc_native_binding expected=s->draft.binding;
    memcpy(expected.launch.caller_token,s->caller.val,sizeof(s->caller.val));
    memcpy(expected.launch.guard_token,guard->token,sizeof(guard->token));
    if(!ohc_native_bindings_equal(&sealed->binding,&expected))return NULL;
    const ohc_device_stack_namespace space=s->post_release?OHC_STACK_POST_RELEASE:
        s->arm_retry?OHC_STACK_ARM_RETRY:
        s->legacy_lock>=0?OHC_STACK_MAINTENANCE:OHC_STACK_NORMAL;
    if(s->recovery_directory<0 || !ohc_start_observer_bind_guard(&s->observer,sealed,s->recovery_directory,space))return NULL;
    ohc_private_stack_peer_identity issued_observer=s->observer.identity,live_observer={0};
    ohc_native_authority *a=ohc_start_device_platform_bind(s->platform,sealed,guard,s->deadline_ns,
        s->recovery_directory,s->observer.control,&issued_observer);
    struct stat reserved,issued;
    int directory=-1;
    uint8_t incarnation[16];
    if(!a || !ohc_private_stack_peer_identity_equal(&issued_observer,&s->observer.identity) ||
       memcmp(issued_observer.code_hash,s->policy.hash[OHC_START_OBSERVER],sizeof(issued_observer.code_hash)) ||
       !ohc_private_stack_identity_from_token(issued_observer.token,&live_observer) ||
       !ohc_private_stack_peer_identity_equal(&issued_observer,&live_observer) ||
       !ohc_native_authority_recovery(a,&directory,incarnation) ||
       memcmp(incarnation,sealed->guard_incarnation,sizeof(incarnation)) ||
       fstat(s->recovery_directory,&reserved) || fstat(directory,&issued) ||
       !S_ISDIR(issued.st_mode) || reserved.st_dev!=issued.st_dev || reserved.st_ino!=issued.st_ino)return NULL;
    /* Only the original Guard may use the Launcher end after the offer.
     * The issuer holds the one not-yet-delivered copy. */
    close(s->observer.control);
    s->observer.control=-1;
    *observer=issued_observer;
    s->sealed=*sealed;s->bound=true;
    return a;
}
int ohc_device_start_ingress_begin_guard_offer(ohc_device_start_ingress *s,ohc_private_stack_session_pin *session) {
    if(!s || !s->bound || s->guard_offer_attempted ||
       !ohc_private_stack_session_export(&s->observer.private_session,session))return -1;
    if(!ohc_start_request_can_reply(&s->request)) {
        syslog(LOG_NOTICE,"OPENHC_START_APP_REPLY_ABANDONED");
        return -1;
    }
    const int directory=fcntl(s->recovery_directory,F_DUPFD_CLOEXEC,OHC_GUARD_PINS_FD+1);
    if(directory<0)return -1;
    if(s->post_release && (!ohc_device_stack_old_sessions_quiet() ||
       !ohc_recovery_post_release_begin_offer(s->recovery_root,s->recovery_lock,s->recovery_directory,
        s->post_history,OHC_N_PRESENT,ohc_start_trust_post_release_verify,&s->policy))) {
        close(directory);return -1;
    }
    if(s->arm_retry && !ohc_recovery_arm_retry_begin_offer(s->recovery_root,s->recovery_lock,
        s->recovery_directory,s->arm_history,s->arm_baseline,ohc_start_trust_arm_retry_verify,&s->policy)) {
        close(directory);return -1;
    }
    if(s->legacy_lock>=0 && !ohc_recovery_maintenance_begin_offer(s->recovery_root,s->recovery_lock,
        s->recovery_directory,s->legacy_lock,ohc_start_trust_maintenance_verify,&s->policy)) {
        close(directory);return -1;
    }
    s->guard_offer_attempted=true;
    return directory;
}
bool ohc_device_start_ingress_offer(ohc_device_start_ingress *s,mach_port_t grant_receive) {
    if(!s || !s->guard_offer_attempted || s->offer_attempted)return false;
    s->offer_attempted=true;
    if(grant_receive==s->request.reply || mach_port_allocate(mach_task_self(),MACH_PORT_RIGHT_RECEIVE,&s->cancel))return false;
    ohc_start_offer o={.attempt=s->sealed.attempt,.deadline_ns=s->deadline_ns,.video=s->sealed.binding.video,
        .width=s->width,.height=s->height};
    memcpy(o.guard,s->sealed.guard_incarnation,sizeof(o.guard));
    s->offered=make_send(grant_receive,&o.grant) && make_send(s->cancel,&o.cancel) &&
        ohc_start_mach_reply(&s->request,&s->policy,&o);
    ohc_start_offer_close(&o);
    return s->offered;
}
bool ohc_device_start_ingress_refuse(ohc_device_start_ingress *s,ohc_start_error error) {
    if(!s || !s->guard_offer_attempted || s->offer_attempted)return false;
    s->offer_attempted=true;
    return ohc_start_mach_refuse(&s->request,&s->policy,error);
}
bool ohc_device_start_ingress_cancelled(ohc_device_start_ingress *s) {
    if(!s || !s->offered)return true;
    if(s->cancelled)return true;
    const uint64_t now=read_ns();
    if(!now || now>=s->deadline_ns ||
       ohc_start_mach_cancelled(s->cancel,&s->policy,&s->caller,s->sealed.attempt,s->deadline_ns)) {
        s->cancelled=true;
    } else if(!ohc_start_app_live(&s->caller,&s->policy)) {
        /* Launcher teardown closes the publisher peer. Guard owns recovery. */
        syslog(LOG_NOTICE,"OPENHC_START_APP_IDENTITY_LOST");
        s->cancelled=true;
    }
    return s->cancelled;
}
