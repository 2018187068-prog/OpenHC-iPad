#if defined(__linux__) && !defined(_POSIX_C_SOURCE)
#define _POSIX_C_SOURCE 200809L
#endif
#ifdef OPENHC_MACH_ISSUER_DIAGNOSTIC
#include "IssuerDiagnostic.h"
int main(void) { return ohc_issuer_child_main(OHC_ISSUER_GUARD_ENTRY); }
#else
#include "ScanNativeGuardProvision.h"
#include <stdio.h>
#if defined(__APPLE__) || defined(OHC_GUARD_SPAWN_TEST)
#include "ScanLeaseChannel.h"
#ifdef OHC_GUARD_DIRECT_OWNER
#include "ScanStartRoleIssuer.h"
#endif
#include "ScanNativeLease.h"
#include "ScanOwnerConfigurationGate.h"
#ifdef OHC_START_RECEIVER_KEYCHAIN_IMPORT
#include "ScanStartReceiverKeychain.h"
#endif
#include "ScanRecoveryJournal.h"
#include "ScanPrivateDescriptors.h"
#include "ScanRecoveryObserverChannel.h"
#ifdef OHC_GUARD_EXEC_CUSTODY
#include "ScanStartObserver.h"
#endif
#ifdef OHC_GUARD_ON_DEMAND_CANDIDATE
#include "ScanOnDemandGuard.h"
#include "ScanStartDiagnostic.h"
#ifdef OHC_GUARD_PRIVATE_OWNER_RELEASE
#include "ScanOwnerExecRelease.h"
#endif
#endif
#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <signal.h>
#include <string.h>
#include <time.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <unistd.h>
#ifdef OHC_GUARD_EXEC_CUSTODY
#if !defined(OHC_GUARD_DIRECT_OWNER) || !defined(OHC_GUARD_ON_DEMAND_CANDIDATE) || !defined(OHC_GUARD_FOREGROUND_HANDOFF)
#error Exec custody is for the private on-demand Guard with foreground handoff only.
#endif
#include "ScanGuardExecCustody.h"
#include <syslog.h>
#endif
#if defined(OHC_GUARD_ON_DEMAND_CANDIDATE) && defined(OHC_GUARD_FOREGROUND_FIXTURE)
#error the on-demand Guard may not use the existing foreground fixture
#endif
#if defined(OHC_GUARD_FOREGROUND_FIXTURE) || defined(OHC_GUARD_FOREGROUND_HANDOFF)
#include "ScanGuardForegroundHandoff.h"
#endif
#ifdef OHC_GUARD_FOREGROUND_FIXTURE
/* This symbol exists only in the separately linked inert fixture. */
int ohc_guard_fixture_foreground(ohc_native_authority *,ohc_guard_foreground_pin *);
#endif
#if defined(OHC_GUARD_FOREGROUND_FIXTURE) || defined(OHC_GUARD_FOREGROUND_HANDOFF)
static bool foreground_peer_live(int fd) {
    uint8_t unexpected;
    return recv(fd,&unexpected,1,MSG_DONTWAIT|MSG_PEEK)<0 && (errno==EAGAIN || errno==EWOULDBLOCK);
}
static void close_foreground(int *fd) {
    if(*fd>=0) {(void)close(*fd);*fd=-1;}
}
#endif

#ifdef OHC_GUARD_EXEC_CUSTODY
#define OHC_GUARD_STACK_ISSUER_FD (OHC_GUARD_FOREGROUND_FD+1)
#define OHC_GUARD_RECOVERY_DIRECTORY_FD (OHC_GUARD_STACK_ISSUER_FD+1)
static bool install_custody(ohc_guard_exec_custody *custody) {
    const int slots[OHC_EXEC_ROLE_COUNT]={OHC_GUARD_OWNER_CONTROL_FD,OHC_GUARD_OWNER_MEDIA_FD,
        OHC_GUARD_OWNER_LEASE_FD,OHC_GUARD_OBSERVER_FD,OHC_GUARD_LEASE_FD,OHC_GUARD_FOREGROUND_FD,
        OHC_GUARD_STACK_ISSUER_FD,OHC_GUARD_RECOVERY_DIRECTORY_FD};
    ohc_guard_exec_roles staged=OHC_GUARD_EXEC_ROLES_EMPTY;
    for(size_t i=0;i<OHC_EXEC_ROLE_COUNT;i++) {
        staged.fd[i]=fcntl(custody->roles.fd[i],F_DUPFD_CLOEXEC,OHC_GUARD_RECOVERY_DIRECTORY_FD+1);
        if(staged.fd[i]<0)goto denied;
    }
    ohc_guard_exec_roles_close(&custody->roles);
    for(size_t i=0;i<OHC_EXEC_ROLE_COUNT;i++) {
        if(dup2(staged.fd[i],slots[i])!=slots[i])goto denied;
        custody->roles.fd[i]=slots[i];
        if(fcntl(slots[i],F_SETFD,FD_CLOEXEC)<0)goto denied;
    }
    ohc_guard_exec_roles_close(&staged);
    return true;
denied:
    ohc_guard_exec_roles_close(&staged);
    ohc_guard_exec_roles_close(&custody->roles);
    return false;
}
#else
static bool read_pins(ohc_guard_provision_pins *pins) {
    const int fd=OHC_GUARD_PINS_FD;
    struct stat st;
    int flags=fcntl(fd,F_GETFL);
    if(flags<0 || (flags&O_ACCMODE)!=O_RDONLY || fstat(fd,&st) || !S_ISFIFO(st.st_mode) ||
       fcntl(fd,F_SETFL,flags|O_NONBLOCK)<0)return false;
    ssize_t n;
    do n=read(fd,pins,sizeof(*pins));while(n<0 && errno==EINTR);
    if(n!=(ssize_t)sizeof(*pins))return false;
    uint8_t extra;
    do n=read(fd,&extra,1);while(n<0 && errno==EINTR);
    return n==0 && ohc_guard_provision_pins_valid(pins,ohc_lease_now());
}
#endif
#ifndef OHC_GUARD_ON_DEMAND_CANDIDATE
static int64_t observer_now(void *context) {
    (void)context;return ohc_lease_now();
}
#endif
static bool lease_timeout(const ohc_guard_provision_pins *pins,int *timeout) {
    int64_t now=ohc_lease_now(),deadline=pins->binding.launch.deadline;
    if(now<0 || now>=deadline)return false;
    *timeout=deadline-now>100?100:(int)(deadline-now);
    return true;
}
static bool prepare_lease(void) {
    const int fd=OHC_GUARD_LEASE_FD;
    int flags=fcntl(fd,F_GETFL);
    if(!ohc_private_connected_stream(fd) || flags<0 || fcntl(fd,F_SETFL,flags|O_NONBLOCK)<0)return false;
#ifdef __APPLE__
    int one=1;
    if(setsockopt(fd,SOL_SOCKET,SO_NOSIGPIPE,&one,sizeof(one))<0)return false;
#endif
    return true;
}
/* 0 = quiet, 1 = early request explicitly denied, -1 = broken endpoint. */
static int deny_pending_lease(const ohc_guard_provision_pins *pins) {
    const int fd=OHC_GUARD_LEASE_FD;
    /* An early Owner request can only receive DENIED. It supplies neither
     * baseline evidence nor a new generation or deadline. */
    struct pollfd p={.fd=fd,.events=POLLIN};
    int ready=poll(&p,1,0);
    if(ready<=0)return ready;
    int timeout;
    ohc_lease_frame frame;
    if(!lease_timeout(pins,&timeout) || !ohc_lease_read(fd,&frame,timeout) ||
       frame.op!=OHC_L_ARM || frame.sequence!=1 || frame.flags || frame.status ||
       frame.generation!=pins->binding.launch.generation || frame.deadline!=pins->binding.launch.deadline ||
       !lease_timeout(pins,&timeout))return -1;
    frame.op=OHC_L_DENIED;
    return ohc_lease_write(fd,&frame,timeout)?1:-1;
}
#ifndef OHC_GUARD_ON_DEMAND_CANDIDATE
static bool observe(void *context,uint64_t q,ohc_native_sample_phase phase,ohc_native_sample *sample) {
    ohc_observer_phase observed;
    switch(phase) {
        case OHC_N_SAMPLE_PREARM:observed=OHC_OBSERVE_PREARM;break;
        case OHC_N_SAMPLE_RUNNING:observed=OHC_OBSERVE_RUNNING;break;
        case OHC_N_SAMPLE_FINAL:observed=OHC_OBSERVE_FINAL;break;
        default:return false;
    }
    return ohc_recovery_observer_sample(context,q,observed,sample);
}
typedef struct {
    ohc_recovery_observer *observer;
    const ohc_guard_provision_pins *pins;
} guard_evidence;
static bool live_observe(void *context,uint64_t q,ohc_native_sample_phase phase,ohc_native_sample *sample) {
    guard_evidence *evidence=context;
    if(!observe(evidence->observer,q,phase,sample))return false;
    /* Loss of the original lease while the collector was working cannot ARM. */
    return phase!=OHC_N_SAMPLE_PREARM || deny_pending_lease(evidence->pins)==0;
}
#endif
static bool lease_stop(const ohc_guard_provision_pins *pins,ohc_lease_guard *channel,
    ohc_native_state state,int64_t started,int64_t now) {
    if(state!=OHC_N_ACTIVE)return deny_pending_lease(pins)!=0;
    if(now<0 || now>=pins->binding.launch.deadline ||
       (!channel->armed && now-started>=3000) || ohc_lease_overdue(channel,now))return true;
    const int fd=OHC_GUARD_LEASE_FD;
    struct pollfd p={.fd=fd,.events=POLLIN};
    int ready=poll(&p,1,0),timeout;
    if(ready<=0)return ready<0;
    ohc_lease_frame frame;
    if(!lease_timeout(pins,&timeout) || !ohc_lease_read(fd,&frame,timeout)) {
#ifdef OHC_GUARD_FOREGROUND_FIXTURE
        fprintf(stderr,"fixture lease read failed errno=%d events=%d\n",errno,p.revents);
#endif
        return true;
    }
    bool stop=false;
    bool accepted=ohc_native_lease_step(channel,&pins->binding,state,&frame,ohc_lease_now(),&stop);
    frame.op=accepted?OHC_L_OK:OHC_L_DENIED;frame.flags=0;frame.status=0;
#ifdef OHC_GUARD_FOREGROUND_FIXTURE
    fprintf(stderr,"fixture lease reply=%u seq=%llu accepted=%d stop=%d\n",frame.op,(unsigned long long)frame.sequence,accepted,stop);
#endif
    if(!lease_timeout(pins,&timeout) || !ohc_lease_write(fd,&frame,timeout)) {
#ifdef OHC_GUARD_FOREGROUND_FIXTURE
        fprintf(stderr,"fixture lease reply write failed errno=%d\n",errno);
#endif
        return true;
    }
    return stop;
}
#if defined(OHC_GUARD_DIRECT_OWNER) && defined(OHC_GUARD_ON_DEMAND_CANDIDATE)
static ohc_start_role_issuer *import_direct_owner(ohc_native_authority *a,const ohc_guard_provision_pins *pins) {
    /* Neither the fixed descriptor slots nor foreground proof grant custody. */
    ohc_start_owner_roles transfer={OHC_GUARD_OWNER_CONTROL_FD,OHC_GUARD_OWNER_MEDIA_FD,OHC_GUARD_OWNER_LEASE_FD};
    if(!ohc_native_authority_verify_guard_owner(a,pins,transfer.control,transfer.media,transfer.lease))return NULL;
    ohc_start_role_pin pin={.attempt=pins->attempt,.binding=pins->binding};
    memcpy(pin.guard,pins->guard_incarnation,sizeof(pin.guard));
    return ohc_start_role_issuer_import_owner(a,&pin,&transfer);
}
#endif
#ifndef OHC_GUARD_ON_DEMAND_CANDIDATE
static int run_guard(ohc_native_authority *a,const ohc_guard_provision_pins *pins,
    ohc_recovery_observer *observer,bool *lease_open) {
#ifdef OHC_GUARD_DIRECT_OWNER
    for(int fd=OHC_GUARD_OWNER_CONTROL_FD;fd<=OHC_GUARD_OWNER_LEASE_FD;fd++)
        if(fcntl(fd,F_SETFD,FD_CLOEXEC)<0)return 78;
#endif
    /* Inherited SIGCHLD=SIG_IGN/NOCLDWAIT cannot steal direct wait custody. */
    struct sigaction disposition={0};disposition.sa_handler=SIG_DFL;
    sigemptyset(&disposition.sa_mask);
    ohc_native_binding binding;
    int directory=-1;uint8_t incarnation[16]={0};
    int64_t before=ohc_lease_now();
    if(sigaction(SIGCHLD,&disposition,NULL) || !ohc_guard_provision_pins_valid(pins,before) ||
       !ohc_native_authority_binding(a,&binding) || !ohc_native_bindings_equal(&binding,&pins->binding) ||
       !ohc_owner_configuration_preflight(a,&binding,before) ||
       !ohc_native_authority_recovery(a,&directory,incarnation) ||
       memcmp(incarnation,pins->guard_incarnation,sizeof(incarnation))) {
        fputs("NATIVE_GUARD_PINNED_CONFIGURATION_OR_AUTHORITY_DENIED\n",stderr);return 78;
    }
    int64_t checked=ohc_lease_now();
    if(checked<before || checked>=binding.launch.deadline)return 78;
#ifdef OHC_GUARD_FOREGROUND_HANDOFF
    ohc_guard_foreground_pin foreground_pin={0};
    int foreground=-1;
    if(ohc_native_authority_verify_guard_foreground(a,pins,OHC_GUARD_FOREGROUND_FD,&foreground_pin))
        foreground=OHC_GUARD_FOREGROUND_FD;
    bool published=false,foreground_failed=false;
#ifndef OHC_GUARD_FOREGROUND_FIXTURE
    if(foreground<0) {
        fputs("NATIVE_GUARD_FOREGROUND_AUTHORITY_UNAVAILABLE_DENIED\n",stderr);return 78;
    }
#endif
    /* The provider must already have authenticated endpoint provenance.
     * Reject even an authenticated endpoint if its transaction pin changed. */
    if(foreground>=0) {
        if(foreground<=OHC_GUARD_PINS_FD || foreground==directory)return 78;
        if(!ohc_guard_foreground_pin_matches(&foreground_pin,pins) ||
           !ohc_guard_foreground_prepare(foreground) || !foreground_peer_live(foreground)) {
            close_foreground(&foreground);return 78;
        }
    }
#endif
    /* The fixed launcher owns the originals until posix_spawn. The Guard
     * must verify this exact inherited bundle before opening the journal.
     * Neither a matching FD number nor the foreground proof grants custody. */
#ifdef OHC_GUARD_DIRECT_OWNER
    ohc_start_owner_roles transfer={OHC_GUARD_OWNER_CONTROL_FD,OHC_GUARD_OWNER_MEDIA_FD,OHC_GUARD_OWNER_LEASE_FD};
    ohc_start_role_pin role_pin={.attempt=pins->attempt,.binding=binding};
    memcpy(role_pin.guard,incarnation,sizeof(role_pin.guard));
    ohc_start_role_issuer *local=NULL;
    if(ohc_native_authority_verify_guard_owner(a,pins,transfer.control,transfer.media,transfer.lease))
        local=ohc_start_role_issuer_import_owner(a,&role_pin,&transfer);
    if(!local) {
#ifdef OHC_GUARD_FOREGROUND_HANDOFF
        close_foreground(&foreground);
#endif
        fputs("NATIVE_GUARD_ORIGINAL_OWNER_CUSTODY_DENIED\n",stderr);return 78;
    }
#endif
    ohc_recovery_journal journal={.directory=-1,.lock=-1,.file=-1};
    ohc_recovery_open_result opened=ohc_recovery_journal_open(&journal,directory,&binding,incarnation);
    ohc_native_candidate s={0};
    bool attached=false;
    bool pinned=false;
    if(opened==OHC_R_FRESH && (attached=ohc_native_fixed_attach_recovery(a,&journal))) {
#ifdef OHC_GUARD_DIRECT_OWNER
        pinned=ohc_native_fixed_pin_guard_with_owner(a,pins,local);
#else
        pinned=ohc_native_fixed_pin_guard(a,pins);
#endif
    }
#ifdef OHC_GUARD_DIRECT_OWNER
    ohc_start_role_issuer_release(local);
#endif
    if(!pinned) {
        fputs("NATIVE_GUARD_DURABLE_OWNER_RETAINED_DENIED\n",stderr);goto end;
    }
    if(deny_pending_lease(pins)!=0)goto end;
    guard_evidence evidence={.observer=observer,.pins=pins};
    bool began=ohc_native_begin_observed(&s,a,&journal.last.binding,journal.last.guard_incarnation,
        ohc_lease_now,live_observe,&evidence);
    if(!ohc_native_fixed_checkpoint(a,&s) || !began)goto end;
    ohc_lease_guard channel={0};
    int64_t owner_started=-1;
    while(s.state!=OHC_N_RESTORED && s.state!=OHC_N_UNRESOLVED) {
        int64_t now=ohc_lease_now();
        if(s.state==OHC_N_ACTIVE && owner_started<0)owner_started=now;
        bool cancelled=false;
#ifdef OHC_GUARD_FOREGROUND_HANDOFF
        cancelled=foreground_failed || (foreground>=0 && !foreground_peer_live(foreground));
#endif
        if(cancelled || s.state>=OHC_N_WAIT_EXIT || now<0 || now>=binding.launch.deadline ||
           lease_stop(pins,&channel,s.state,owner_started,now)) {
#ifdef OHC_GUARD_FOREGROUND_HANDOFF
            close_foreground(&foreground);
#endif
            if(*lease_open) {(void)close(OHC_GUARD_LEASE_FD);*lease_open=false;}
            if(s.state<OHC_N_WAIT_EXIT) {
                (void)ohc_native_stop(&s,binding.launch.generation);
                /* Persist WAIT_EXIT before a tick can advance from it. */
                if(!ohc_native_fixed_checkpoint(a,&s)) {s.state=OHC_N_UNRESOLVED;break;}
            }
        }
        /* Recovery is separately bounded; it never extends the original work. */
        if(now<0 || (now>=binding.launch.deadline && now-binding.launch.deadline>=60000)) {
            (void)ohc_native_stop(&s,binding.launch.generation);s.state=OHC_N_UNRESOLVED;
        } else {
            bool ticked=ohc_native_tick(&s,now);
#ifdef OHC_GUARD_FOREGROUND_FIXTURE
            if(foreground>=0)fprintf(stderr,"fixture tick q=%llu state=%d ok=%d armed=%d\n",
                (unsigned long long)s.query,s.state,ticked,channel.armed);
#else
            (void)ticked;
#endif
        }
        if(!ohc_native_fixed_checkpoint(a,&s)) {s.state=OHC_N_UNRESOLVED;break;}
#ifdef OHC_GUARD_FOREGROUND_HANDOFF
        if(foreground>=0 && s.state>=OHC_N_WAIT_EXIT)close_foreground(&foreground);
        if(foreground>=0 && !published && s.state==OHC_N_ACTIVE && channel.armed) {
            ohc_native_sample fresh;
            published=s.query!=UINT64_MAX &&
                ohc_recovery_observer_sample_foreground(observer,++s.query,&fresh) &&
                foreground_peer_live(foreground) &&
                !lease_stop(pins,&channel,s.state,owner_started,ohc_lease_now()) &&
                ohc_guard_foreground_publish(foreground,&foreground_pin,&s,&journal,&fresh);
#ifdef OHC_GUARD_FOREGROUND_FIXTURE
            fprintf(stderr,"fixture publish q=%llu ok=%d observer_failed=%d\n",
                (unsigned long long)s.query,published,observer->failed);
#endif
            if(!published) {foreground_failed=true;close_foreground(&foreground);}
        }
#endif
        if(s.state!=OHC_N_RESTORED && s.state!=OHC_N_UNRESOLVED) {
            struct timespec pause={0,20000000};(void)nanosleep(&pause,NULL);
        }
    }
end:
#ifdef OHC_GUARD_FOREGROUND_HANDOFF
    close_foreground(&foreground);
#endif
    if(attached && s.state!=OHC_N_RESTORED)(void)ohc_native_fixed_quiesce(a);
    ohc_recovery_journal_close(&journal);
    return s.state==OHC_N_RESTORED?0:79;
}
#else
typedef struct {
    const ohc_guard_provision_pins *pins;
#ifdef OHC_GUARD_EXEC_CUSTODY
    ohc_native_authority *authority;
#endif
#ifdef OHC_GUARD_FOREGROUND_HANDOFF
    int *foreground;
#endif
} ohc_on_demand_start;
static bool lease_quiet(void *context) {
    const ohc_on_demand_start *start=context;
#ifdef OHC_GUARD_EXEC_CUSTODY
    if(!ohc_device_guard_original_launcher_live(start->authority)) {
        ohc_start_diagnostic("guard_start_live","launcher_pin_or_window",0);
        return false;
    }
#endif
#ifdef OHC_GUARD_FOREGROUND_HANDOFF
    if(!foreground_peer_live(*start->foreground)) {
        ohc_start_diagnostic("guard_start_live","foreground_peer",0);
        return false;
    }
#endif
    const int lease=deny_pending_lease(start->pins);
    if(lease)ohc_start_diagnostic("guard_start_live",lease>0?"early_lease_denied":"lease_endpoint_or_window",0);
    return lease==0;
}
#ifdef OHC_GUARD_DIRECT_OWNER
static bool direct_owner_effect(ohc_native_authority *a,const ohc_recovery_journal *j,ohc_native_effect effect) {
    switch(effect) {
        case OHC_N_START_ORIGINAL:
#ifdef OHC_GUARD_PRIVATE_OWNER_RELEASE
            return ohc_native_fixed_start_on_demand_owner_released(a,j,ohc_owner_exec_release_guard,NULL);
#else
            return ohc_native_fixed_start_on_demand_owner(a,j);
#endif
        case OHC_N_REVOKE:return ohc_native_fixed_revoke_on_demand_owner(a,j);
        default:return false;
    }
}
#endif
static int run_on_demand_guard(ohc_native_authority *a,const ohc_guard_provision_pins *pins,
    ohc_observer_channel *observer,bool *lease_open,ohc_native_presence expected_baseline
#ifdef OHC_GUARD_EXEC_CUSTODY
    ,ohc_guard_exec_custody *custody,ohc_guard_exec_result *custody_result,bool *observer_consumed
#endif
    ) {
    struct sigaction disposition={0};disposition.sa_handler=SIG_DFL;sigemptyset(&disposition.sa_mask);
    ohc_native_binding binding;int directory=-1;uint8_t incarnation[16]={0};
    int64_t now=ohc_lease_now();
    if(sigaction(SIGCHLD,&disposition,NULL) || !ohc_guard_provision_pins_valid(pins,now) ||
       !ohc_native_authority_binding(a,&binding) || !ohc_native_bindings_equal(&binding,&pins->binding))return 78;
#ifdef OHC_GUARD_EXEC_CUSTODY
    if(!ohc_device_guard_configuration_preflight(a,&binding,now)) {
        syslog(LOG_ERR,"OPENHC_START_GUARD_CONFIGURATION_PREFLIGHT_DENIED");
        *custody_result=OHC_GUARD_EXEC_CONFIGURATION_REJECTED;
        return 78;
    }
    /* Once the original Guard turns the channel, the independent Observer
     * authenticates it and confirms its fixed recovery backend before READY. */
    if(!ohc_guard_provision_pins_valid(pins,ohc_lease_now()) ||
       send(OHC_GUARD_OBSERVER_FD,OHC_START_OBSERVER_TURN,1,MSG_DONTWAIT)!=1) {
        syslog(LOG_ERR,"OPENHC_START_GUARD_OBSERVER_TURN_DENIED");
        return 78;
    }
    *observer_consumed=true;
    if(!ohc_observer_channel_adopt_verified_on_demand(observer,OHC_GUARD_OBSERVER_FD,
        &pins->binding,pins->guard_incarnation,ohc_private_stack_peer_identity_matches,&custody->observer)) {
        syslog(LOG_ERR,"OPENHC_START_GUARD_OBSERVER_ADOPTION_DENIED");
        return 78;
    }
    if(!ohc_on_demand_guard_bind_recovery(a,&binding,observer) ||
       !ohc_on_demand_guard_recovery_ready(a,&binding)) {
        syslog(LOG_ERR,"OPENHC_START_GUARD_RECOVERY_BACKEND_UNAVAILABLE");
        *custody_result=OHC_GUARD_EXEC_RECOVERY_BACKEND_UNAVAILABLE;
        return 78;
    }
#else
    if(!ohc_owner_configuration_preflight(a,&binding,now))return 78;
#endif
    if(!ohc_native_authority_recovery(a,&directory,incarnation) ||
       memcmp(incarnation,pins->guard_incarnation,16) || deny_pending_lease(pins)!=0)return 78;
    ohc_on_demand_start start={.pins=pins
#ifdef OHC_GUARD_EXEC_CUSTODY
        ,.authority=a
#endif
    };
#ifdef OHC_GUARD_FOREGROUND_HANDOFF
    ohc_guard_foreground_pin foreground_pin={0};
    int foreground=-1;
#ifdef OHC_GUARD_EXEC_CUSTODY
    /* Main received this publisher on the authenticated Launcher stream.
     * Keep the original nanosecond deadline and recheck the independently
     * provisioned authority above before using the publisher. */
    foreground=custody->roles.fd[OHC_EXEC_PUBLISHER];
    foreground_pin=(ohc_guard_foreground_pin){.guard=custody->pins,.deadline_ns=custody->deadline_ns};
#else
    if(ohc_native_authority_verify_guard_foreground(a,pins,OHC_GUARD_FOREGROUND_FD,&foreground_pin))
        foreground=OHC_GUARD_FOREGROUND_FD;
#endif
    if(foreground!=OHC_GUARD_FOREGROUND_FD || foreground==directory || !ohc_guard_foreground_pin_matches(&foreground_pin,pins) ||
       !ohc_guard_foreground_prepare(foreground) || !foreground_peer_live(foreground)) {
        close_foreground(&foreground);return 78;
    }
    start.foreground=&foreground;
    bool published=false,foreground_failed=false;
#endif
#ifdef OHC_GUARD_DIRECT_OWNER
    ohc_start_role_issuer *local=import_direct_owner(a,pins);
    if(!local) {
#ifdef OHC_GUARD_FOREGROUND_HANDOFF
        close_foreground(&foreground);
#endif
        fputs("NATIVE_GUARD_ORIGINAL_OWNER_CUSTODY_DENIED\n",stderr);return 78;
    }
#ifdef OHC_GUARD_EXEC_CUSTODY
#ifdef OHC_GUARD_PRIVATE_STACK_EXEC
    if(!ohc_on_demand_guard_bind_stack(a,custody,lease_quiet,&start)) {
        ohc_start_role_issuer_release(local);
        close_foreground(&foreground);
        *custody_result=OHC_GUARD_EXEC_RECOVERY_BACKEND_UNAVAILABLE;
        return 78;
    }
#endif
    if(!ohc_guard_exec_complete(custody,OHC_GUARD_EXEC_READY)) {
        ohc_start_role_issuer_release(local);
        close_foreground(&foreground);
        return 78;
    }
#endif
#endif
    ohc_recovery_journal journal;
    if(ohc_recovery_journal_open(&journal,directory,&binding,incarnation)!=OHC_R_FRESH) {
#ifdef OHC_GUARD_DIRECT_OWNER
        ohc_start_role_issuer_release(local);
#endif
#ifdef OHC_GUARD_FOREGROUND_HANDOFF
        close_foreground(&foreground);
#endif
        ohc_recovery_journal_close(&journal);return 79;
    }
    ohc_on_demand_guard guard={0};ohc_lease_guard lease={0};int64_t started=-1;
    const bool attached=ohc_native_fixed_attach_recovery(a,&journal);
#ifdef OHC_GUARD_DIRECT_OWNER
    const bool pinned=attached && ohc_native_fixed_pin_guard_with_owner(a,pins,local);
    ohc_start_role_issuer_release(local);
    bool ok=pinned && ohc_on_demand_guard_begin_direct(&guard,&journal,observer,a,lease_quiet,&start,
        direct_owner_effect,expected_baseline);
#else
    (void)expected_baseline;
    /* Standalone synthetic provider and the unavailable deny link. */
    bool ok=attached && ohc_on_demand_guard_begin(&guard,&journal,observer,a,lease_quiet,&start);
#endif
    while(ok && journal.last.state!=OHC_N_RESTORED) {
        now=ohc_lease_now();
        const ohc_native_state state=journal.last.state;
        if(state==OHC_N_ACTIVE && started<0)started=now;
        bool cancelled=false;
#ifdef OHC_GUARD_FOREGROUND_HANDOFF
        cancelled=foreground_failed || !foreground_peer_live(foreground);
#ifdef OHC_GUARD_EXEC_CUSTODY
        cancelled=cancelled || !ohc_device_guard_original_launcher_live(a);
#endif
#endif
        const bool stop=cancelled || state>=OHC_N_WAIT_EXIT || now<0 || now>=binding.launch.deadline ||
            lease_stop(pins,&lease,state,started,now);
#ifdef OHC_GUARD_FOREGROUND_HANDOFF
        if(stop)close_foreground(&foreground);
#endif
        if(stop && *lease_open) {(void)close(OHC_GUARD_LEASE_FD);*lease_open=false;}
        ok=ohc_on_demand_guard_tick(&guard,stop);
#ifdef OHC_GUARD_FOREGROUND_HANDOFF
        if(journal.last.state>=OHC_N_WAIT_EXIT)close_foreground(&foreground);
        if(ok && !stop && foreground>=0 && !published && journal.last.state==OHC_N_ACTIVE && lease.armed) {
            ohc_native_candidate view;
            ohc_native_sample fresh;
            published=ohc_on_demand_guard_observe_foreground(&guard,&view,&fresh) &&
                foreground_peer_live(foreground) &&
                !lease_stop(pins,&lease,OHC_N_ACTIVE,started,ohc_lease_now()) &&
                ohc_guard_foreground_publish(foreground,&foreground_pin,&view,&journal,&fresh);
            if(!published) {foreground_failed=true;close_foreground(&foreground);}
        }
#endif
        if(ok && journal.last.state!=OHC_N_RESTORED) {
            const struct timespec pause={.tv_nsec=20000000};(void)nanosleep(&pause,NULL);
        }
    }
#ifdef OHC_GUARD_FOREGROUND_HANDOFF
    close_foreground(&foreground);
#endif
    if(attached && !ok && !guard.failed)(void)ohc_native_fixed_quiesce(a);
    ohc_recovery_journal_close(&journal);
    return ok?0:79;
}
#endif
#endif

int main(int argc,char **argv) {
#ifdef OHC_START_RECEIVER_KEYCHAIN_IMPORT
    if(argc==2) {
        const bool rollback=strcmp(argv[1],"--rollback-receiver-identity")==0;
        if(rollback || strcmp(argv[1],"--import-receiver-identity")==0) {
            const bool ok=ohc_start_guard_admin_receiver_identity(rollback);
            puts(ok ? (rollback ? "receiver-identity=removed" : "receiver-identity=added") :
                "receiver-identity=denied");
            return ok ? 0 : 78;
        }
    }
#endif
    (void)argv;
#if defined(__APPLE__) || defined(OHC_GUARD_SPAWN_TEST)
    const char *diagnostic="NATIVE_GUARD_DIRECT_EXEC_PROVISION_AUTHORITY_UNAVAILABLE_DENIED\n";
    ohc_guard_provision_pins pins;
    ohc_observer_channel channel={0};
    bool observer_consumed=false,lease_open=true,pins_open=true;
    int result=78;
#ifdef OHC_GUARD_EXEC_CUSTODY
    ohc_guard_exec_custody custody=OHC_GUARD_EXEC_CUSTODY_EMPTY;
    ohc_guard_exec_result custody_result=OHC_GUARD_EXEC_UNKNOWN;
#endif
    if(argc!=1)goto end;
#ifdef OHC_GUARD_EXEC_CUSTODY
    ohc_start_trust_policy policy;
    if(!ohc_start_trust_policy_load(&policy))goto end;
    pins_open=false; /* accept consumes the rendezvous, including on failure */
    if(!ohc_guard_exec_accept(OHC_GUARD_PINS_FD,&policy,&custody) || !install_custody(&custody))goto end;
    pins=custody.pins;
    if(!ohc_private_stack_peer_identity_matches(OHC_GUARD_OBSERVER_FD,&custody.observer) ||
       !prepare_lease())goto end;
    ohc_native_authority *a=ohc_native_authority_provision_guard_custody(&custody,&custody_result);
    struct stat received,recovery;
    int directory=-1;
    uint8_t incarnation[16];
    if(!a || !ohc_native_authority_recovery(a,&directory,incarnation) ||
       memcmp(incarnation,pins.guard_incarnation,sizeof(incarnation)) ||
       fstat(custody.roles.fd[OHC_EXEC_RECOVERY_DIRECTORY],&received) || fstat(directory,&recovery) ||
       !S_ISDIR(recovery.st_mode) || received.st_dev!=recovery.st_dev || received.st_ino!=recovery.st_ino)goto end;
#else
    if(fcntl(OHC_GUARD_OBSERVER_FD,F_SETFD,FD_CLOEXEC)<0 ||
       fcntl(OHC_GUARD_LEASE_FD,F_SETFD,FD_CLOEXEC)<0 ||
       fcntl(OHC_GUARD_PINS_FD,F_SETFD,FD_CLOEXEC)<0 || !read_pins(&pins) || !prepare_lease())goto end;
    (void)close(OHC_GUARD_PINS_FD);pins_open=false;
#ifdef OHC_GUARD_DIRECT_OWNER
    for(int fd=OHC_GUARD_OWNER_CONTROL_FD;fd<=OHC_GUARD_OWNER_LEASE_FD;fd++)
        if(fcntl(fd,F_SETFD,FD_CLOEXEC)<0)goto end;
#endif
    ohc_native_authority *a=ohc_native_authority_provision_guard(&pins,OHC_GUARD_LEASE_FD,OHC_GUARD_OBSERVER_FD);
#endif
#ifdef OHC_GUARD_ON_DEMAND_CANDIDATE
    /* The linked candidate is never selected by argv, env, or wire. */
    if(!a)goto end;
#ifdef OHC_GUARD_EXEC_CUSTODY
    diagnostic=NULL;
    result=run_on_demand_guard(a,&pins,&channel,&lease_open,custody.bluetooth_baseline,
        &custody,&custody_result,&observer_consumed);
#else
    observer_consumed=true;
    if(!ohc_observer_channel_adopt_on_demand(&channel,OHC_GUARD_OBSERVER_FD,
        &pins.binding,pins.guard_incarnation))goto end;
    diagnostic=NULL;
    result=run_on_demand_guard(a,&pins,&channel,&lease_open,OHC_N_UNKNOWN);
#endif
#else
    if(!a && deny_pending_lease(&pins)<0)goto end;
    observer_consumed=true;
    if(!ohc_observer_channel_adopt(&channel,OHC_GUARD_OBSERVER_FD,
        &pins.binding,pins.guard_incarnation))goto end;
    ohc_recovery_source source;
    ohc_recovery_observer observer={0};
    diagnostic="NATIVE_GUARD_INDEPENDENT_PREARM_SAMPLE_DENIED\n";
    if(!ohc_observer_channel_source(&channel,&source) ||
       !ohc_recovery_observer_init(&observer,&source,&pins.binding,pins.guard_incarnation,observer_now,NULL))goto end;
    if(a) {
        diagnostic=NULL;
        result=run_guard(a,&pins,&observer,&lease_open);
    } else {
        /* Keep the pre-existing evidence-only diagnostic path. Neither this
         * query nor an early lease frame can dispense effect authority. */
        ohc_native_sample sample;
        if(observe(&observer,1,OHC_N_SAMPLE_PREARM,&sample))
            diagnostic="NATIVE_GUARD_EFFECT_AUTHORITY_UNAVAILABLE_DENIED\n";
    }
#endif
end:
#ifdef OHC_GUARD_EXEC_CUSTODY
    (void)ohc_guard_exec_complete(&custody,custody_result);
    ohc_device_guard_custody_close();
#endif
    if(observer_consumed)ohc_observer_channel_close(&channel);
    else (void)close(OHC_GUARD_OBSERVER_FD);
    if(lease_open)(void)close(OHC_GUARD_LEASE_FD);
    if(pins_open)(void)close(OHC_GUARD_PINS_FD);
    if(diagnostic)fputs(diagnostic,stderr);
    return result;
#else
    (void)argc;
    fputs("NATIVE_GUARD_CANDIDATE_AUTHORITY_UNAVAILABLE_DENIED\n",stderr);
#endif
    return 78;
}
#endif
