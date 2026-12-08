#define _DARWIN_C_SOURCE 1
#include "../theos/scan-owner/ScanDevicePrivateStackRoot.h"
#include "../theos/scan-owner/ScanGuardExecCustody.h"
#include "../theos/scan-owner/ScanOnDemandGuard.h"
#include "../theos/scan-owner/ScanOwnerExecRelease.h"
#include "../theos/scan-owner/ScanPrivateStackDaemonAdmission.h"
#include "../theos/scan-owner/ScanPrivateStackEndpoint.h"
#include "../theos/scan-owner/ScanPrivateStackGuardChannel.h"
#include "../theos/scan-owner/ScanPrivateStackIssuer.h"
#include <assert.h>
#include <fcntl.h>
#include <poll.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <unistd.h>

/* Test link supplies authenticated test-image pins, a local authority and
 * inert controller state. Neither this policy source nor this fake radio is
 * linked by any device recipe. The Guard, issuer and daemon protocol are the
 * production C entry points and use real Darwin audit tokens and CDHashes. */
bool ohc_start_trust_policy_load(ohc_start_trust_policy *policy) {
    unsigned char hashes[2][OHC_START_CDHASH_SIZE];
    FILE *file=fopen(OHC_STACK_FIXTURE_HASHES,"rb");
    if(!file)return false;
    const bool loaded=fread(hashes,1,sizeof(hashes),file)==sizeof(hashes);
    fclose(file);
    if(!loaded)return false;
    *policy=(ohc_start_trust_policy){.epoch=1,.has_media_parameters=true};
    memset(policy->receiver_config_digest,1,sizeof(policy->receiver_config_digest));
    memcpy(policy->hash[OHC_START_BTDAEMON],hashes[1],sizeof(hashes[1]));
    memcpy(policy->hash[OHC_START_GUARD],hashes[0],sizeof(hashes[0]));
    memcpy(policy->hash[OHC_START_LAUNCHER],hashes[0],sizeof(hashes[0]));
    memcpy(policy->hash[OHC_START_OBSERVER],hashes[0],sizeof(hashes[0]));
    memcpy(policy->hash[OHC_START_OWNER],hashes[0],sizeof(hashes[0]));
    return true;
}
bool ohc_start_trust_policy_has_receiver_config(const ohc_start_trust_policy *policy) {
    return policy && policy->receiver_config_digest[0]==1;
}

static const uint8_t register_rfcomm[]={0x42,0xf4,3,16,0,2};

#ifdef OHC_STACK_FIXTURE_DAEMON
int main(int argc,char **argv) {
    alarm(10);
    assert(argc==5 && !strcmp(argv[1],"--session-dir") && !strcmp(argv[3],"--guard-fd") && !strcmp(argv[4],"3"));
    ohc_private_stack_daemon_admission admission={0};
    assert(ohc_private_stack_guard_channel_adopt(3) && ohc_private_stack_guard_channel_ready(3));
    if(!ohc_private_stack_daemon_provision_session(&admission,3,argv[2]))return 78;
    const int directory=open(argv[2],O_RDONLY|O_DIRECTORY|O_CLOEXEC);
    ohc_private_stack_endpoint endpoint={0};
    assert(directory>=0 && ohc_private_stack_endpoint_open(&endpoint,directory,argv[2]));
    close(directory);
    assert(ohc_private_stack_daemon_listening(&admission));
    struct pollfd events[]={{.fd=3,.events=POLLIN},{.fd=endpoint.listener,.events=POLLIN}};
    while(ohc_private_stack_daemon_admission_refresh(&admission)) {
        assert(poll(events,2,20)>=0);
        if(events[0].revents)break;
        if(!(events[1].revents&POLLIN))continue;
        const int client=accept(endpoint.listener,NULL,NULL);
        assert(client>=0);
        const ohc_private_stack_client_role role=ohc_private_stack_client_role_for(client);
        if(role==OHC_PRIVATE_STACK_OBSERVER) {
            /* Finish servicing this fixture-only connection before the next
             * sample can consume another slot in the production listener. */
            assert(ohc_stack_issuer_write(client,"S",1,ohc_private_stack_peer_now()+1000));
        } else if(role==OHC_PRIVATE_STACK_OWNER) {
            const int64_t end=ohc_private_stack_peer_now()+1000;
            uint8_t frame[sizeof(register_rfcomm)];
            assert(ohc_stack_issuer_read(client,frame,sizeof(frame),end) && !memcmp(frame,register_rfcomm,sizeof(frame)));
            assert(ohc_private_stack_client_request_allows(client,1,0,frame,sizeof(frame)));
            assert(ohc_stack_issuer_write(client,"P",1,end));
        }
        close(client);
    }
    char marker;
    assert(read(3,&marker,1)==0 && ohc_private_stack_endpoint_close(&endpoint));
    ohc_private_stack_daemon_admission_revoke(&admission);
    return 0;
}
#else
struct ohc_native_authority {
    ohc_start_role_pin pin;
    int directory;
    ohc_private_stack_session session;
    ohc_native_child owner_state;
};
bool ohc_native_authority_binding(ohc_native_authority *a,ohc_native_binding *out) { *out=a->pin.binding;return true; }
bool ohc_native_authority_recovery(ohc_native_authority *a,int *directory,uint8_t guard[16]) {
    *directory=a->directory;memcpy(guard,a->pin.guard,16);return true;
}
const ohc_private_stack_session *ohc_device_guard_private_session(ohc_native_authority *a) {return &a->session;}
ohc_native_child ohc_native_fixed_original_state(ohc_native_authority *a) {return a->owner_state;}
bool ohc_native_fixed_quiesce(ohc_native_authority *a) {(void)a;return true;}
bool ohc_native_fixed_apply(ohc_native_authority *a,ohc_native_effect effect) {(void)a;(void)effect;return false;}
static bool work_live(void *context) {return ohc_private_stack_guard_channel_live(*(int *)context);}
static bool stop_without_owner(ohc_native_authority *a,const ohc_recovery_journal *j,ohc_native_effect effect) {
    return effect==OHC_N_REVOKE && j->last.revoked && j->last.child==OHC_R_NOT_STARTED &&
        ohc_native_bindings_equal(&a->pin.binding,&j->last.binding);
}
static void reaped(pid_t child) {
    int status;
    assert(waitpid(child,&status,0)==child && WIFEXITED(status) && WEXITSTATUS(status)==0);
}
static bool daemon_peer(int fd,void *expected) {
    ohc_private_stack_peer_identity daemon, *guard=expected;
    ohc_start_trust_policy policy;
    return ohc_start_trust_policy_load(&policy) && ohc_private_stack_peer_identity_read(fd,&daemon) &&
        !memcmp(daemon.code_hash,policy.hash[OHC_START_BTDAEMON],OHC_START_CDHASH_SIZE) &&
        ohc_private_stack_identity_direct_child(&daemon,guard);
}
static bool release_owner(ohc_native_authority *a,const ohc_recovery_journal *j,ohc_native_effect effect) {
    if(effect==OHC_N_REVOKE)
        return j->last.revoked && j->last.child==OHC_R_RUNNING && a->owner_state==OHC_N_CHILD_EXITED;
    assert(effect==OHC_N_START_ORIGINAL);
    int gate[2];assert(!socketpair(AF_UNIX,SOCK_STREAM,0,gate));
    const int64_t end=j->last.binding.launch.deadline;
    const pid_t child=fork();assert(child>=0);
    if(!child) {
        close(gate[0]);
        assert(ohc_stack_issuer_write(gate[1],"R",1,end) && ohc_stack_issuer_marker(gate[1],'G',end));
        ohc_private_stack_peer_identity guard;
        assert(ohc_private_stack_peer_identity_read(gate[1],&guard));
        const int fd=ohc_private_stack_endpoint_connect_pinned(a->session.directory_fd,a->session.path,
            j->last.stack_endpoint_inode,daemon_peer,&guard);
        assert(fd>=0 && ohc_stack_issuer_write(fd,register_rfcomm,sizeof(register_rfcomm),end) &&
            ohc_stack_issuer_marker(fd,'P',end));
        close(fd);close(gate[1]);
        _exit(0);
    }
    close(gate[1]);
    bool unsent=true;
    assert(ohc_owner_exec_release_guard(a,j,child,gate[0],end,&unsent,NULL) && !unsent);
    reaped(child);
    close(gate[0]);
    a->owner_state=OHC_N_CHILD_EXITED;
    return true;
}
typedef struct {
    ohc_stack_issuer_offer offer;
    const ohc_private_stack_session *session;
    bool off_sampled,exercise_owner;
} observer_fixture;
static bool sample(void *opaque,uint64_t query,ohc_observer_phase phase,int64_t end,ohc_observer_reply *out) {
    observer_fixture *state=opaque;
    const ohc_start_role_pin *pin=&state->offer.roles.transaction;
    const ohc_private_stack_session *session=state->session;
    ohc_observer_reply r={.sample={.binding=pin->binding,.query=query,.original=OHC_N_NOT_STARTED,
        .fence=phase==OHC_OBSERVE_PREARM?OHC_N_FENCE_PREARM:OHC_N_FENCE_ARMED,
        .apple_jobs=OHC_N_ABSENT,.apple_processes=OHC_N_ABSENT,.apple_btserver_le_job=OHC_N_ABSENT,
        .stack_job=OHC_N_ABSENT,.stack_process=OHC_N_ABSENT,.recovery_helpers=OHC_N_ABSENT},
        .endpoint=OHC_OD_ENDPOINT_ABSENT,.competing_session=OHC_N_ABSENT,
        .apple_daemon_job=OHC_N_ABSENT,.apple_tool_job=OHC_N_ABSENT};
    memcpy(r.sample.guard_incarnation,pin->guard,16);
    struct stat listener;
    if(!fstatat(session->directory_fd,"stack.sock",&listener,AT_SYMLINK_NOFOLLOW)) {
        int fd=-1;
        /* Only retry while the original listener can still be pinned, never
         * infer OFF or ownership from a queue-full or unauthenticated socket. */
        for(unsigned tries=0;tries<20 && ohc_lease_now()<end;tries++) {
            fd=ohc_private_stack_endpoint_connect_pinned(session->directory_fd,session->path,
                listener.st_ino,daemon_peer,&state->offer.roles.guard);
            if(fd>=0)break;
            usleep(1000);
        }
        r.sample.stack_process=OHC_N_PRESENT;
        if(fd>=0 && ohc_stack_issuer_marker(fd,'S',end)) {
            r.endpoint=OHC_OD_ENDPOINT_OWNED;
            r.session_device=session->device;r.session_inode=session->inode;r.endpoint_inode=listener.st_ino;
            /* Owner start needs a positive OFF sample. The LOAD-only case instead
             * holds the first stop sample at UNKNOWN to exercise the unload fence. */
            r.sample.off=state->exercise_owner || state->off_sampled?OHC_N_OFF_OBSERVED:OHC_N_OFF_UNKNOWN;
            if(state->exercise_owner && state->off_sampled)r.sample.original=OHC_N_CHILD_EXITED;
            state->off_sampled=true;
        }
        if(fd>=0)close(fd);
    }
    r.sampled_at=ohc_lease_now();
    *out=r;return r.sampled_at<end;
}
static void observe(int fd,const ohc_private_stack_session *session,int64_t end,bool exercise_owner) {
    alarm(17);
    const char ready='O';
    observer_fixture state={.session=session,.exercise_owner=exercise_owner};
    assert(ohc_stack_issuer_write(fd,&ready,1,end) && ohc_stack_issuer_read(fd,&state.offer,sizeof(state.offer),end));
    const ohc_start_role_pin *pin=&state.offer.roles.transaction;
    ohc_observer_channel channel={0};
    assert(ohc_observer_channel_adopt_verified_on_demand(&channel,fd,&pin->binding,pin->guard,
        ohc_private_stack_peer_identity_matches,&state.offer.roles.guard));
    uint8_t turn;
    while(ohc_observer_recovery_wait(&channel,end,&turn) && turn) {
        if(turn=='O')assert(ohc_observer_channel_serve(&channel,end,sample,&state));
        else {
            int64_t deadline;
            assert(turn==OHC_RECOVERY_TURN_REQUEST && ohc_observer_recovery_accept(&channel,&turn,end,&deadline));
            assert(turn==OHC_RECOVERY_READY || turn==OHC_RECOVERY_ARM);
            assert(ohc_observer_recovery_ack(&channel,turn,deadline));
        }
    }
    _exit(0);
}
static void run_guard(int launcher,int issuer,ohc_native_authority *authority,int64_t end,bool deny,bool exercise_owner) {
    alarm(18);
    int observer[2];assert(!socketpair(AF_UNIX,SOCK_STREAM,0,observer));
    const pid_t child=fork();assert(child>=0);
    if(!child) {
        close(observer[0]);close(launcher);close(issuer);
        observe(observer[1],&authority->session,end,exercise_owner);
    }
    close(observer[1]);
    ohc_private_stack_peer_identity observer_id;
    assert(ohc_stack_issuer_marker(observer[0],'O',end) && ohc_private_stack_peer_identity_read(observer[0],&observer_id));
    assert(ohc_stack_issuer_write(launcher,&observer_id,sizeof(observer_id),end));
    ohc_stack_issuer_offer offer;
    assert(ohc_stack_issuer_read(launcher,&offer,sizeof(offer),end));
    authority->pin=offer.roles.transaction;
    assert(ohc_stack_issuer_write(observer[0],&offer,sizeof(offer),end));
    ohc_observer_channel channel={0};
    assert(ohc_observer_channel_adopt_verified_on_demand(&channel,observer[0],&authority->pin.binding,authority->pin.guard,
        ohc_private_stack_peer_identity_matches,&observer_id));
    ohc_guard_exec_custody custody=OHC_GUARD_EXEC_CUSTODY_EMPTY;
    custody.pins=(ohc_guard_provision_pins){.binding=authority->pin.binding,.attempt=authority->pin.attempt};
    memcpy(custody.pins.guard_incarnation,authority->pin.guard,16);
    custody.roles.fd[OHC_EXEC_STACK_ISSUER]=issuer;
    custody.launcher=offer.roles.issuer;custody.observer=observer_id;custody.private_session=offer.session;
    ohc_recovery_journal journal;
    assert(ohc_recovery_journal_open(&journal,authority->directory,&authority->pin.binding,authority->pin.guard)==OHC_R_FRESH);
    assert(ohc_on_demand_guard_bind_recovery(authority,&authority->pin.binding,&channel));
    assert(ohc_on_demand_guard_bind_stack(authority,&custody,work_live,&launcher));
    ohc_on_demand_guard guard={0};
    assert(ohc_on_demand_guard_begin_direct(&guard,&journal,&channel,authority,work_live,&launcher,
        exercise_owner?release_owner:stop_without_owner,OHC_N_ABSENT));
    assert(ohc_on_demand_guard_tick(&guard,false) && journal.last.state==OHC_N_RELEASE_STACK);
    if(deny) {
        assert(!ohc_on_demand_guard_tick(&guard,false) && journal.last.state==OHC_N_UNRESOLVED);
        assert(journal.last.stack_transport_blocked && journal.last.intent==OHC_N_LOAD_STACK+1);
        struct stat listener;
        assert(fstatat(authority->session.directory_fd,"stack.sock",&listener,AT_SYMLINK_NOFOLLOW)<0);
    } else {
        assert(ohc_on_demand_guard_tick(&guard,false) && journal.last.state==OHC_N_START);
        assert(!journal.last.stack_transport_blocked && journal.last.stack_child==OHC_R_RUNNING);
        if(exercise_owner) {
            assert(ohc_on_demand_guard_tick(&guard,false) && journal.last.state==OHC_N_ACTIVE);
            puts("PRODUCTION_OWNER_BOUND_RELEASED_TO_PINNED_RFCOMM_REQUEST");
            fflush(stdout);
        }
        assert(ohc_on_demand_guard_tick(&guard,true) && journal.last.state==OHC_N_WAIT_EXIT);
        if(!exercise_owner)
            assert(ohc_on_demand_guard_tick(&guard,true) && journal.last.state==OHC_N_WAIT_EXIT);
        assert(ohc_on_demand_guard_tick(&guard,true) && journal.last.state==OHC_N_RESTORE_STACK_ABSENT);
        assert(journal.last.stack_child==OHC_R_EXITED && !journal.last.intent);
    }
    ohc_recovery_journal_close(&journal);
    ohc_observer_channel_close(&channel);
    ohc_guard_exec_roles_close(&custody.roles);
    reaped(child);
    _exit(0);
}
int main(int argc,char **argv) {
    alarm(20);
    assert(argc==3 && geteuid()==0);
    const bool deny=!strcmp(argv[2],"deny"),maintenance=!strcmp(argv[2],"maintenance");
    const bool exercise_owner=!strcmp(argv[2],"bound") || maintenance;
    const int root=ohc_device_stack_open_root(maintenance,maintenance);
    const char *path=maintenance?OHC_DEVICE_STACK_MAINTENANCE_ROOT:OHC_DEVICE_STACK_ROOT;
    ohc_native_authority authority={.directory=open(argv[1],O_RDONLY|O_DIRECTORY|O_CLOEXEC),
        .owner_state=OHC_N_NOT_STARTED};
    assert(root>=0 && authority.directory>=0 && ohc_private_stack_session_create(&authority.session,root,path));
    close(root);
    const int64_t end=ohc_lease_now()+14000;
    int sync[2],issuer[2],lease[2];
    assert(!socketpair(AF_UNIX,SOCK_STREAM,0,sync) && !socketpair(AF_UNIX,SOCK_STREAM,0,issuer) && !socketpair(AF_UNIX,SOCK_STREAM,0,lease));
    const pid_t child=fork();assert(child>=0);
    if(!child) {
        close(sync[0]);close(issuer[0]);close(lease[0]);close(lease[1]);
        run_guard(sync[1],issuer[1],&authority,end,deny,exercise_owner);
    }
    close(sync[1]);close(issuer[1]);
    ohc_stack_issuer_offer offer={.tag=OHC_STACK_ISSUER_TAG};
    assert(ohc_stack_issuer_read(sync[0],&offer.roles.observer,sizeof(offer.roles.observer),end));
    assert(ohc_private_stack_identity_self(&offer.roles.issuer) && ohc_private_stack_peer_identity_read(sync[0],&offer.roles.guard));
    ohc_start_role_pin *pin=&offer.roles.transaction;
    pin->attempt=42;pin->guard[0]=1;
    ohc_launch_binding *launch=&pin->binding.launch;
    launch->generation=1;launch->policy_epoch=1;launch->connection=1;launch->deadline=end;launch->instance[0]=1;
    memcpy(launch->caller_token,offer.roles.issuer.token,sizeof(launch->caller_token));
    memcpy(launch->guard_token,offer.roles.guard.token,sizeof(launch->guard_token));
    pin->binding.video=(ohc_video_binding){.instance={1},.peer={1},.profile={1},.generation=1,.deadline=end};
    offer.roles.recovery_not_after=end+60000;
    authority.pin=*pin;
    assert(ohc_private_stack_session_export(&authority.session,&offer.session));
    ohc_lease_channel channel={.fd=lease[0],.generation=1,.deadline=end};
    ohc_start_role_issuer *roles=ohc_start_role_issuer_create(&authority,pin,&channel);
    assert(roles && ohc_stack_issuer_write(sync[0],&offer,sizeof(offer),end));
    if(deny)offer.roles.observer=offer.roles.issuer;
    ohc_start_trust_policy policy;
    assert(ohc_start_trust_policy_load(&policy));
    bool issued=false;
    while(!issued && ohc_lease_now()<end) {
        assert(ohc_stack_issuer_launch_turn(issuer[0],authority.directory,&offer,&policy,&authority,roles,&issued));
        usleep(1000);
    }
    assert(issued);
    reaped(child);
    close(sync[0]);close(issuer[0]);close(lease[1]);close(authority.directory);
    ohc_start_role_issuer_destroy(roles);
    assert(ohc_private_stack_session_close_empty(&authority.session));
    puts(deny?"PRODUCTION_LOAD_WRONG_ISSUER_OBSERVER_DENIED_BEFORE_TRANSPORT":"PRODUCTION_LOAD_LISTENER_READY_AND_UNLOAD_AFTER_INDEPENDENT_OFF");
    if(maintenance)puts("PRODUCTION_MAINTENANCE_NAMESPACE_OK;LEGACY_NAMESPACE_RETAINED");
    return 0;
}
#endif
