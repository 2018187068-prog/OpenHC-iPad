#define _DARWIN_C_SOURCE 1
#if defined(__linux__) && !defined(_POSIX_C_SOURCE)
#define _POSIX_C_SOURCE 200809L
#endif
#include "ScanOwnerExecRelease.h"
#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>

#define OHC_OWNER_RELEASE_WINDOW_MS 2000
#ifdef OHC_OWNER_EXEC_CONFIG_CUSTODY
#include "ScanOwnerExecConfig.h"
#include <sys/wait.h>
#include <sys/stat.h>
#include "ScanPrivateDescriptors.h"
#endif

static bool exchange(int fd,void *receive,const void *send_bytes,size_t size,int64_t end,
    bool (*live)(void *),void *context) {
#ifdef __APPLE__
    const int flags=MSG_DONTWAIT;
#else
    const int flags=MSG_DONTWAIT|MSG_NOSIGNAL;
#endif
    uint8_t *destination=receive;
    const uint8_t *source=send_bytes;
    int64_t previous=0;
    while(size) {
        const int64_t now=ohc_lease_now();
        if(now<previous || now>=end || (live && !live(context)))return false;
        previous=now;
        struct pollfd wait={.fd=fd,.events=source?POLLOUT:POLLIN};
        const int turn=poll(&wait,1,end-now>20?20:(int)(end-now));
        if(!turn || (turn<0 && errno==EINTR))continue;
        if(turn<0)return false;
        const int64_t ready=ohc_lease_now();
        if(ready<previous || ready>=end || (live && !live(context)))return false;
        previous=ready;
        ssize_t got=source?send(fd,source,size,flags):recv(fd,destination,size,MSG_DONTWAIT);
        if(got<0 && (errno==EINTR || errno==EAGAIN || errno==EWOULDBLOCK))continue;
        if(got<=0)return false;
        if(source)source+=got;
        else destination+=got;
        size-=(size_t)got;
    }
    const int64_t checked=ohc_lease_now();
    return checked>=previous && checked<end && (!live || live(context));
}

static bool transfer(int fd,char expected,bool sending,int64_t end,bool (*live)(void *),void *context) {
    char byte=expected;
    return exchange(fd,sending?NULL:&byte,sending?&byte:NULL,1,end,live,context) && byte==expected;
}
#ifndef OHC_OWNER_EXEC_IMPORT
static int64_t cutoff(int64_t start,int64_t original) {
    if(start<0 || start>=original)return -1;
    return original-start>OHC_OWNER_RELEASE_WINDOW_MS?start+OHC_OWNER_RELEASE_WINDOW_MS:original;
}
#endif
#ifdef OHC_OWNER_EXEC_CONFIG_CUSTODY
static bool configure_socket(int fd) {
    if(fcntl(fd,F_SETFD,FD_CLOEXEC))return false;
#ifdef __APPLE__
    int enabled=1;
    if(setsockopt(fd,SOL_SOCKET,SO_NOSIGPIPE,&enabled,sizeof(enabled)))return false;
#endif
    return true;
}
#endif

#ifdef OHC_START_GUARD_ROLES
static bool child_live(pid_t child) {
    siginfo_t result={0};
    return child>0 && waitid(P_PID,(id_t)child,&result,WEXITED|WNOHANG|WNOWAIT)==0 && !result.si_pid;
}

static bool offer_config(ohc_native_authority *authority,const ohc_recovery_journal *journal,
    pid_t child,int fd,int64_t end,const ohc_owner_release_source *source) {
    ohc_owner_exec_config_header header={0};
    const ohc_config_record *record=NULL;
    ohc_private_stack_peer_identity owner={0};
    if(!configure_socket(fd) || !child_live(child) ||
       !transfer(fd,'R',false,end,source->live,source->context) || !ohc_private_stack_peer_identity_read(fd,&owner) ||
       owner.token[5]!=(uint32_t)child || !child_live(child) ||
       !ohc_private_stack_owner_channel_can_publish(source->channel,&source->pin,journal) ||
       !ohc_device_guard_owner_config_offer(authority,journal,&header,owner.code_hash,
           &source->channel->daemon,&record))return false;
    /* The second transfer borrows the Guard's original record without making another copy. */
    return exchange(fd,NULL,&header,sizeof(header),end,source->live,source->context) &&
        exchange(fd,NULL,record->bytes,record->size,end,source->live,source->context) &&
        transfer(fd,'C',false,end,source->live,source->context) && child_live(child) &&
        ohc_private_stack_peer_identity_matches(fd,&owner);
}
#endif

#ifndef OHC_OWNER_EXEC_IMPORT
bool ohc_owner_exec_release_guard(ohc_native_authority *a,const ohc_recovery_journal *j,
    pid_t child,int fd,int64_t deadline,bool *definitely_unsent,void *context) {
    if(!definitely_unsent)return false;
    *definitely_unsent=true;
    const int64_t end=cutoff(ohc_lease_now(),deadline);
    ohc_owner_release_source s={0};
    if(context || !a || !j || fd<0 || child<=0 || end<0 || !j->writable || j->failed ||
       j->last.binding.launch.deadline!=deadline || j->last.state!=OHC_N_START || j->last.revoked ||
       j->last.intent!=OHC_N_START_ORIGINAL+1 || j->last.child!=OHC_R_SPAWN_INTENT ||
       !ohc_native_authority_owner_release_source(a,j,&s) || !s.channel || !s.live ||
       !ohc_native_bindings_equal(&s.pin.binding,&j->last.binding) ||
       memcmp(s.pin.guard,j->last.guard_incarnation,sizeof(s.pin.guard)))return false;
#ifdef OHC_START_GUARD_ROLES
    if(s.live(s.context) && ohc_lease_now()<end &&
       ohc_private_stack_owner_channel_can_publish(s.channel,&s.pin,j) &&
       offer_config(a,j,child,fd,end,&s) &&
       ohc_private_stack_owner_channel_release(s.channel,&s.pin,j,child,fd,end,s.live,s.context,definitely_unsent)) {
        /* Keep the peer socket open until Owner reauthenticates after G. */
        if(transfer(fd,'A',false,end,s.live,s.context) && child_live(child))return true;
    }
#else
    if(transfer(fd,'R',false,end,s.live,s.context))
        return ohc_private_stack_owner_channel_release(s.channel,&s.pin,j,child,fd,end,s.live,s.context,definitely_unsent);
#endif
    ohc_private_stack_owner_channel_close(s.channel);
    return false;
}
#endif

#ifdef OHC_OWNER_EXEC_IMPORT
bool ohc_owner_exec_receive_config(int fd,ohc_owner_exec_config_header *header,
    ohc_config_record *record,ohc_private_stack_peer_identity *guard_out,
    ohc_private_stack_peer_identity *caller_out) {
    *guard_out=(ohc_private_stack_peer_identity){0};
    *caller_out=(ohc_private_stack_peer_identity){0};
    *header=(ohc_owner_exec_config_header){0};
    fe35_bridge_input_wipe(record,sizeof(*record));
    const int64_t started=ohc_lease_now();
    if(fd<0 || started<0 || started>INT64_MAX-OHC_OWNER_RELEASE_WINDOW_MS)return false;
    int64_t end=started+OHC_OWNER_RELEASE_WINDOW_MS;
    ohc_start_trust_policy policy;
    ohc_private_stack_peer_identity self,guard,caller;
    fe35_bridge_input checked={0};
    bool ok=false;
    if(!configure_socket(fd) || !ohc_start_trust_policy_load(&policy) ||
       !ohc_start_trust_policy_has_receiver_config(&policy) ||
       !ohc_private_stack_identity_self(&self) ||
       memcmp(self.code_hash,policy.hash[OHC_START_OWNER],sizeof(self.code_hash)) ||
       !ohc_private_stack_peer_identity_read(fd,&guard) || guard.token[5]!=(uint32_t)getppid() ||
       memcmp(guard.code_hash,policy.hash[OHC_START_GUARD],sizeof(guard.code_hash)) ||
       !transfer(fd,'R',true,end,NULL,NULL) || !exchange(fd,header,NULL,sizeof(*header),end,NULL,NULL))goto done;
    const ohc_guard_provision_pins *pins=&header->pins;
    const int64_t received=ohc_lease_now();
    const int64_t original_deadline=pins->binding.launch.deadline;
    if(received<started || header->version!=OHC_OWNER_EXEC_CONFIG_VERSION ||
       !header->record_size || header->record_size>sizeof(record->bytes) ||
       !ohc_guard_provision_pins_valid(pins,received) ||
       original_deadline!=(int64_t)(header->deadline_ns/UINT64_C(1000000)) ||
       policy.epoch!=pins->binding.launch.policy_epoch ||
       memcmp(policy.receiver_config_digest,header->receiver_config_digest,sizeof(header->receiver_config_digest)) ||
       !header->stack_session.inode || !header->stack_endpoint_inode ||
       !ohc_private_stack_peer_identity_valid(&header->stack_daemon) ||
       header->stack_daemon.token[5]==guard.token[5] || header->stack_daemon.token[5]==self.token[5] ||
       memcmp(header->stack_daemon.code_hash,policy.hash[OHC_START_BTDAEMON],sizeof(header->stack_daemon.code_hash)) ||
       !policy.has_media_parameters ||
       memcmp(policy.media_peer,pins->binding.video.peer,sizeof(policy.media_peer)) ||
       memcmp(policy.media_profile,pins->binding.video.profile,sizeof(policy.media_profile)) ||
       memcmp(guard.token,pins->binding.launch.guard_token,sizeof(guard.token)) ||
       !ohc_private_stack_identity_from_token(pins->binding.launch.caller_token,&caller) ||
       memcmp(caller.code_hash,policy.hash[OHC_START_UI],sizeof(caller.code_hash)))goto done;
    for(unsigned i=0;i<3;i++) {
        const int role=(int)i+3;
        struct stat socket;
        if(!ohc_private_connected_stream(role) || fstat(role,&socket) ||
           (uint64_t)socket.st_dev!=header->roles[i].device ||
           (uint64_t)socket.st_ino!=header->roles[i].inode || fcntl(role,F_SETFD,FD_CLOEXEC))goto done;
    }
    if(original_deadline<end)end=original_deadline;
    record->size=header->record_size;
    ok=exchange(fd,record->bytes,NULL,record->size,end,NULL,NULL) &&
        fe35_bridge_input_decode(record->bytes,record->size,&checked) &&
        fe35_bridge_input_shape_valid(&checked) && ohc_private_stack_peer_identity_matches(fd,&guard) &&
        transfer(fd,'C',true,end,NULL,NULL) && transfer(fd,'G',false,end,NULL,NULL) &&
        guard.token[5]==(uint32_t)getppid() && ohc_private_stack_peer_identity_matches(fd,&guard);
    const int64_t finished=ohc_lease_now();
    ok=ok && finished>=received && finished<end && transfer(fd,'A',true,end,NULL,NULL);
done:
    fe35_bridge_input_wipe(&checked,sizeof(checked));
    if(ok) {
        *guard_out=guard;
        *caller_out=caller;
    } else {
        *header=(ohc_owner_exec_config_header){0};
        fe35_bridge_input_wipe(record,sizeof(*record));
    }
    return ok;
}
#elif !defined(OHC_START_GUARD_ROLES)
bool ohc_owner_exec_wait_release(ohc_native_authority *a,const ohc_native_binding *b,int fd) {
    if(fd<0)return false;
    ohc_native_binding current;
    ohc_private_stack_peer_identity expected={0};
    const int64_t end=b?cutoff(ohc_lease_now(),b->launch.deadline):-1;
    bool ok=a && end>=0 && fcntl(fd,F_SETFD,FD_CLOEXEC)==0 &&
        ohc_native_authority_binding(a,&current) && ohc_native_bindings_equal(b,&current) &&
        ohc_native_authority_owner_release_guard(a,b,&expected) &&
        !memcmp(expected.token,b->launch.guard_token,sizeof(expected.token)) &&
        ohc_private_stack_peer_identity_matches(fd,&expected);
#ifdef __APPLE__
    int one=1;
    if(ok)ok=!setsockopt(fd,SOL_SOCKET,SO_NOSIGPIPE,&one,sizeof(one));
#endif
    if(ok)ok=transfer(fd,'R',true,end,NULL,NULL) && transfer(fd,'G',false,end,NULL,NULL) &&
        ohc_private_stack_peer_identity_matches(fd,&expected) &&
        ohc_native_authority_binding(a,&current) && ohc_native_bindings_equal(b,&current) && ohc_lease_now()<end;
    close(fd);
    return ok;
}
#endif
