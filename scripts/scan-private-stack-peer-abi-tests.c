/* Local Darwin identity and inert IPC fixture. No HCI or authority is linked. */
#define _DARWIN_C_SOURCE 1
#define main native_legacy_dispatch_main
#include "scan-private-stack-dispatch-tests.c"
#undef main
#include "../theos/scan-owner/ScanPrivateStackDaemonAdmission.h"
#include <assert.h>
#include <stdio.h>
#include <string.h>
#include <mach/mach.h>
#include <sys/socket.h>
#include <unistd.h>
#include <spawn.h>
#include <sys/wait.h>
#include <mach-o/dyld.h>
#include <stdlib.h>
/* The exec probe only starts another copy of this inert executable. The
 * independently retained parent self hash is compared after child readiness. */
static bool exec_io(int fd,void *buffer,size_t bytes,bool writing) {
    uint8_t *cursor=buffer;
    const int64_t deadline=ohc_private_stack_peer_now()+2000;
    while(bytes) {
        const int64_t now=ohc_private_stack_peer_now();
        if(now<0 || now>=deadline)return false;
        struct pollfd event={.fd=fd,.events=writing?POLLOUT:POLLIN};
        int result=poll(&event,1,(int)(deadline-now));
        if(result<0 && errno==EINTR)continue;
        if(result<=0 || !(event.revents & event.events))return false;
        ssize_t transferred=writing?write(fd,cursor,bytes):read(fd,cursor,bytes);
        if(transferred<0 && errno==EINTR)continue;
        if(transferred<=0)return false;
        cursor+=transferred;bytes-=(size_t)transferred;
    }
    return true;
}
static int exec_child(void) {
    alarm(8);
    char marker=0;
    ohc_private_stack_peer_identity self={0},parent={0};
    if(!exec_io(3,&marker,1,false) || marker!='P' ||
       !ohc_private_stack_identity_self(&self) ||
       !ohc_private_stack_peer_identity_read(3,&parent) ||
       parent.token[5]!=(uint32_t)getppid() ||
       memcmp(parent.code_hash,self.code_hash,sizeof(self.code_hash)) ||
       !exec_io(3,&self,sizeof(self),true))return 81;
    struct pollfd event={.fd=3,.events=POLLIN};
    if(poll(&event,1,2000)<=0 || read(3,&marker,1)!=0)return 82;
    close(3);
    return 0;
}
static bool owner_channel_work(void *context,const ohc_private_stack_role_pins *pins,int64_t now) {
    return context && !memcmp(context,pins,sizeof(*pins)) && now<pins->transaction.binding.launch.deadline;
}
static bool owner_channel_request(int fd,uint16_t type,uint16_t channel,const uint8_t *bytes,uint16_t size,void *context) {
    (void)context;
    return fd>=0 && ohc_private_stack_observer_request(type,channel,bytes,size);
}
static void actual_exec_identity(void) {
    char raw_path[4096],path[4096];uint32_t capacity=sizeof(raw_path);
    assert(!_NSGetExecutablePath(raw_path,&capacity) && realpath(raw_path,path));
    ohc_private_stack_peer_identity original={0},reported={0},actual={0};
    assert(ohc_private_stack_identity_self(&original));
    int pair[2];assert(!socketpair(AF_UNIX,SOCK_STREAM,0,pair));
    int parent=fcntl(pair[0],F_DUPFD_CLOEXEC,8),child=fcntl(pair[1],F_DUPFD_CLOEXEC,8);
    close(pair[0]);close(pair[1]);assert(parent>=8 && child>=8);
    int no_sigpipe=1;
    assert(!setsockopt(parent,SOL_SOCKET,SO_NOSIGPIPE,&no_sigpipe,sizeof(no_sigpipe)));
    assert(!setsockopt(child,SOL_SOCKET,SO_NOSIGPIPE,&no_sigpipe,sizeof(no_sigpipe)));
    char marker='P';assert(exec_io(parent,&marker,1,true));
    posix_spawn_file_actions_t actions;posix_spawnattr_t attributes;
    assert(!posix_spawn_file_actions_init(&actions));
    assert(!posix_spawnattr_init(&attributes));
    assert(!posix_spawnattr_setflags(&attributes,POSIX_SPAWN_CLOEXEC_DEFAULT));
    assert(!posix_spawn_file_actions_adddup2(&actions,child,3));
    char *const arguments[]={path,"--exec-child",NULL};
    char *const environment[]={NULL};pid_t pid=-1;
    int spawned=posix_spawn(&pid,path,&actions,&attributes,arguments,environment);
    posix_spawn_file_actions_destroy(&actions);posix_spawnattr_destroy(&attributes);
    close(child);assert(!spawned && pid>0);
    bool valid=exec_io(parent,&reported,sizeof(reported),false) &&
        ohc_private_stack_peer_identity_read(parent,&actual) &&
        ohc_private_stack_peer_identity_equal(&reported,&actual) &&
        actual.token[5]==(uint32_t)pid &&
        memcmp(actual.code_hash,original.code_hash,sizeof(actual.code_hash))==0 &&
        ohc_private_stack_peer_identity_matches(parent,&actual);
    if(valid) {
        ohc_private_stack_peer_identity wrong=actual;wrong.token[7]^=0x400;
        valid=!ohc_private_stack_peer_identity_matches(parent,&wrong);
        wrong=actual;wrong.code_hash[0]^=1;
        valid=valid && !ohc_private_stack_peer_identity_matches(parent,&wrong);
        ohc_private_stack_role_pins pins={.issuer=original,.guard=original,.daemon=original,.observer=original,
            .transaction={.attempt=7,.guard={1}}};
        const int64_t end=ohc_private_stack_peer_now()+1000;
        pins.transaction.binding.launch=(ohc_launch_binding){.generation=3,.connection=4,.policy_epoch=5,.deadline=end};
        pins.transaction.binding.video=(ohc_video_binding){.generation=3,.deadline=end};
        memcpy(pins.transaction.binding.launch.guard_token,original.token,sizeof(original.token));
        ohc_private_stack_owner_channel tx={0},rx={0};
        int owner_link[2];assert(!socketpair(AF_UNIX,SOCK_STREAM,0,owner_link));
        assert(ohc_private_stack_owner_channel_adopt(&tx,owner_link[0],&pins,original.code_hash,true));
        assert(ohc_private_stack_owner_channel_adopt(&rx,owner_link[1],&pins,original.code_hash,false));
        int guard[2];assert(!socketpair(AF_UNIX,SOCK_STREAM,0,guard));
        ohc_private_stack_daemon_admission admission={0};
        const ohc_private_stack_role_source source={.live=owner_channel_work,.owner_request=owner_channel_request,.context=&pins};
        assert(ohc_private_stack_daemon_admission_begin_with_owner_channel(&admission,guard[1],&pins,source,&rx));
        assert(ohc_private_stack_peer_role(parent,&admission.roles)==OHC_PRIVATE_STACK_DENIED);
        ohc_private_stack_peer_identity delivered={0};
        assert(ohc_private_stack_owner_channel_lookup(&rx,&pins,&delivered)==OHC_STACK_OWNER_PENDING);
        ohc_recovery_journal journal={.writable=true,.last={.binding=pins.transaction.binding,
            .guard_incarnation={1},.state=OHC_N_START,.intent=OHC_N_START_ORIGINAL+1,.child=OHC_R_SPAWN_INTENT,
            .absent_baseline_query=1,.stack_child=OHC_R_RUNNING,.stack_session_inode=2,.stack_endpoint_inode=3}};
        assert(ohc_private_stack_owner_channel_publish(&tx,&pins.transaction,&journal,pid,parent));
        assert(ohc_private_stack_owner_channel_receipt(&tx)==OHC_STACK_OWNER_PENDING);
        assert(ohc_private_stack_daemon_admission_refresh(&admission));
        assert(ohc_private_stack_owner_channel_receipt(&tx)==OHC_STACK_OWNER_BOUND);
        assert(ohc_private_stack_owner_channel_lookup(&rx,&pins,&delivered)==OHC_STACK_OWNER_BOUND);
        assert(ohc_private_stack_peer_identity_equal(&actual,&delivered));
        const uint8_t probe[]={1,0xf4,0};
        assert(ohc_private_stack_peer_owner_request(parent,1,0,probe,sizeof(probe),&admission.roles));
        ohc_private_stack_owner_channel_close(&tx);
        assert(ohc_private_stack_owner_channel_lookup(&rx,&pins,&delivered)==OHC_STACK_OWNER_REVOKED);
        assert(!ohc_private_stack_peer_owner_request(parent,1,0,probe,sizeof(probe),&admission.roles));
        ohc_private_stack_daemon_admission_revoke(&admission);close(guard[0]);close(guard[1]);
        puts("SCAN_PRIVATE_STACK_OWNER_CHANNEL_DARWIN_OK;EXEC_CHILD_PIN;KERNEL_ISSUER;EOF_REVOKE;NO_RADIO");
    }
    close(parent);int status=0;pid_t reaped;
    do {reaped=waitpid(pid,&status,0);} while(reaped<0 && errno==EINTR);
    assert(reaped==pid && WIFEXITED(status) && WEXITSTATUS(status)==0 && valid);
    puts("SCAN_PRIVATE_STACK_EXEC_IDENTITY_OK;DIRECT_CHILD;PINNED_CODE_HASH;FULL_TOKEN;EOF_REAP;NO_RADIO");
}
static bool issuer_live=true;
static ohc_private_stack_role_pins issuer_pins;
static bool original_source(void *context,const ohc_private_stack_role_pins *pins,int64_t now) {
    return context==&issuer_pins && issuer_live &&
        now<issuer_pins.transaction.binding.launch.deadline && !memcmp(pins,&issuer_pins,sizeof(*pins));
}
static void actual_bound_parser(const ohc_private_stack_peer_identity *identity,const char *mode) {
    issuer_pins=(ohc_private_stack_role_pins){.issuer=*identity,.guard=*identity,
        .daemon=*identity,.observer=*identity};
    issuer_pins.transaction.attempt=1;issuer_pins.transaction.guard[0]=1;
    issuer_pins.transaction.binding.launch.deadline=ohc_private_stack_peer_now()+1000;
    memcpy(issuer_pins.transaction.binding.launch.guard_token,identity->token,sizeof(identity->token));
    int guard[2];assert(!socketpair(AF_UNIX,SOCK_STREAM,0,guard));
    assert(write(guard[0],"P",1)==1);char ready;assert(read(guard[1],&ready,1)==1);
    const ohc_private_stack_role_source source={.live=original_source,.context=&issuer_pins};
    ohc_private_stack_daemon_admission rejected={0};
    ohc_private_stack_role_pins wrong=issuer_pins;wrong.daemon.code_hash[0]^=1;
    assert(!ohc_private_stack_daemon_admission_begin(&rejected,guard[1],&wrong,source));
    assert(!ohc_private_stack_daemon_admission_begin(&rejected,guard[1],&issuer_pins,source));
    rejected=(ohc_private_stack_daemon_admission){0};wrong=issuer_pins;wrong.guard.code_hash[0]^=1;
    assert(!ohc_private_stack_daemon_admission_begin(&rejected,guard[1],&wrong,source));
    ohc_private_stack_daemon_admission admission={0};
    assert(ohc_private_stack_daemon_admission_begin(&admission,guard[1],&issuer_pins,source));
    ohc_private_stack_peer_roles *roles=&admission.roles;
    btstack_run_loop_init(btstack_run_loop_posix_get_instance());
    socket_connection_init();socket_connection_register_packet_callback(receive_packet);
    int sender,receiver;connection_t *connection=stream(&sender,&receiver);
    assert(ohc_private_stack_peer_daemon(receiver,identity->token[5],
        issuer_pins.transaction.binding.launch.deadline,roles));
    const uint8_t state[]={1,0,0,0,3,0,1,0xf4,0};
    park=true;
    assert(write(sender,state,sizeof(state))==(ssize_t)sizeof(state));tick(connection);tick(connection);
    assert(dispatched==1 && !opened && !closed && socket_connection_has_parked_connections());
    if(!strcmp(mode,"eof")){close(guard[0]);guard[0]=-1;}
    else if(!strcmp(mode,"input"))assert(write(guard[0],"X",1)==1);
    else if(!strcmp(mode,"revoke"))ohc_private_stack_daemon_admission_revoke(&admission);
    else issuer_live=false;
    if(!strcmp(mode,"idle")) {
        assert(!ohc_private_stack_daemon_admission_refresh(&admission) && !roles->active);
        issuer_live=true;
        assert(!ohc_private_stack_daemon_admission_refresh(&admission));
        puts("SCAN_PRIVATE_STACK_IDLE_REVOCATION_OK;NO_CLIENT_REQUEST;PERMANENT;NO_RADIO");
    }
    socket_connection_retry_parked();
    assert(!roles->active && !connections && !parked && !opened && !closed);
    assert(!ohc_private_stack_client_admission_allows(guard[1]));
    if(guard[0]>=0)close(guard[0]);
    close(guard[1]);
    puts("SCAN_PRIVATE_STACK_DAEMON_LIFECYCLE_OK;PINNED_SELF_AND_GUARD;PARKED_CANCELLATION;NO_RADIO");
    assert(fcntl(receiver,F_GETFD)<0 && errno==EBADF);close(sender);
    puts("SCAN_PRIVATE_STACK_NATIVE_BOUND_PARSER_OK;REAL_KERNEL_IDENTITY_AND_PARSER;SYNTHETIC_ISSUER;NO_RADIO");
}
int main(int argc,char **argv) {
    if(argc==2 && !strcmp(argv[1],"--exec-child"))return exec_child();
    if(argc==2 && !strcmp(argv[1],"exec")){actual_exec_identity();return 0;}
    audit_token_t token={{0}};
    mach_msg_type_number_t count=TASK_AUDIT_TOKEN_COUNT;
    assert(task_info(mach_task_self(),TASK_AUDIT_TOKEN,(task_info_t)&token,&count)==KERN_SUCCESS &&
        count==TASK_AUDIT_TOKEN_COUNT);
    ohc_private_stack_peer_identity original={0},peer={0},stale={0};
    assert(ohc_private_stack_identity_from_token(token.val,&original));
    assert(original.token[5]==(uint32_t)getpid() && original.token[7]);
    int pair[2];assert(!socketpair(AF_UNIX,SOCK_STREAM,0,pair));
    assert(write(pair[0],"P",1)==1);char ready;assert(read(pair[1],&ready,1)==1 && ready=='P');
    assert(ohc_private_stack_peer_identity_read(pair[1],&peer));
    assert(ohc_private_stack_peer_identity_equal(&peer,&original));
    assert(ohc_private_stack_peer_identity_matches(pair[1],&original));
    stale=original;stale.code_hash[0]^=1;
    assert(!ohc_private_stack_peer_identity_matches(pair[1],&stale));
    for(unsigned i=0;i<8;i++) {
        stale=original;stale.token[i]++;
        assert(!ohc_private_stack_peer_identity_matches(pair[1],&stale));
    }
    uint32_t wrong[8];memcpy(wrong,token.val,sizeof(wrong));wrong[7]++;
    peer=original;
    assert(!ohc_private_stack_identity_from_token(wrong,&peer));
    assert(!memcmp(&peer,&(ohc_private_stack_peer_identity){0},sizeof(peer)));
    wrong[5]=0;
    assert(!ohc_private_stack_identity_from_token(wrong,&peer));
    assert(!ohc_private_stack_peer_identity_read(-1,&peer));
    assert(!memcmp(&peer,&(ohc_private_stack_peer_identity){0},sizeof(peer)));
    close(pair[0]);close(pair[1]);
    assert(ohc_private_stack_identity_self(&peer));
    assert(ohc_private_stack_peer_identity_equal(&original,&peer));
    actual_bound_parser(&original,argc==2?argv[1]:"issuer");
    puts("SCAN_PRIVATE_STACK_PEER_ABI_OK;LOCAL_PEERTOKEN;CSOPS_AUDITTOKEN;STALE_INCARNATION_DENIED;READ_ONLY");
    return 0;
}
