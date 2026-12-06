/* Read-only local Darwin kernel ABI fixture. No HCI or authority is linked. */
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
