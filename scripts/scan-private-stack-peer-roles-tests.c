/* Synthetic issuer and kernel facts drive the actual admission/parser code.
 * This separately linked executable has no Darwin identity or radio backend. */
#define main legacy_dispatch_main
#include "scan-private-stack-dispatch-tests.c"
#undef main
#include "../theos/scan-owner/ScanPrivateStackPeerRoles.h"
static ohc_private_stack_role_pins original;
static ohc_private_stack_peer_identity kernel_peer;
static int64_t clock_now=100;
static bool source_live=true,read_ok=true,expire_in_read,expire_in_source,expire_in_request;
int64_t ohc_private_stack_peer_now(void) {return clock_now;}
bool ohc_private_stack_peer_identity_read(int fd,ohc_private_stack_peer_identity *out) {
    *out=(ohc_private_stack_peer_identity){0};
    if(expire_in_read)clock_now=original.transaction.binding.launch.deadline;
    if(fd<0 || !read_ok)return false;
    *out=kernel_peer;return true;
}
static bool original_live(void *context,const ohc_private_stack_role_pins *pins,int64_t now) {
    assert(context==&original);
    if(expire_in_source)clock_now=original.transaction.binding.launch.deadline;
    return source_live && now<original.transaction.binding.launch.deadline &&
        !memcmp(pins,&original,sizeof(original));
}
static bool owner_request(int fd,uint16_t type,uint16_t channel,const uint8_t *bytes,uint16_t length,
    void *context) {
    assert(context==&original);
    if(expire_in_request)clock_now=original.transaction.binding.launch.deadline;
    return fd>=0 && ohc_private_stack_observer_request(type,channel,bytes,length);
}
static bool recovery_source(void *context,const ohc_private_stack_role_pins *pins,int64_t now) {
    return context==&original && !source_live && now<original.recovery_not_after &&
        !memcmp(pins,&original,sizeof(original));
}
static ohc_private_stack_peer_identity identity(unsigned pid) {
    ohc_private_stack_peer_identity value={.token={1,0,0,0,0,pid,7,1},.code_hash={9}};
    return value;
}
static ohc_private_stack_peer_roles begin(void) {
    ohc_private_stack_peer_roles roles={0};
    assert(ohc_private_stack_peer_roles_begin(&roles,&original,
        (ohc_private_stack_role_source){.live=original_live,.owner_request=owner_request,.context=&original}));
    return roles;
}
static void policy(void) {
    const uint8_t state[]={1,0xf4,0};
    ohc_private_stack_peer_roles roles=begin();
    kernel_peer=original.daemon;
    assert(ohc_private_stack_peer_daemon(7,14,900,&roles));
    assert(!ohc_private_stack_peer_daemon(7,15,900,&roles));
    assert(!ohc_private_stack_peer_daemon(7,14,100,&roles));
    kernel_peer.token[7]++;
    assert(!ohc_private_stack_peer_daemon(7,14,900,&roles));
    kernel_peer=original.observer;
    assert(ohc_private_stack_peer_role(7,&roles)==OHC_PRIVATE_STACK_OBSERVER);
    assert(!ohc_private_stack_peer_owner_request(7,1,0,state,3,&roles));
    for(unsigned i=0;i<8;i++) {
        kernel_peer=original.observer;kernel_peer.token[i]^=0x400;
        assert(ohc_private_stack_peer_role(7,&roles)==OHC_PRIVATE_STACK_DENIED && roles.active);
    }
    kernel_peer=original.observer;kernel_peer.code_hash[19]++;
    assert(ohc_private_stack_peer_role(7,&roles)==OHC_PRIVATE_STACK_DENIED);
    kernel_peer=original.owner;
    assert(ohc_private_stack_peer_role(7,&roles)==OHC_PRIVATE_STACK_OWNER);
    assert(ohc_private_stack_peer_owner_request(7,1,0,state,3,&roles));
    read_ok=false;assert(ohc_private_stack_peer_role(7,&roles)==OHC_PRIVATE_STACK_DENIED);read_ok=true;
    expire_in_request=true;
    assert(!ohc_private_stack_peer_owner_request(7,1,0,state,3,&roles) && !roles.active);
    expire_in_request=false;clock_now=100;
    assert(ohc_private_stack_peer_role(7,&roles)==OHC_PRIVATE_STACK_DENIED);
    assert(!ohc_private_stack_peer_roles_begin(&roles,&original,
        (ohc_private_stack_role_source){.live=original_live,.owner_request=owner_request,.context=&original}));
    roles=begin();clock_now=99;
    assert(ohc_private_stack_peer_role(7,&roles)==OHC_PRIVATE_STACK_DENIED && !roles.active);
    clock_now=100;roles=begin();expire_in_read=true;
    assert(ohc_private_stack_peer_role(7,&roles)==OHC_PRIVATE_STACK_DENIED && !roles.active);
    expire_in_read=false;clock_now=100;roles=begin();source_live=false;
    assert(ohc_private_stack_peer_role(7,&roles)==OHC_PRIVATE_STACK_DENIED && !roles.active);
    source_live=true;clock_now=100;roles=begin();original.issuer.token[7]++;
    assert(ohc_private_stack_peer_role(7,&roles)==OHC_PRIVATE_STACK_DENIED && !roles.active);
    original.issuer.token[7]--;roles=begin();original.transaction.guard[0]++;
    assert(ohc_private_stack_peer_role(7,&roles)==OHC_PRIVATE_STACK_DENIED && !roles.active);
    original.transaction.guard[0]--;roles=begin();original.transaction.attempt++;
    assert(ohc_private_stack_peer_role(7,&roles)==OHC_PRIVATE_STACK_DENIED && !roles.active);
    original.transaction.attempt--;expire_in_source=true;roles=(ohc_private_stack_peer_roles){0};
    assert(!ohc_private_stack_peer_roles_begin(&roles,&original,
        (ohc_private_stack_role_source){.live=original_live,.owner_request=owner_request,.context=&original}));
    expire_in_source=false;clock_now=100;
    ohc_private_stack_role_pins malformed=original;
    malformed.owner=malformed.observer;roles=(ohc_private_stack_peer_roles){0};
    assert(!ohc_private_stack_peer_roles_begin(&roles,&malformed,
        (ohc_private_stack_role_source){.live=original_live,.owner_request=owner_request,.context=&original}));
    malformed=original;malformed.guard.token[7]++;roles=(ohc_private_stack_peer_roles){0};
    assert(!ohc_private_stack_peer_roles_begin(&roles,&malformed,
        (ohc_private_stack_role_source){.live=original_live,.owner_request=owner_request,.context=&original}));
    clock_now=100;original.recovery_not_after=2000;
    roles=(ohc_private_stack_peer_roles){0};
    assert(ohc_private_stack_peer_roles_begin(&roles,&original,
        (ohc_private_stack_role_source){.live=original_live,.owner_request=owner_request,
            .context=&original,.recovery_live=recovery_source}));
    clock_now=1000;source_live=false;kernel_peer=original.observer;
    assert(ohc_private_stack_peer_role(7,&roles)==OHC_PRIVATE_STACK_OBSERVER && roles.work_revoked);
    kernel_peer=original.owner;
    assert(ohc_private_stack_peer_role(7,&roles)==OHC_PRIVATE_STACK_DENIED && roles.active);
    assert(!ohc_private_stack_peer_owner_request(7,1,0,state,3,&roles));
    kernel_peer=original.daemon;
    assert(ohc_private_stack_peer_daemon(7,14,1500,&roles));
    clock_now=2000;kernel_peer=original.observer;
    assert(ohc_private_stack_peer_role(7,&roles)==OHC_PRIVATE_STACK_DENIED && !roles.active);
    original.recovery_not_after=0;clock_now=100;source_live=true;
    roles=begin();assert(ohc_private_stack_peer_roles_refresh(&roles));
    clock_now=1000;
    assert(!ohc_private_stack_peer_roles_refresh(&roles) && !roles.active);
    clock_now=100;
    assert(!ohc_private_stack_peer_roles_refresh(&roles));
    roles=begin();source_live=false;
    assert(!ohc_private_stack_peer_roles_refresh(&roles) && !roles.active);
    source_live=true;
    assert(!ohc_private_stack_peer_roles_refresh(&roles));
    puts("SCAN_PRIVATE_STACK_IDLE_DEADLINE_OK;NO_CLIENT_REQUEST;REVOCATION_LATCHED");
    puts("SCAN_PRIVATE_STACK_RECOVERY_ROLE_OK;OWNER_FENCED;OBSERVER_BOUNDED;ORIGINAL_CUTOFF");
    puts("SCAN_PRIVATE_STACK_PEER_ROLES_OK;FULL_TOKEN_HASH;ORIGINAL_ISSUER_GUARD;DEADLINE_LATCHED;SYNTHETIC_AUTHORITY");
}
static ohc_stack_owner_state late_state;
static ohc_private_stack_peer_identity late_identity;
static bool expire_during_late_lookup;
static unsigned late_reads;
static ohc_stack_owner_state late_lookup(void *context,const ohc_private_stack_role_pins *pins,
    ohc_private_stack_peer_identity *out) {
    assert(context==&original && !memcmp(pins,&original,sizeof(original)));
    late_reads++;
    if(expire_during_late_lookup)clock_now=original.transaction.binding.launch.deadline;
    *out=late_identity;
    return late_state;
}
static void late_policy(void) {
    const uint8_t state[]={1,0xf4,0};
    const ohc_private_stack_peer_identity expected=original.owner;
    const ohc_private_stack_role_source source={.live=original_live,.owner_request=owner_request,
        .context=&original,.owner_identity=late_lookup,.recovery_live=recovery_source};
    original.recovery_not_after=2000;
    ohc_private_stack_peer_roles roles={0};
    assert(!ohc_private_stack_peer_roles_begin(&roles,&original,source)); /* no predeclared PID */
    original.owner=(ohc_private_stack_peer_identity){0};
    for(unsigned mode=0;mode<5;mode++) {
        roles=(ohc_private_stack_peer_roles){0};late_state=OHC_STACK_OWNER_PENDING;late_reads=0;
        clock_now=100;source_live=true;
        assert(ohc_private_stack_peer_roles_begin(&roles,&original,source));
        kernel_peer=original.observer;
        assert(ohc_private_stack_peer_role(7,&roles)==OHC_PRIVATE_STACK_OBSERVER && !late_reads);
        kernel_peer=expected;
        assert(ohc_private_stack_peer_role(7,&roles)==OHC_PRIVATE_STACK_DENIED && late_reads==1);
        assert(!roles.owner_revoked && !ohc_private_stack_peer_identity_valid(&roles.late_owner));
        late_identity=mode==3?original.guard:expected;
        late_state=OHC_STACK_OWNER_BOUND;
        if(mode==4) {
            expire_during_late_lookup=true;
            assert(ohc_private_stack_peer_role(7,&roles)==OHC_PRIVATE_STACK_DENIED);
            expire_during_late_lookup=false;
            assert(!ohc_private_stack_peer_identity_valid(&roles.late_owner));
            continue;
        }
        if(mode!=3) {
            kernel_peer.token[7]++; /* same PID, wrong incarnation does not become owner */
            assert(ohc_private_stack_peer_role(7,&roles)==OHC_PRIVATE_STACK_DENIED);
            kernel_peer=expected;
            assert(ohc_private_stack_peer_owner_request(7,1,0,state,3,&roles));
            if(mode==0)late_identity.code_hash[1]^=1;
            else if(mode==1)late_state=OHC_STACK_OWNER_PENDING;
            else late_state=OHC_STACK_OWNER_REVOKED;
        }
        assert(!ohc_private_stack_peer_owner_request(7,1,0,state,3,&roles) && roles.owner_revoked);
        late_state=OHC_STACK_OWNER_BOUND;late_identity=expected;
        assert(!ohc_private_stack_peer_owner_request(7,1,0,state,3,&roles));
        kernel_peer=original.observer;
        assert(ohc_private_stack_peer_role(7,&roles)==OHC_PRIVATE_STACK_OBSERVER);
    }
    puts("SCAN_PRIVATE_STACK_LATE_OWNER_OK=5;NO_PEER_DERIVED_PIN;NONRENEWABLE;OBSERVER_INDEPENDENT");
}
int main(int argc,char **argv) {
    (void)argv;
    original=(ohc_private_stack_role_pins){.issuer=identity(10),.guard=identity(11),
        .daemon=identity(14),.observer=identity(12),.owner=identity(13)};
    original.transaction.attempt=1;original.transaction.guard[0]=1;
    original.transaction.binding.launch.deadline=1000;
    memcpy(original.transaction.binding.launch.guard_token,original.guard.token,sizeof(original.guard.token));
    if(argc==2){policy();late_policy();return 0;}
    assert(argc==1);
    ohc_private_stack_peer_roles roles=begin();kernel_peer=original.observer;
    btstack_run_loop_init(btstack_run_loop_posix_get_instance());
    socket_connection_init();socket_connection_register_packet_callback(receive_packet);
    assert(ohc_private_stack_client_admission_install_roles(ohc_private_stack_peer_role,
        ohc_private_stack_peer_owner_request,&roles));
    int sender,receiver;connection_t *connection=stream(&sender,&receiver);
    const uint8_t state[]={1,0,0,0,3,0,1,0xf4,0};
    assert(write(sender,state,sizeof(state))==(ssize_t)sizeof(state));tick(connection);tick(connection);
    assert(dispatched==1 && !opened && !closed);
    kernel_peer.token[7]++;
    assert(write(sender,state,sizeof(state))==(ssize_t)sizeof(state));tick(connection);tick(connection);
    assert(dispatched==1 && fcntl(receiver,F_GETFD)<0 && errno==EBADF);close(sender);
    kernel_peer=original.observer;connection=stream(&sender,&receiver);park=true;
    assert(write(sender,state,sizeof(state))==(ssize_t)sizeof(state));tick(connection);tick(connection);
    assert(dispatched==2 && socket_connection_has_parked_connections());
    source_live=false;socket_connection_retry_parked();
    assert(!socket_connection_has_parked_connections() && dispatched==2 && !roles.active);
    assert(fcntl(receiver,F_GETFD)<0 && errno==EBADF);close(sender);
    source_live=true;assert(ohc_private_stack_client_role_for(7)==OHC_PRIVATE_STACK_DENIED);
    assert(!connections && !parked && !opened && !closed);
    puts("SCAN_PRIVATE_STACK_BOUND_PARSER_OK;REAL_PARSER;PIDVERSION_RECHECK;ISSUER_REVOKED_RETRY;NO_RADIO");
    return 0;
}
