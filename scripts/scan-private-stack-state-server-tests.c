/* Test-only state responder using the actual vendored socket parser.
 * Its role source is synthetic. No BTstack daemon, HCI or radio is linked. */
#define _DEFAULT_SOURCE 1
#define _DARWIN_C_SOURCE 1
#define _POSIX_C_SOURCE 200809L
#include "../vendor/btstack-personal/platform/daemon/src/socket_connection.c"
#include "btstack_run_loop_posix.h"
#include "ScanPrivateStackGuardChannel.h"
#include <assert.h>
#include <poll.h>

static bool initialized;
#ifdef __APPLE__
#include "ScanPrivateStackDaemonAdmission.h"
static ohc_private_stack_daemon_admission admission;
static ohc_private_stack_owner_channel owner_receiver;
static ohc_private_stack_role_pins original;
extern bool ohc_fixture_stack_io(int,void *,size_t,bool);
static bool fixture_work(void *context,const ohc_private_stack_role_pins *pins,int64_t now) {
    return context==&original && !memcmp(pins,&original,sizeof(original)) &&
        now<original.transaction.binding.launch.deadline && ohc_private_stack_guard_channel_live(3);
}
static bool fixture_recovery(void *context,const ohc_private_stack_role_pins *pins,int64_t now) {
    return context==&original && !memcmp(pins,&original,sizeof(original)) &&
        now>=original.transaction.binding.launch.deadline && now<original.recovery_not_after &&
        ohc_private_stack_guard_channel_live(3);
}
static bool fixture_owner_request(int fd,uint16_t type,uint16_t channel,const uint8_t *bytes,uint16_t size,void *context) {
    return fd>=0 && context==&original && ohc_private_stack_observer_request(type,channel,bytes,size);
}
bool ohc_inert_state_refresh(void) {return ohc_private_stack_daemon_admission_refresh(&admission);}
bool ohc_inert_state_provision(void) {
    ohc_private_stack_peer_identity parent={0},self={0};
    if(!ohc_private_stack_peer_identity_read(3,&parent) || !ohc_private_stack_identity_self(&self) ||
       parent.token[5]!=(uint32_t)getppid() || memcmp(parent.code_hash,self.code_hash,sizeof(self.code_hash)) ||
       !ohc_fixture_stack_io(3,&original,sizeof(original),false) ||
       !ohc_private_stack_peer_identity_equal(&parent,&original.guard))return false;
    /* Test-only original launcher/Guard transfer. The same-executable hash pin
     * and synthetic issuer are never linked into the deployment candidate. */
    char hello='D';
    return ohc_fixture_stack_io(4,&hello,1,true) &&
        ohc_private_stack_owner_channel_adopt(&owner_receiver,4,&original,parent.code_hash,false) &&
        ohc_private_stack_daemon_admission_begin_with_owner_channel(&admission,3,&original,
            (ohc_private_stack_role_source){.live=fixture_work,.context=&original,.recovery_live=fixture_recovery,
                .owner_request=fixture_owner_request},&owner_receiver);
}
#else
static ohc_private_stack_client_role observer_role(int fd,void *context) {
    (void)context;
    return fd>=0 && ohc_private_stack_guard_channel_live(3)?
        OHC_PRIVATE_STACK_OBSERVER:OHC_PRIVATE_STACK_DENIED;
}
#endif
static int state_request(connection_t *connection,uint16_t type,uint16_t channel,
    uint8_t *data,uint16_t size) {
    if(type==DAEMON_EVENT_PACKET && channel==0 && size==1 &&
       (data[0]==DAEMON_EVENT_CONNECTION_OPENED || data[0]==DAEMON_EVENT_CONNECTION_CLOSED)) {
        assert(connection->admitted_role==OHC_PRIVATE_STACK_OWNER);
        return 0;
    }
    assert(ohc_private_stack_observer_request(type,channel,data,size));
    uint8_t state[]={0x60,1,0};
    socket_connection_send_packet(connection,4,0,state,sizeof(state));
    return 0;
}
int ohc_inert_state_client(int fd) {
    if(!initialized) {
        btstack_run_loop_init(btstack_run_loop_posix_get_instance());
        socket_connection_init();socket_connection_register_packet_callback(state_request);
#ifdef __APPLE__
        assert(admission.roles.active);
#else
        assert(ohc_private_stack_client_admission_install_roles(observer_role,NULL,NULL));
#endif
        initialized=true;
    }
    connection_t *connection=socket_connection_register_new_connection(fd);
    if(!connection){close(fd);return 2;}
    socket_connection_emit_connection_opened(connection);
    while(connections) {
        struct pollfd wait[]={{.fd=fd,.events=POLLIN},{.fd=3,.events=POLLIN}};
        if(poll(wait,2,1000)<=0 || wait[1].revents) {
            socket_connection_emit_connection_closed(connection);
            close(fd);socket_connection_free_connection(connection);return 2;
        }
        if(wait[0].revents)socket_connection_hci_process(&connection->ds,DATA_SOURCE_CALLBACK_READ);
    }
    assert(!parked);return 0;
}
