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
static ohc_private_stack_client_role observer_role(int fd,void *context) {
    (void)context;
    return fd>=0 && ohc_private_stack_guard_channel_live(3)?
        OHC_PRIVATE_STACK_OBSERVER:OHC_PRIVATE_STACK_DENIED;
}
static int state_request(connection_t *connection,uint16_t type,uint16_t channel,
    uint8_t *data,uint16_t size) {
    assert(ohc_private_stack_observer_request(type,channel,data,size));
    uint8_t state[]={0x60,1,0};
    socket_connection_send_packet(connection,4,0,state,sizeof(state));
    return 0;
}
int ohc_inert_state_client(int fd) {
    if(!initialized) {
        btstack_run_loop_init(btstack_run_loop_posix_get_instance());
        socket_connection_init();socket_connection_register_packet_callback(state_request);
        assert(ohc_private_stack_client_admission_install_roles(observer_role,NULL,NULL));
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
