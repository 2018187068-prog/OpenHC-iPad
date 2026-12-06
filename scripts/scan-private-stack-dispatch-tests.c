/* Inert Unix streams exercise the vendored parser and retry path. No daemon,
 * HCI transport, controller or effect backend is linked. */
#define _DEFAULT_SOURCE 1
#define _DARWIN_C_SOURCE 1
#define _POSIX_C_SOURCE 200809L
#include "../vendor/btstack-personal/platform/daemon/src/socket_connection.c"
#include "btstack_run_loop_posix.h"
#include <assert.h>

static bool live=true,park;
static unsigned dispatched,closed,validated;
static bool admit(int fd,void *context) {(void)context;return live && fd>=0;}
static bool request(int fd,uint16_t type,uint16_t channel,const uint8_t *data,uint16_t size,void *context) {
    validated++;
    return admit(fd,context) && type==1 && channel==0 && size==3 &&
        !memcmp(data,(const uint8_t[]){1,0xf4,0},3);
}
static int receive_packet(connection_t *connection,uint16_t type,uint16_t channel,uint8_t *data,uint16_t size) {
    (void)connection;(void)channel;(void)data;(void)size;
    if(type==DAEMON_EVENT_PACKET){closed++;return 0;}
    assert(type==1);dispatched++;return park?1:0;
}
static connection_t *stream(int *sender,int *receiver) {
    int pair[2];assert(!socketpair(AF_UNIX,SOCK_STREAM,0,pair));
    *sender=pair[0];*receiver=pair[1];
    connection_t *connection=socket_connection_register_new_connection(pair[1]);
    assert(connection);return connection;
}
static void tick(connection_t *connection) {
    socket_connection_hci_process(&connection->ds,DATA_SOURCE_CALLBACK_READ);
}
int main(void) {
    btstack_run_loop_init(btstack_run_loop_posix_get_instance());
    socket_connection_init();socket_connection_register_packet_callback(receive_packet);
    assert(ohc_private_stack_client_admission_install_guarded(admit,request,NULL));
    const uint8_t state[]={1,0,0,0,3,0,1,0xf4,0};
    int sender,receiver;
    connection_t *connection=stream(&sender,&receiver);
    assert(write(sender,state,2)==2);tick(connection);assert(!dispatched && !validated);
    assert(write(sender,state+2,4)==4);tick(connection);assert(!dispatched && !validated);
    assert(write(sender,state+6,3)==3);tick(connection);assert(dispatched==1 && validated==1);
    /* A power command on this same admitted observer stream is rejected. */
    const uint8_t power[]={1,0,0,0,4,0,2,0xf4,1,1};
    assert(write(sender,power,sizeof(power))==(ssize_t)sizeof(power));tick(connection);tick(connection);
    assert(dispatched==1 && closed==1 && validated==2);
    assert(fcntl(receiver,F_GETFD)<0 && errno==EBADF);close(sender);

    connection=stream(&sender,&receiver);
    const uint8_t oversized[]={1,0,0,0,255,255};
    assert(write(sender,oversized,sizeof(oversized))==(ssize_t)sizeof(oversized));tick(connection);
    assert(dispatched==1 && closed==2 && validated==2);
    assert(fcntl(receiver,F_GETFD)<0 && errno==EBADF);close(sender);

    connection=stream(&sender,&receiver);park=true;
    assert(write(sender,state,sizeof(state))==(ssize_t)sizeof(state));tick(connection);tick(connection);
    assert(dispatched==2 && socket_connection_has_parked_connections());
    live=false;unsigned before=validated;
    socket_connection_retry_parked();
    assert(dispatched==2 && closed==3 && validated==before && !socket_connection_has_parked_connections());
    assert(fcntl(receiver,F_GETFD)<0 && errno==EBADF);close(sender);
    assert(!connections && !parked);
    puts("SCAN_PRIVATE_STACK_DISPATCH_OK;REAL_VENDOR_PARSER;STATE_ONLY;RETRY_REVOKED;OVERSIZE_CLOSED;NO_RADIO");
    return 0;
}
