/* Inert Unix streams exercise the vendored parser and retry path. No daemon,
 * HCI transport, controller or effect backend is linked. */
#define _DEFAULT_SOURCE 1
#define _DARWIN_C_SOURCE 1
#define _POSIX_C_SOURCE 200809L
#include "../vendor/btstack-personal/platform/daemon/src/socket_connection.c"
#include "btstack_run_loop_posix.h"
#include <assert.h>
#include <poll.h>

static bool live=true,park;
static unsigned dispatched,closed,opened,validated;
static bool admit(int fd,void *context);
static ohc_private_stack_client_role assigned_role=OHC_PRIVATE_STACK_OBSERVER;
static ohc_private_stack_client_role role_for(int fd,void *context) {
    return admit(fd,context)?assigned_role:OHC_PRIVATE_STACK_DENIED;
}
static bool admit(int fd,void *context) {(void)context;return live && fd>=0;}
static bool request(int fd,uint16_t type,uint16_t channel,const uint8_t *data,uint16_t size,void *context) {
    validated++;
    return admit(fd,context) && type==1 && channel==0 && size==3 &&
        !memcmp(data,(const uint8_t[]){1,0xf4,0},3);
}
static int receive_packet(connection_t *connection,uint16_t type,uint16_t channel,uint8_t *data,uint16_t size) {
    (void)connection;(void)channel;(void)size;
    if(type==DAEMON_EVENT_PACKET){
        if(data[0]==DAEMON_EVENT_CONNECTION_OPENED)opened++;else closed++;
        return 0;
    }
    assert(type==1);dispatched++;return park?1:0;
}
static connection_t *stream(int *sender,int *receiver) {
    int pair[2];assert(!socketpair(AF_UNIX,SOCK_STREAM,0,pair));
    *sender=pair[0];*receiver=pair[1];
    connection_t *connection=socket_connection_register_new_connection(pair[1]);
    assert(connection);socket_connection_emit_connection_opened(connection);return connection;
}
static void tick(connection_t *connection) {
    socket_connection_hci_process(&connection->ds,DATA_SOURCE_CALLBACK_READ);
}
static void observer_paths(void) {
    assert(ohc_private_stack_client_admission_install_roles(role_for,request,NULL));
    assert(!ohc_private_stack_client_admission_install_guarded(admit,request,NULL));
    assert(!ohc_private_stack_client_admission_install_roles(role_for,request,NULL));
    assert(!ohc_private_stack_client_admission_install(admit,NULL));
    int sender,receiver;
    connection_t *connection=stream(&sender,&receiver);
    assert(!opened && !closed);
    const uint8_t state[]={1,0,0,0,3,0,1,0xf4,0};
    assert(write(sender,state,sizeof(state))==(ssize_t)sizeof(state));tick(connection);tick(connection);
    assert(dispatched==1 && !validated);
    uint8_t state_event[]={0x60,1,0},other_event[]={0xff,1,0},frame[9];
    socket_connection_send_packet(connection,4,0,other_event,sizeof(other_event));
    struct pollfd ready={.fd=sender,.events=POLLIN};
    assert(poll(&ready,1,0)==0);
    socket_connection_send_packet_all(4,0,state_event,sizeof(state_event));
    assert(recv(sender,frame,sizeof(frame),MSG_WAITALL)==(ssize_t)sizeof(frame));
    assert(!memcmp(frame,(const uint8_t[]){4,0,0,0,3,0,0x60,1,0},sizeof(frame)));
    live=false;
    socket_connection_send_packet_all(4,0,state_event,sizeof(state_event));
    assert(poll(&ready,1,0)==0);
    close(sender);tick(connection);
    assert(!opened && !closed && fcntl(receiver,F_GETFD)<0 && errno==EBADF);
    live=true;
    connection=stream(&sender,&receiver);
    const uint8_t power[]={1,0,0,0,4,0,2,0xf4,1,1};
    assert(write(sender,power,sizeof(power))==(ssize_t)sizeof(power));tick(connection);tick(connection);
    assert(dispatched==1 && !opened && !closed && !validated);
    assert(fcntl(receiver,F_GETFD)<0 && errno==EBADF);close(sender);
    connection=stream(&sender,&receiver);
    assigned_role=OHC_PRIVATE_STACK_OWNER;
    assert(write(sender,state,sizeof(state))==(ssize_t)sizeof(state));tick(connection);tick(connection);
    assert(dispatched==1 && !opened && !closed && !validated);
    assert(fcntl(receiver,F_GETFD)<0 && errno==EBADF);close(sender);
    assigned_role=OHC_PRIVATE_STACK_OBSERVER;
    connection=stream(&sender,&receiver);park=true;
    assert(write(sender,state,sizeof(state))==(ssize_t)sizeof(state));tick(connection);tick(connection);
    assert(dispatched==2 && socket_connection_has_parked_connections());
    live=false;socket_connection_retry_parked();
    assert(!socket_connection_has_parked_connections() && !opened && !closed && dispatched==2);
    assert(fcntl(receiver,F_GETFD)<0 && errno==EBADF);close(sender);
    live=true;assigned_role=(ohc_private_stack_client_role)99;
    assert(ohc_private_stack_client_role_for(7)==OHC_PRIVATE_STACK_DENIED);
    assert(!ohc_private_stack_client_request_allows(7,1,0,state+6,3));
    assert(!connections && !parked);
    puts("SCAN_PRIVATE_STACK_OBSERVER_OK;NO_OWNER_LIFECYCLE;STATE_EVENTS_ONLY;ROLE_CHANGE_DENIED;NO_RADIO");
}
int main(int argc,char **argv) {
    (void)argv;
    btstack_run_loop_init(btstack_run_loop_posix_get_instance());
    socket_connection_init();socket_connection_register_packet_callback(receive_packet);
    if(argc==2){observer_paths();return 0;}
    assert(argc==1);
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
    assert(!connections && !parked && opened==3);
    puts("SCAN_PRIVATE_STACK_DISPATCH_OK;REAL_VENDOR_PARSER;STATE_ONLY;RETRY_REVOKED;OVERSIZE_CLOSED;NO_RADIO");
    return 0;
}
