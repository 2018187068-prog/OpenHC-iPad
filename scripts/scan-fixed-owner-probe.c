#if defined(__linux__) && !defined(_POSIX_C_SOURCE)
#define _POSIX_C_SOURCE 200809L
#endif
#include "../theos/scan-owner/ScanNativeGuardProvision.h"
#include <assert.h>
#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <sys/socket.h>
#include <sys/types.h>
#include <unistd.h>

static void send_bytes(int fd,const void *bytes,size_t size) {
    assert(send(fd,bytes,size,0)==(ssize_t)size);
}
static void receive_bytes(int fd,void *bytes,size_t size) {
    char *out=bytes;
    while(size) {
        struct pollfd p={.fd=fd,.events=POLLIN};
        assert(poll(&p,1,7000)==1);
        ssize_t got=read(fd,out,size);
        assert(got>0);
        out+=got;size-=(size_t)got;
    }
}
static void receive_tag(int fd,char expected) {
    char tag;
    receive_bytes(fd,&tag,1);
    assert(tag==expected);
}
int main(int argc,char **argv) {
    (void)argv;assert(argc==1);alarm(16);
    pid_t pid=getpid();
#ifdef OHC_FIXED_PROBE_GUARD
    for(int fd=3;fd<=5;fd++)assert(fcntl(fd,F_GETFD)<0 && errno==EBADF);
    ohc_guard_provision_pins pins;
    receive_bytes(8,&pins,sizeof(pins));
    assert(pins.version==OHC_GUARD_PROVISION_VERSION && pins.size==sizeof(pins) &&
           pins.attempt==19 && pins.binding.launch.generation==4 && pins.guard_incarnation[0]==9);
    char tag;
    assert(read(8,&tag,1)==0);
    close(8);
    send_bytes(6,&pid,sizeof(pid));
    struct pollfd p={.fd=7,.events=POLLIN};
    assert(poll(&p,1,7000)==1);
    ssize_t n=read(7,&tag,1);
    if(n==1) {
        assert(tag=='L');send_bytes(7,"l",1);receive_tag(7,'A');send_bytes(6,"L",1);
        assert(poll(&p,1,7000)==1);
        n=read(7,&tag,1);
    }
    assert(n==0);
    send_bytes(6,"E",1);
    receive_tag(6,'Q');
#else
    /* A gated Owner cannot start its lease or media before explicit release. */
    if(fcntl(6,F_GETFD)>=0) {send_bytes(6,"R",1);receive_tag(6,'G');close(6);}
    /* No inherited guard pins, lease peer, or parent copies of source FDs. */
    for(int fd=6;fd<256;fd++)assert(fcntl(fd,F_GETFD)<0 && errno==EBADF);
    for(int fd=3;fd<=5;fd++)assert((fcntl(fd,F_GETFL)&O_NONBLOCK)!=0);
    send_bytes(5,"L",1);receive_tag(5,'l');send_bytes(5,"A",1);
    send_bytes(3,&pid,sizeof(pid));send_bytes(3,"C",1);send_bytes(4,"M",1);
    receive_tag(3,'c');receive_tag(4,'m');send_bytes(3,"R",1);
    for(;;)pause();
#endif
    return 0;
}
