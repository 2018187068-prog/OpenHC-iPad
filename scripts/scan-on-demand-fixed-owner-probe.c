/* No-radio Owner probe for the on-demand direct-exec integration fixture. */
#if defined(__linux__) && !defined(_POSIX_C_SOURCE)
#define _POSIX_C_SOURCE 200809L
#endif
#include "../theos/scan-owner/ScanLeaseChannel.h"
#include <assert.h>
#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <signal.h>
#include <unistd.h>

static volatile sig_atomic_t stopping;
static void terminate(int sig) {(void)sig;stopping=1;}
static void request(int64_t deadline,uint8_t op,uint64_t seq,uint32_t flags,uint8_t reply) {
    ohc_lease_frame frame={.op=op,.generation=42,.sequence=seq,.deadline=deadline,.flags=flags};
    assert(deadline>ohc_lease_now() && ohc_lease_write(5,&frame,1000) && ohc_lease_read(5,&frame,1000));
    assert(frame.op==reply && frame.generation==42 && frame.sequence==seq && frame.deadline==deadline &&
        !frame.flags && !frame.status);
}
int main(int argc,char **argv) {
    (void)argv;assert(argc==1);alarm(12);
    for(int fd=3;fd<=5;fd++)assert((fcntl(fd,F_GETFL)&O_NONBLOCK)!=0);
    for(int fd=7;fd<64;fd++)assert(fcntl(fd,F_GETFD)<0 && errno==EBADF);
    assert(write(6,"R",1)==1);
    struct pollfd release={.fd=6,.events=POLLIN};char go=0;
    assert(poll(&release,1,2000)==1);
    if(read(6,&go,1)==0)return 0;
    assert(go=='G' && !close(6));
    int64_t deadline=0;size_t left=sizeof(deadline);
    while(left) {
        struct pollfd control={.fd=3,.events=POLLIN};
        assert(poll(&control,1,7000)==1);
        ssize_t n=read(3,(char *)&deadline+sizeof(deadline)-left,left);
        assert(n>0);left-=(size_t)n;
    }
    struct sigaction action={.sa_handler=terminate};sigemptyset(&action.sa_mask);
    assert(!sigaction(SIGTERM,&action,NULL));
    request(deadline,OHC_L_ARM,1,0,OHC_L_OK);
    assert(write(3,"A",1)==1);
    bool sent_stop=false;
    while(!stopping) {
        struct pollfd control={.fd=3,.events=POLLIN};
        int ready=poll(&control,1,20);
        if(!ready || (ready<0 && errno==EINTR))continue;
        assert(ready==1 && !sent_stop);
        char stop;assert(read(3,&stop,1)==1 && stop=='S');
        sent_stop=true;
        request(deadline,OHC_L_TAKEOVER,2,0,OHC_L_OK);
        request(deadline,OHC_L_COMPLETE,3,OHC_L_RETURNED|OHC_L_CLEANUP|OHC_L_EXITED,OHC_L_OK);
        /* An acknowledgment here would falsely claim restoration before reap. */
        request(deadline,OHC_L_RESTORE,4,0,OHC_L_DENIED);
        assert(write(3,"D",1)==1);
    }
    return 0;
}
