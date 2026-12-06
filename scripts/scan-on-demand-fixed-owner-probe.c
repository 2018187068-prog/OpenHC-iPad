/* No-radio Owner probe for the on-demand direct-exec integration fixture. */
#if defined(__linux__) && !defined(_POSIX_C_SOURCE)
#define _POSIX_C_SOURCE 200809L
#endif
#include "../theos/scan-owner/ScanLeaseChannel.h"
#include <assert.h>
#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <unistd.h>

int main(int argc,char **argv) {
    (void)argv;assert(argc==1);alarm(12);
    for(int fd=3;fd<=5;fd++)assert((fcntl(fd,F_GETFL)&O_NONBLOCK)!=0);
    for(int fd=6;fd<64;fd++)assert(fcntl(fd,F_GETFD)<0 && errno==EBADF);
    int64_t deadline=0;size_t left=sizeof(deadline);
    while(left) {
        struct pollfd control={.fd=3,.events=POLLIN};
        assert(poll(&control,1,7000)==1);
        ssize_t n=read(3,(char *)&deadline+sizeof(deadline)-left,left);
        assert(n>0);left-=(size_t)n;
    }
    ohc_lease_frame arm={.op=OHC_L_ARM,.generation=42,.sequence=1,.deadline=deadline};
    assert(deadline>ohc_lease_now() && ohc_lease_write(5,&arm,1000) && ohc_lease_read(5,&arm,1000));
    assert(arm.op==OHC_L_OK && arm.generation==42 && arm.sequence==1 && arm.deadline==deadline);
    assert(write(3,"A",1)==1);
    for(;;)pause();
}
