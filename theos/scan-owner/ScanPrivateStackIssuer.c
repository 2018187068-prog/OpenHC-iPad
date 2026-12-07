#define _DARWIN_C_SOURCE 1
#include "ScanPrivateStackIssuer.h"
#include <errno.h>
#include <limits.h>
#include <poll.h>
#include <sys/socket.h>

static bool transfer(int fd,void *destination,const void *source,size_t size,int64_t end) {
    const bool writing=source!=NULL;
    const int64_t start=ohc_private_stack_peer_now();
    if(start<0 || end<=start || end-start>INT_MAX)return false;
    int flags=MSG_DONTWAIT;
#ifdef __APPLE__
    if(writing) {
        const int one=1;
        if(setsockopt(fd,SOL_SOCKET,SO_NOSIGPIPE,&one,sizeof(one)))return false;
    }
#else
    flags|=MSG_NOSIGNAL;
#endif
    size_t offset=0;
    while(offset<size) {
        const int64_t now=ohc_private_stack_peer_now();
        if(now<start || now>=end)return false;
        const ssize_t n=writing?send(fd,(const char *)source+offset,size-offset,flags):
            recv(fd,(char *)destination+offset,size-offset,flags);
        if(n>0) {offset+=(size_t)n;continue;}
        if(n<0 && errno==EINTR)continue;
        if(n>=0 || (errno!=EAGAIN && errno!=EWOULDBLOCK))return false;
        struct pollfd pending={.fd=fd,.events=(short)(writing?POLLOUT:POLLIN)};
        if(poll(&pending,1,(int)(end-now))<0 && errno!=EINTR)return false;
    }
    const int64_t done=ohc_private_stack_peer_now();
    return done>=start && done<end;
}
bool ohc_stack_issuer_read(int fd,void *bytes,size_t size,int64_t end) {
    return bytes && transfer(fd,bytes,NULL,size,end);
}
bool ohc_stack_issuer_write(int fd,const void *bytes,size_t size,int64_t end) {
    return bytes && transfer(fd,NULL,bytes,size,end);
}
bool ohc_stack_issuer_marker(int fd,char expected,int64_t end) {
    char marker=0;
    return ohc_stack_issuer_read(fd,&marker,1,end) && marker==expected;
}
