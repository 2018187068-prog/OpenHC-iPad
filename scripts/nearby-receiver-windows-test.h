/* Test-only actual Winsock binding; no handshake or socket state machine here.
 * Windows lacks F_GETFL: report no extra flags before F_SETFL installs real
 * FIONBIO. This binding is not Darwin fcntl/ABI/SIGPIPE validation. */
#ifndef OHC_RECEIVER_WINDOWS_TEST_H
#define OHC_RECEIVER_WINDOWS_TEST_H
#if !defined(_WIN32) || !defined(OPENHC_RECEIVER_SOCKET_TEST)
#error Standalone receiver socket test only
#endif
#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
#include <stdint.h>
#include <stdbool.h>
#include <stddef.h>
#include <string.h>
#include <errno.h>
#include <limits.h>
#include <sys/types.h>
#include <stdarg.h>
#define F_GETFL 1
#define F_SETFL 2
#define F_SETFD 3
#define FD_CLOEXEC 1
#define O_NONBLOCK 0x800
static inline int ohc_receiver_win_error(void) {
    switch(WSAGetLastError()) {
        case WSAEWOULDBLOCK:errno=EAGAIN;break;
        case WSAEINPROGRESS:errno=EINPROGRESS;break;
        case WSAEINTR:errno=EINTR;break;
        case WSAECONNRESET:errno=ECONNRESET;break;
        default:errno=EIO;break;
    }return -1;
}
static inline int ohc_receiver_win_socket(int family,int type,int protocol) {
    SOCKET s=socket(family,type,protocol);
    if(s==INVALID_SOCKET)return ohc_receiver_win_error();
    if(s>INT_MAX){closesocket(s);errno=EMFILE;return -1;}return (int)s;
}
static inline int ohc_receiver_win_connect(int fd,const struct sockaddr *p,int n) {
    if(connect((SOCKET)fd,p,n)!=SOCKET_ERROR)return 0;
    if(WSAGetLastError()==WSAEWOULDBLOCK){errno=EINPROGRESS;return -1;}return ohc_receiver_win_error();
}
static inline int ohc_receiver_win_accept(int fd,struct sockaddr *p,socklen_t *n) {
    SOCKET s=accept((SOCKET)fd,p,n);
    if(s==INVALID_SOCKET)return ohc_receiver_win_error();
    if(s>INT_MAX){closesocket(s);errno=EMFILE;return -1;}return (int)s;
}
static inline int ohc_receiver_win_close(int fd) {
    return closesocket((SOCKET)fd)==SOCKET_ERROR?ohc_receiver_win_error():0;
}
static inline int ohc_receiver_win_fcntl(int fd,int op,...) {
    if(op==F_GETFL)return 0;
    va_list args;va_start(args,op);int flags=va_arg(args,int);va_end(args);
    if(op==F_SETFD)return SetHandleInformation((HANDLE)(uintptr_t)fd,HANDLE_FLAG_INHERIT,0)?0:-1;
    if(op!=F_SETFL || flags!=O_NONBLOCK){errno=EINVAL;return -1;}
    u_long on=1;return ioctlsocket((SOCKET)fd,FIONBIO,&on)?ohc_receiver_win_error():0;
}
static inline int ohc_receiver_win_poll(struct pollfd *p,unsigned long n,int ms) {
    /* Winsock select also reports refused nonblocking connects in exceptfds.
     * No protocol readiness is synthesized: SO_ERROR/getpeername remain in the
     * production helper and must pass before its connected transition. */
    if(n>FD_SETSIZE || ms<0){errno=EINVAL;return -1;}
    fd_set readfds,writefds,errorfds;FD_ZERO(&readfds);FD_ZERO(&writefds);FD_ZERO(&errorfds);
    for(unsigned long i=0;i<n;i++) {
        p[i].revents=0;FD_SET(p[i].fd,&errorfds);
        if(p[i].events&POLLIN)FD_SET(p[i].fd,&readfds);
        if(p[i].events&POLLOUT)FD_SET(p[i].fd,&writefds);
    }
    struct timeval timeout={ms/1000,(ms%1000)*1000};
    int rc=select(0,&readfds,&writefds,&errorfds,&timeout);
    if(rc==SOCKET_ERROR)return ohc_receiver_win_error();
    for(unsigned long i=0;i<n;i++) {
        if(FD_ISSET(p[i].fd,&readfds))p[i].revents|=POLLIN;
        if(FD_ISSET(p[i].fd,&writefds))p[i].revents|=POLLOUT;
        if(FD_ISSET(p[i].fd,&errorfds))p[i].revents|=POLLERR;
    }return rc;
}
static inline int ohc_receiver_win_getsockopt(int fd,int level,int name,void *out,socklen_t *n) {
    return getsockopt((SOCKET)fd,level,name,(char *)out,n)?ohc_receiver_win_error():0;
}
static inline ssize_t ohc_receiver_win_send(int fd,const void *p,size_t n,int flags) {
    if(n>INT_MAX){errno=EINVAL;return -1;}
    int rc=send((SOCKET)fd,p,(int)n,flags);return rc==SOCKET_ERROR?ohc_receiver_win_error():rc;
}
static inline ssize_t ohc_receiver_win_recv(int fd,void *p,size_t n,int flags) {
    if(n>INT_MAX){errno=EINVAL;return -1;}
    int rc=recv((SOCKET)fd,p,(int)n,flags);return rc==SOCKET_ERROR?ohc_receiver_win_error():rc;
}
#define socket ohc_receiver_win_socket
#define connect ohc_receiver_win_connect
#define accept ohc_receiver_win_accept
#define close ohc_receiver_win_close
#define fcntl ohc_receiver_win_fcntl
#define poll ohc_receiver_win_poll
#define getsockopt ohc_receiver_win_getsockopt
#define send ohc_receiver_win_send
#define recv ohc_receiver_win_recv
#endif
