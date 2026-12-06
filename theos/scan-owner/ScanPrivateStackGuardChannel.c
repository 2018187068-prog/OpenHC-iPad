#define _DARWIN_C_SOURCE 1
#define _GNU_SOURCE 1
#include "ScanPrivateStackGuardChannel.h"
#include <errno.h>
#include <fcntl.h>
#include <sys/socket.h>
#include <sys/un.h>
#include <unistd.h>
bool ohc_private_stack_guard_channel_live(int fd) {
    char byte;
    ssize_t received;
    do {received=recv(fd,&byte,1,MSG_PEEK|MSG_DONTWAIT);}while(received<0 && errno==EINTR);
    return received<0 && (errno==EAGAIN || errno==EWOULDBLOCK);
}
bool ohc_private_stack_guard_channel_adopt(int fd) {
    if(fd!=3)return false;
    int type=0;socklen_t size=sizeof(type);
    struct sockaddr_un peer;socklen_t peer_size=sizeof(peer);
    if(getsockopt(fd,SOL_SOCKET,SO_TYPE,&type,&size) || size!=sizeof(type) || type!=SOCK_STREAM ||
       getpeername(fd,(struct sockaddr *)&peer,&peer_size) || peer.sun_family!=AF_UNIX)return false;
#ifdef __APPLE__
    pid_t pid=0;size=sizeof(pid);
    uid_t uid;gid_t gid;
    if(getsockopt(fd,SOL_LOCAL,LOCAL_PEERPID,&pid,&size) || size!=sizeof(pid) || pid!=getppid() ||
       getpeereid(fd,&uid,&gid) || uid!=geteuid())return false;
#elif defined(__linux__)
    struct ucred credentials;size=sizeof(credentials);
    if(getsockopt(fd,SOL_SOCKET,SO_PEERCRED,&credentials,&size) || size!=sizeof(credentials) ||
       credentials.pid!=getppid() || credentials.uid!=geteuid())return false;
#else
    return false;
#endif
    int flags=fcntl(fd,F_GETFL);
    return flags>=0 && !fcntl(fd,F_SETFL,flags|O_NONBLOCK) && !fcntl(fd,F_SETFD,FD_CLOEXEC) &&
        ohc_private_stack_guard_channel_live(fd);
}
