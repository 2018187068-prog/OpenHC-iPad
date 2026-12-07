#ifndef OPENHC_NEARBY_RECEIVER_SOCKETS_H
#define OPENHC_NEARBY_RECEIVER_SOCKETS_H
#if defined(_WIN32) && defined(OPENHC_RECEIVER_SOCKET_TEST)
#include "../scripts/nearby-receiver-windows-test.h"
#else
#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <stdbool.h>
#include <stdint.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>
#include <poll.h>
#endif

#include "NearbySocketInterface.h"

/* Worker-owned DMSDP session/control sockets. Caller must authorize each I/O
 * under the original owner lease; these helpers create no authority or timer. */
typedef struct {
    int listener[5], connection[5];
    bool opened[5], connected[5], connecting[5], cleanup_ok, closed;
    uint32_t local, peer;
    unsigned interface_index;
    uint8_t pending[5][131076];
    size_t at[5], count[5];
} ohc_receiver_sockets;
static inline void ohc_receiver_init(ohc_receiver_sockets *s) {
    memset(s,0,sizeof(*s));s->cleanup_ok=true;
    for(int i=0;i<5;i++) s->listener[i]=s->connection[i]=-1;
}
static inline bool ohc_receiver_close_fd(ohc_receiver_sockets *s,int *fd) {
    if(*fd<0) return true;
    int value=*fd;*fd=-1;
    if(close(value)) {s->cleanup_ok=false;return false;}
    return true;
}
static inline bool ohc_receiver_prepare(int fd) {
    int f=fcntl(fd,F_GETFL);
    if(f<0 || fcntl(fd,F_SETFL,f|O_NONBLOCK) || fcntl(fd,F_SETFD,FD_CLOEXEC)) return false;
#ifdef SO_NOSIGPIPE
    int yes=1;if(setsockopt(fd,SOL_SOCKET,SO_NOSIGPIPE,&yes,sizeof(yes))) return false;
#endif
    return true;
}
static inline int ohc_receiver_listen(ohc_receiver_sockets *s,int endpoint) {
    int i=endpoint-1;if(i<0 || i>1 || s->closed || s->opened[i] || !s->local || !s->peer) return -1;
    s->opened[i]=true;s->listener[i]=socket(AF_INET,SOCK_STREAM,0);
    struct sockaddr_in address={0};address.sin_family=AF_INET;address.sin_addr.s_addr=s->local;
    socklen_t size=sizeof(address);
    if(s->listener[i]<0 || !ohc_receiver_prepare(s->listener[i]) ||
       !ohc_nearby_scope_socket(s->listener[i],s->interface_index) ||
       bind(s->listener[i],(struct sockaddr *)&address,sizeof(address)) || listen(s->listener[i],1) ||
       getsockname(s->listener[i],(struct sockaddr *)&address,&size) || size!=sizeof(address)) {
        ohc_receiver_close_fd(s,&s->listener[i]);return -1;
    }
    return ntohs(address.sin_port);
}
/* 1=accepted, 0=not ready, -1=wrong peer/duplicate/error. A listener never
 * reopens or silently replaces a connection after an endpoint incarnation. */
static inline int ohc_receiver_accept(ohc_receiver_sockets *s,int endpoint) {
    int i=endpoint-1;if(i<0 || i>1) return -1;
    if(s->listener[i]<0) return 0;
    struct sockaddr_in peer={0};socklen_t size=sizeof(peer);
    int fd=accept(s->listener[i],(struct sockaddr *)&peer,&size);
    if(fd<0) return errno==EAGAIN || errno==EWOULDBLOCK || errno==EINTR ? 0 : -1;
    if(s->connected[i] || size!=sizeof(peer) || peer.sin_family!=AF_INET ||
       peer.sin_addr.s_addr!=s->peer || !ohc_receiver_prepare(fd) ||
       !ohc_nearby_socket_on_interface(fd,s->interface_index)) {
        ohc_receiver_close_fd(s,&fd);return -1;
    }
    s->connected[i]=true;s->connection[i]=fd;return 1;
}
static inline bool ohc_receiver_queue(ohc_receiver_sockets *s,int endpoint,const uint8_t *bytes,size_t count) {
    int i=endpoint-1;if(i<0 || i>4 || !s->connected[i] || s->connection[i]<0 || !bytes || !count) return false;
    size_t live=s->count[i]-s->at[i];
    if(count>sizeof(s->pending[i])-live) return false;
    if(s->at[i]) memmove(s->pending[i],s->pending[i]+s->at[i],live);
    memcpy(s->pending[i]+live,bytes,count);s->at[i]=0;s->count[i]=live+count;return true;
}
static inline bool ohc_receiver_flush_count_limit(ohc_receiver_sockets *s,int endpoint,size_t limit,size_t *written) {
    int i=endpoint-1;if(i<0 || i>4 || !written) return false;
    *written=0;
    if(s->at[i]==s->count[i]) return true;
    int flags=0;
#ifdef MSG_NOSIGNAL
    flags=MSG_NOSIGNAL;
#endif
    size_t available=s->count[i]-s->at[i];if(available>limit)available=limit;
    ssize_t n=send(s->connection[i],s->pending[i]+s->at[i],available,flags);
    if(n<0 && (errno==EINTR || errno==EAGAIN || errno==EWOULDBLOCK)) return true;
    if(n<=0) return false;
    *written=(size_t)n;
    memset(s->pending[i]+s->at[i],0,(size_t)n);s->at[i]+=(size_t)n;
    if(s->at[i]==s->count[i]) s->at[i]=s->count[i]=0;
    return true;
}
static inline bool ohc_receiver_flush_count(ohc_receiver_sockets *s,int endpoint,size_t *written) {
    return ohc_receiver_flush_count_limit(s,endpoint,SIZE_MAX,written);
}
static inline bool ohc_receiver_flush(ohc_receiver_sockets *s,int endpoint) {
    size_t written=0;return ohc_receiver_flush_count(s,endpoint,&written);
}
/* Ordered, non-replayable output (UIBC): unlike the streaming channels, a
 * blocked or short send is terminal. The caller must retire the endpoint. */
static inline bool ohc_receiver_flush_once_complete(ohc_receiver_sockets *s,int endpoint) {
    return ohc_receiver_flush(s,endpoint) && s->at[endpoint-1]==s->count[endpoint-1];
}
static inline bool ohc_receiver_close(ohc_receiver_sockets *s) {
    s->closed=true;
    for(int i=4;i>=0;i--) {
        ohc_receiver_close_fd(s,&s->connection[i]);ohc_receiver_close_fd(s,&s->listener[i]);
        memset(s->pending[i],0,sizeof(s->pending[i]));s->at[i]=s->count[i]=0;
        s->connecting[i]=s->connected[i]=false;
    }
    return s->cleanup_ok;
}
/* HiSight outbound endpoints3/4/5. Numeric port only; host is the verified
 * business20 peer, bound to the same local interface. No URL/DNS/redirection,
 * retries, new deadline or owner. Connect completion requires actual SO_ERROR
 * plus getpeername; writability alone is never readiness. */
static inline bool ohc_receiver_connect(ohc_receiver_sockets *s,int endpoint,int port) {
    int i=endpoint-1;
    if(i<2 || i>4 || s->closed || port<1 || port>65535 || !s->local || !s->peer || s->opened[i])return false;
    s->opened[i]=true;s->connection[i]=socket(AF_INET,SOCK_STREAM,0);
    struct sockaddr_in local={0},peer={0};local.sin_family=peer.sin_family=AF_INET;
    local.sin_addr.s_addr=s->local;peer.sin_addr.s_addr=s->peer;peer.sin_port=htons((uint16_t)port);
    if(s->connection[i]<0 || !ohc_receiver_prepare(s->connection[i]) ||
       !ohc_nearby_scope_socket(s->connection[i],s->interface_index) ||
       bind(s->connection[i],(struct sockaddr *)&local,sizeof(local)))goto fail;
    if(connect(s->connection[i],(struct sockaddr *)&peer,sizeof(peer)) && errno!=EINPROGRESS)goto fail;
    s->connecting[i]=true;return true;
fail:
    ohc_receiver_close_fd(s,&s->connection[i]);return false;
}
/* 1=one actual connected transition,0=pending/already reported,-1=failure. */
static inline int ohc_receiver_finish_connect(ohc_receiver_sockets *s,int endpoint) {
    int i=endpoint-1;if(i<2 || i>4)return -1;
    if(!s->connecting[i])return 0;
    struct pollfd p={s->connection[i],POLLOUT,0};int ready=poll(&p,1,0);
    if(ready<0)return errno==EINTR?0:-1;
    if(!ready)return 0;
    int error=0;socklen_t size=sizeof(error);
    if((p.revents&(POLLERR|POLLHUP|POLLNVAL)) || !(p.revents&POLLOUT) ||
       getsockopt(p.fd,SOL_SOCKET,SO_ERROR,&error,&size) || size!=sizeof(error) || error)return -1;
    struct sockaddr_in peer={0};size=sizeof(peer);
    if(getpeername(p.fd,(struct sockaddr *)&peer,&size) || size!=sizeof(peer) ||
       peer.sin_family!=AF_INET || peer.sin_addr.s_addr!=s->peer)return -1;
    s->connecting[i]=false;s->connected[i]=true;return 1;
}
#endif
