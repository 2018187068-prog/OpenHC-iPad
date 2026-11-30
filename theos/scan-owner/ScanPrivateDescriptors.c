#if defined(__linux__) && !defined(_POSIX_C_SOURCE)
#define _POSIX_C_SOURCE 200809L
#endif
#include "ScanPrivateDescriptors.h"
#include "ScanRecoveryJournal.h"
#include <fcntl.h>
#include <stdlib.h>
#include <sys/socket.h>
#include <sys/un.h>
#include <unistd.h>
struct ohc_private_descriptors {
    ohc_native_authority *authority;ohc_native_binding binding;
    int fd[OHC_P_ROLE_COUNT],anchor[OHC_P_ROLE_COUNT/2];bool revoked;int64_t last_now;
};
bool ohc_private_connected_stream(int fd) {
    struct sockaddr_un peer={0};socklen_t n=sizeof(peer);int type=0;socklen_t size=sizeof(type);
    return fd>=0 && fcntl(fd,F_GETFD)>=0 && !getsockopt(fd,SOL_SOCKET,SO_TYPE,&type,&size) &&
        type==SOCK_STREAM && !getpeername(fd,(struct sockaddr *)&peer,&n) && peer.sun_family==AF_UNIX;
}
void ohc_private_descriptors_revoke(ohc_private_descriptors *p) {
    if(!p || p->revoked)return;
    p->revoked=true;
    /* Retained duplicate per pair permits revocation even after BOTH ends
     * transfer. shutdown reaches the original socket, not a recycled fd. */
    for(unsigned i=0;i<OHC_P_ROLE_COUNT/2;i++)if(p->anchor[i]>=0)(void)shutdown(p->anchor[i],SHUT_RDWR);
}
void ohc_private_descriptors_destroy(ohc_private_descriptors *p) {
    if(!p)return;
    ohc_private_descriptors_revoke(p);
    for(unsigned i=0;i<OHC_P_ROLE_COUNT;i++)if(p->fd[i]>=0)close(p->fd[i]);
    for(unsigned i=0;i<OHC_P_ROLE_COUNT/2;i++)if(p->anchor[i]>=0)close(p->anchor[i]);
    free(p);
}
ohc_private_descriptors *ohc_private_descriptors_create(ohc_native_authority *a,int64_t now) {
    ohc_native_binding binding;
    if(!a || now<0 || !ohc_native_authority_binding(a,&binding) || binding.launch.deadline<=now ||
       binding.launch.deadline-now>OHC_LEASE_MAX_MS)return NULL;
    /* Share the strict immutable-binding validation used for durable records. */
    ohc_recovery_record check={.binding=binding,.sequence=1};check.guard_incarnation[0]=1;
    uint8_t bytes[OHC_RECOVERY_RECORD_SIZE];if(!ohc_recovery_record_encode(&check,bytes))return NULL;
    ohc_private_descriptors *p=calloc(1,sizeof(*p));if(!p)return NULL;
    p->authority=a;p->binding=binding;p->last_now=now;
    for(unsigned i=0;i<OHC_P_ROLE_COUNT;i++)p->fd[i]=-1;
    for(unsigned i=0;i<OHC_P_ROLE_COUNT/2;i++)p->anchor[i]=-1;
    for(unsigned i=0;i<OHC_P_ROLE_COUNT;i+=2) {
        int pair[2];if(socketpair(AF_UNIX,SOCK_STREAM,0,pair))goto error;
        p->fd[i]=pair[0];p->fd[i+1]=pair[1];
        for(unsigned j=0;j<2;j++) {
            /* Source descriptors must never collide with fixed child 3/4
             * during spawn file actions, even with closed launcher stdio. */
            int moved=fcntl(pair[j],F_DUPFD_CLOEXEC,8);if(moved<0)goto error;
            close(pair[j]);pair[j]=moved;p->fd[i+j]=moved;
            if(fcntl(pair[j],F_SETFL,O_NONBLOCK))goto error;
#ifdef __APPLE__
            int one=1;if(setsockopt(pair[j],SOL_SOCKET,SO_NOSIGPIPE,&one,sizeof(one)))goto error;
#endif
        }
        p->anchor[i/2]=fcntl(pair[0],F_DUPFD_CLOEXEC,8);if(p->anchor[i/2]<0)goto error;
    }
    return p;
error:ohc_private_descriptors_destroy(p);return NULL;
}
int ohc_private_descriptors_take(ohc_private_descriptors *p,ohc_native_authority *a,ohc_private_role role,int64_t now) {
    ohc_native_binding fresh;
    if(!p || !a || p->authority!=a || role<0 || role>=OHC_P_ROLE_COUNT || p->revoked)return -1;
    if(now<p->last_now || now>=p->binding.launch.deadline || !ohc_native_authority_binding(a,&fresh) ||
       !ohc_native_bindings_equal(&p->binding,&fresh)) {ohc_private_descriptors_revoke(p);return -1;}
    p->last_now=now;int fd=p->fd[role];p->fd[role]=-1;return fd;
}
bool ohc_private_descriptors_take_owner_pair(ohc_private_descriptors *p,
        ohc_native_authority *a,int64_t now,int *ownerControl,int *ownerMedia) {
    if(ownerControl)*ownerControl=-1;
    if(ownerMedia)*ownerMedia=-1;
    if(!ownerControl || !ownerMedia || ownerControl==ownerMedia)return false;
    int control=ohc_private_descriptors_take(p,a,OHC_P_OWNER_CONTROL,now);
    if(control<0)return false;
    int media=ohc_private_descriptors_take(p,a,OHC_P_OWNER_MEDIA,now);
    if(media<0) {close(control);return false;}
    *ownerControl=control;*ownerMedia=media;return true;
}
