#include "ScanOwnerOriginal.h"
#include <fcntl.h>
#include <sys/socket.h>
bool ohc_lease_adopt_original(ohc_lease_channel *channel,int fd,ohc_native_authority *a,
        const ohc_native_binding *b,int c,int m,int64_t now) {
    ohc_owner_peer peer;
    if(!channel || !ohc_owner_original_peer(a,b,c,m,fd,now,&peer))return false;
    int flags=fcntl(fd,F_GETFL);
    if(flags<0 || fcntl(fd,F_SETFD,FD_CLOEXEC) || fcntl(fd,F_SETFL,flags|O_NONBLOCK))return false;
#ifdef __APPLE__
    int one=1;if(setsockopt(fd,SOL_SOCKET,SO_NOSIGPIPE,&one,sizeof(one)))return false;
#endif
    *channel=(ohc_lease_channel){fd,b->launch.generation,0,b->launch.deadline,false};return true;
}
