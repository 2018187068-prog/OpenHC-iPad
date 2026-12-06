#if defined(__linux__) && !defined(_POSIX_C_SOURCE)
#define _POSIX_C_SOURCE 200809L
#endif
#include "ScanOwnerExecRelease.h"
#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>

#define OHC_OWNER_RELEASE_WINDOW_MS 2000
static bool transfer(int fd,char expected,bool sending,int64_t end,bool (*live)(void *),void *context) {
    for(;;) {
        const int64_t now=ohc_lease_now();
        if(now<0 || now>=end || (live && !live(context)))return false;
        struct pollfd wait={.fd=fd,.events=sending?POLLOUT:POLLIN};
        const int turn=poll(&wait,1,end-now>20?20:(int)(end-now));
        if(!turn || (turn<0 && errno==EINTR))continue;
        if(turn<0)return false;
        char byte=expected;
#ifdef __APPLE__
        const int flags=MSG_DONTWAIT;
#else
        const int flags=MSG_DONTWAIT|MSG_NOSIGNAL;
#endif
        ssize_t got=sending?send(fd,&byte,1,flags):recv(fd,&byte,1,MSG_DONTWAIT);
        if(got<0 && (errno==EINTR || errno==EAGAIN || errno==EWOULDBLOCK))continue;
        const int64_t checked=ohc_lease_now();
        return got==1 && byte==expected && checked>=now && checked<end && (!live || live(context));
    }
}
static int64_t cutoff(int64_t start,int64_t original) {
    if(start<0 || start>=original)return -1;
    return original-start>OHC_OWNER_RELEASE_WINDOW_MS?start+OHC_OWNER_RELEASE_WINDOW_MS:original;
}
bool ohc_owner_exec_release_guard(ohc_native_authority *a,const ohc_recovery_journal *j,
    pid_t child,int fd,int64_t deadline,bool *definitely_unsent,void *context) {
    if(!definitely_unsent)return false;
    *definitely_unsent=true;
    const int64_t end=cutoff(ohc_lease_now(),deadline);
    ohc_owner_release_source s={0};
    if(context || !a || !j || fd<0 || child<=0 || end<0 || !j->writable || j->failed ||
       j->last.binding.launch.deadline!=deadline || j->last.state!=OHC_N_START || j->last.revoked ||
       j->last.intent!=OHC_N_START_ORIGINAL+1 || j->last.child!=OHC_R_SPAWN_INTENT ||
       !ohc_native_authority_owner_release_source(a,j,&s) || !s.channel || !s.live ||
       !ohc_native_bindings_equal(&s.pin.binding,&j->last.binding) ||
       memcmp(s.pin.guard,j->last.guard_incarnation,sizeof(s.pin.guard)))return false;
    if(transfer(fd,'R',false,end,s.live,s.context))
        return ohc_private_stack_owner_channel_release(s.channel,&s.pin,j,child,fd,end,s.live,s.context,definitely_unsent);
    ohc_private_stack_owner_channel_close(s.channel);
    return false;
}
bool ohc_owner_exec_wait_release(ohc_native_authority *a,const ohc_native_binding *b,int fd) {
    if(fd<0)return false;
    ohc_native_binding current;
    ohc_private_stack_peer_identity expected={0};
    const int64_t end=b?cutoff(ohc_lease_now(),b->launch.deadline):-1;
    bool ok=a && end>=0 && fcntl(fd,F_SETFD,FD_CLOEXEC)==0 &&
        ohc_native_authority_binding(a,&current) && ohc_native_bindings_equal(b,&current) &&
        ohc_native_authority_owner_release_guard(a,b,&expected) &&
        !memcmp(expected.token,b->launch.guard_token,sizeof(expected.token)) &&
        ohc_private_stack_peer_identity_matches(fd,&expected);
#ifdef __APPLE__
    int one=1;
    if(ok)ok=!setsockopt(fd,SOL_SOCKET,SO_NOSIGPIPE,&one,sizeof(one));
#endif
    if(ok)ok=transfer(fd,'R',true,end,NULL,NULL) && transfer(fd,'G',false,end,NULL,NULL) &&
        ohc_private_stack_peer_identity_matches(fd,&expected) &&
        ohc_native_authority_binding(a,&current) && ohc_native_bindings_equal(b,&current) && ohc_lease_now()<end;
    close(fd);
    return ok;
}
