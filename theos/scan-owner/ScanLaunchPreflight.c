/* Manual, metadata-only target preflight. No admission/effect implementation.
 * Only self-created socketpairs and an exec of this same binary are used.
 * LOCAL_PEERTOKEN is socket last_pid evidence, never immutable app identity. */
#if defined(__linux__)
#define _GNU_SOURCE
#endif
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <poll.h>
#include <signal.h>
#include <spawn.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/un.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>
#ifdef __APPLE__
#include <mach/message.h>
#include <mach-o/dyld.h>
#include <sys/sysctl.h>
#endif

static int64_t now_ms(void) {
    struct timespec t;
    if(clock_gettime(CLOCK_MONOTONIC,&t))return -1;
    return (int64_t)t.tv_sec*1000+t.tv_nsec/1000000;
}
static int ready(int fd,short events,int64_t end) {
    for(;;) {
        int64_t t=now_ms();if(t<0 || t>=end)return 0;
        struct pollfd p={fd,events,0};
        int r=poll(&p,1,(int)(end-t));
        if(r<0 && errno==EINTR)continue;
        return r>0 && (p.revents&events) && !(p.revents&(POLLERR|POLLNVAL));
    }
}
static int transfer(int fd,void *bytes,size_t size,int sending,int64_t end) {
    size_t offset=0;
    while(offset<size) {
        if(!ready(fd,sending?POLLOUT:POLLIN,end))return 0;
        ssize_t n=sending?send(fd,(char *)bytes+offset,size-offset,0):
            recv(fd,(char *)bytes+offset,size-offset,0);
        if(n>0)offset+=(size_t)n;
        else if(n==0 || (errno!=EINTR && errno!=EAGAIN && errno!=EWOULDBLOCK))return 0;
    }
    return 1;
}
static int connected(int fd) {
    int type=0;socklen_t n=sizeof(type);
    struct sockaddr_un peer={0};socklen_t length=sizeof(peer);
    return !getsockopt(fd,SOL_SOCKET,SO_TYPE,&type,&n) && n==sizeof(type) &&
        type==SOCK_STREAM && !getpeername(fd,(struct sockaddr *)&peer,&length) &&
        peer.sun_family==AF_UNIX;
}
static int child(void) {
    int64_t start=now_ms();int request=-1;
    if(start<0 || !connected(3) || !connected(4) ||
       !transfer(3,&request,sizeof(request),0,start+1200) || request<8)return 80;
    errno=0;int closed=fcntl(request,F_GETFD)<0 && errno==EBADF;
    int reply[3]={closed,!(fcntl(3,F_GETFD)&FD_CLOEXEC),
        !(fcntl(4,F_GETFD)&FD_CLOEXEC)};
    char media='M';
    return transfer(4,&media,1,1,start+1200) &&
        transfer(3,reply,sizeof(reply),1,start+1200)?0:81;
}
static void metadata(const char *key,const char *name) {
    char value[64]="unavailable";
#ifdef __APPLE__
    size_t n=sizeof(value);
    if(sysctlbyname(name,value,&n,NULL,0) || !n || n>sizeof(value) ||
       value[n-1]!=0)strcpy(value,"unavailable");
#else
    (void)name;
#endif
    for(size_t i=0;value[i];i++) {
        char c=value[i];
        if(!((c>='A'&&c<='Z') || (c>='a'&&c<='z') ||
             (c>='0'&&c<='9') || c=='.' || c==',' || c=='_' || c=='-')) {
            strcpy(value,"unavailable");break;
        }
    }
    printf("%s=%s\n",key,value);
}
static int make_pair(int pair[2]) {
    if(socketpair(AF_UNIX,SOCK_STREAM,0,pair))return 0;
    for(unsigned i=0;i<2;i++) {
        int moved=fcntl(pair[i],F_DUPFD_CLOEXEC,8);
        if(moved<0)return 0;
        close(pair[i]);pair[i]=moved;
        int flags=fcntl(moved,F_GETFL);
        if(flags<0 || fcntl(moved,F_SETFL,flags|O_NONBLOCK))return 0;
#ifdef __APPLE__
        int one=1;
        if(setsockopt(moved,SOL_SOCKET,SO_NOSIGPIPE,&one,sizeof(one)))return 0;
#endif
    }
    return 1;
}
static int preflight(void) {
    int fd[4]={-1,-1,-1,-1},sentinel=-1,ok=0,reaped=0,status=0;
    int spawn_error=0,token_error=ENOTSUP,token_pid_match=0,peer_ids_match=0;
    int reply[3]={0};char media=0;pid_t pid=-1;
    int actions_ready=0,attr_ready=0;
    posix_spawn_file_actions_t actions;posix_spawnattr_t attr;
    int64_t start=now_ms();
    if(start<0)goto cleanup;
    struct sigaction disposition={0};disposition.sa_handler=SIG_DFL;
    sigemptyset(&disposition.sa_mask);
    if(sigaction(SIGCHLD,&disposition,NULL))goto cleanup;
    disposition.sa_handler=SIG_IGN;
    if(sigaction(SIGPIPE,&disposition,NULL))goto cleanup;
    if(!make_pair(fd) || !make_pair(fd+2))goto cleanup;
    /* Deliberately NOT CLOEXEC: Darwin must exclude ambient descriptors even
     * if their creator forgot the flag. Do not clobber any inherited fd. */
    sentinel=fcntl(fd[0],F_DUPFD,8);if(sentinel<0)goto cleanup;
    char executable[PATH_MAX];
#ifdef __APPLE__
    char raw[PATH_MAX];uint32_t length=sizeof(raw);
    if(_NSGetExecutablePath(raw,&length) || !realpath(raw,executable))goto cleanup;
#else
    ssize_t length=readlink("/proc/self/exe",executable,sizeof(executable)-1);
    if(length<=0 || (size_t)length>=sizeof(executable)-1)goto cleanup;
    executable[length]=0;
#endif
    spawn_error=posix_spawn_file_actions_init(&actions);
    if(spawn_error)goto cleanup;
    actions_ready=1;
    spawn_error=posix_spawnattr_init(&attr);
    if(spawn_error)goto cleanup;
    attr_ready=1;
    short flags=POSIX_SPAWN_SETSIGDEF|POSIX_SPAWN_SETSIGMASK;
#ifdef __APPLE__
    flags|=POSIX_SPAWN_CLOEXEC_DEFAULT;
#endif
    sigset_t defaults,mask;sigemptyset(&defaults);sigemptyset(&mask);
    sigaddset(&defaults,SIGCHLD);sigaddset(&defaults,SIGTERM);sigaddset(&defaults,SIGINT);
    if((spawn_error=posix_spawnattr_setflags(&attr,flags)) ||
       (spawn_error=posix_spawnattr_setsigdefault(&attr,&defaults)) ||
       (spawn_error=posix_spawnattr_setsigmask(&attr,&mask)))goto cleanup;
    for(int i=0;i<3;i++)
        if((spawn_error=posix_spawn_file_actions_addopen(&actions,i,"/dev/null",i?O_WRONLY:O_RDONLY,0)))goto cleanup;
    if((spawn_error=posix_spawn_file_actions_adddup2(&actions,fd[1],3)) ||
       (spawn_error=posix_spawn_file_actions_adddup2(&actions,fd[3],4)))goto cleanup;
#ifndef __APPLE__
    /* Portable harness only: NOT a test of Darwin CLOEXEC_DEFAULT. */
    if((spawn_error=posix_spawn_file_actions_addclose(&actions,sentinel)))goto cleanup;
#endif
    char *args[]={executable,"--child",NULL};
    char *environment[]={"PATH=/usr/bin:/bin",NULL};
    spawn_error=posix_spawn(&pid,executable,&actions,&attr,args,environment);
    if(spawn_error){pid=-1;goto cleanup;}
    close(fd[1]);fd[1]=-1;close(fd[3]);fd[3]=-1;
    if(!transfer(fd[0],&sentinel,sizeof(sentinel),1,start+2000) ||
       !transfer(fd[0],reply,sizeof(reply),0,start+2000) ||
       !transfer(fd[2],&media,1,0,start+2000))goto cleanup;
#if defined(__APPLE__) && defined(LOCAL_PEERTOKEN)
    audit_token_t token={{0}};socklen_t n=sizeof(token);uid_t uid;gid_t gid;
    if(getsockopt(fd[0],SOL_LOCAL,LOCAL_PEERTOKEN,&token,&n))token_error=errno;
    else if(n!=sizeof(token))token_error=EPROTO;
    else {
        token_error=0;token_pid_match=token.val[5]==(uint32_t)pid;
        peer_ids_match=!getpeereid(fd[0],&uid,&gid) && token.val[1]==uid && token.val[2]==gid;
    }
#endif
    ok=reply[0]==1 && reply[1]==1 && reply[2]==1 && media=='M';
cleanup:
    if(attr_ready)posix_spawnattr_destroy(&attr);
    if(actions_ready)posix_spawn_file_actions_destroy(&actions);
    for(unsigned i=0;i<4;i++)if(fd[i]>=0)close(fd[i]);
    if(sentinel>=0)close(sentinel);
    /* Own only this unreaped direct child. Lost wait ownership discards PID;
     * it never falls through to kill(saved_pid). No effect/recovery receipt. */
    if(pid>0) {
        int64_t end=now_ms()+600;
        for(;;) {
            pid_t r=waitpid(pid,&status,WNOHANG);
            if(r==pid){reaped=1;break;}
            if(r<0 && errno!=EINTR)break;
            int64_t t=now_ms();
            if(t<0 || t>=end) {
                (void)kill(pid,SIGKILL);
                /* This child has only bounded local operations; still do not
                 * turn unobserved exit into a successful cleanup claim. */
                int64_t limit=t+600;
                do {
                    r=waitpid(pid,&status,WNOHANG);
                    if(r==pid){reaped=1;break;}
                    if(r<0 && errno!=EINTR)break;
                    struct timespec pause={0,10000000};(void)nanosleep(&pause,NULL);
                    t=now_ms();
                }while(t>=0 && t<limit);
                ok=0;break;
            }
            struct timespec pause={0,10000000};(void)nanosleep(&pause,NULL);
        }
    }
    ok=ok && reaped && WIFEXITED(status) && WEXITSTATUS(status)==0;
    puts("schema=openhc-launch-preflight-v1");
#ifdef __APPLE__
    puts("platform=darwin\nambient_close=cloexec-default");
#else
    puts("platform=posix-harness\nambient_close=explicit-test-only");
#endif
    metadata("machine","hw.machine");metadata("os_release","kern.osrelease");metadata("os_build","kern.osversion");
    struct stat rootless;
    printf("rootless_link=%d\n",!lstat("/var/jb",&rootless) && S_ISLNK(rootless.st_mode));
    printf("transport_ok=%d\nambient_fd_closed=%d\nchild_reaped=%d\nspawn_error=%d\n",
        ok,reply[0]==1,reaped,spawn_error);
    printf("peer_token_errno=%d\npeer_token_child_pid_match=%d\npeer_ids_match=%d\n",
        token_error,token_pid_match,peer_ids_match);
    puts("issuer_authority=0\nindependent_recovery=0\nproduction_admission=deny-all");
    return ok?0:1;
}
int main(int argc,char **argv) {
    if(argc==2 && !strcmp(argv[1],"--child"))return child();
    if(argc!=2 || strcmp(argv[1],"--preflight"))return 64;
    return preflight();
}
