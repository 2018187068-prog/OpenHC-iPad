#if defined(__linux__) && !defined(_POSIX_C_SOURCE)
#define _POSIX_C_SOURCE 200809L
#endif
#include "ScanPrivateStackEndpoint.h"
#include <errno.h>
#include <fcntl.h>
#include <stddef.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/un.h>
#include <unistd.h>

static const char name[]="stack.sock";
static bool directory_matches(int fd,const char *path) {
    struct stat pin,visible;
    return !fstat(fd,&pin) && !lstat(path,&visible) && S_ISDIR(pin.st_mode) && S_ISDIR(visible.st_mode) &&
        pin.st_uid==geteuid() && (pin.st_mode&07777)==0700 &&
        pin.st_dev==visible.st_dev && pin.st_ino==visible.st_ino;
}
static bool socket_node(int fd,struct stat *s) {
    return !fstatat(fd,name,s,AT_SYMLINK_NOFOLLOW) && S_ISSOCK(s->st_mode) && s->st_uid==geteuid() &&
        s->st_nlink==1;
}
static bool remove_ours(int fd,dev_t device,ino_t inode) {
    struct stat current;
    return socket_node(fd,&current) && current.st_dev==device && current.st_ino==inode && !unlinkat(fd,name,0);
}
static socklen_t address(struct sockaddr_un *addr,int directory,const char *path) {
    if(directory<0 || !path || path[0]!='/')return 0;
    *addr=(struct sockaddr_un){.sun_family=AF_UNIX};
    const size_t n=strnlen(path,sizeof(addr->sun_path));
    if(n<2 || n+1+sizeof(name)>sizeof(addr->sun_path) || path[n-1]=='/' || !directory_matches(directory,path))
        return 0;
    memcpy(addr->sun_path,path,n);addr->sun_path[n]='/';memcpy(addr->sun_path+n+1,name,sizeof(name));
    const socklen_t length=(socklen_t)(offsetof(struct sockaddr_un,sun_path)+n+1+sizeof(name));
#ifdef __APPLE__
    addr->sun_len=(unsigned char)length;
#endif
    return length;
}
bool ohc_private_stack_endpoint_open(ohc_private_stack_endpoint *e,int directory,const char *path) {
    if(!e || e->active)return false;
    struct sockaddr_un addr;
    const socklen_t length=address(&addr,directory,path);
    if(!length)return false;
    const int own_dir=fcntl(directory,F_DUPFD_CLOEXEC,8);
    if(own_dir<0)return false;
    struct stat s;
    int listener=-1;
    if(!fstatat(own_dir,name,&s,AT_SYMLINK_NOFOLLOW) || errno!=ENOENT)goto fail;
    listener=socket(AF_UNIX,SOCK_STREAM,0);
    if(listener<0 || fcntl(listener,F_SETFD,FD_CLOEXEC))goto fail;
    mode_t old_mask=umask(0177);
    int bind_result=bind(listener,(struct sockaddr *)&addr,length);
    int bind_error=errno;
    (void)umask(old_mask);
    errno=bind_error;
    if(bind_result || !directory_matches(own_dir,path) || !socket_node(own_dir,&s))goto fail;
    const dev_t device=s.st_dev;const ino_t inode=s.st_ino;
    if((s.st_mode&07777)!=0600 || listen(listener,2)) {
        (void)remove_ours(own_dir,device,inode);goto fail;
    }
    *e=(ohc_private_stack_endpoint){.directory=own_dir,.listener=listener,.device=device,.inode=inode,.active=true};
    return true;
fail:
    if(listener>=0)(void)close(listener);
    (void)close(own_dir);
    return false;
}
bool ohc_private_stack_endpoint_close(ohc_private_stack_endpoint *e) {
    if(!e || !e->active)return false;
    const bool closed=!close(e->listener);
    const bool removed=remove_ours(e->directory,e->device,e->inode);
    const bool released=!close(e->directory);
    *e=(ohc_private_stack_endpoint){.directory=-1,.listener=-1};
    return closed && removed && released;
}

static int connect_endpoint(int directory,const char *path,uint64_t listener_inode,
    bool (*verify_peer)(int,void *),void *context) {
    struct sockaddr_un addr;
    const socklen_t length=address(&addr,directory,path);
    struct stat before,after;
    if(!length || !verify_peer || !socket_node(directory,&before) || (before.st_mode&07777)!=0600 ||
       (listener_inode && listener_inode!=(uint64_t)before.st_ino))
        return -1;
    const int fd=socket(AF_UNIX,SOCK_STREAM,0);
    if(fd<0)return -1;
#ifdef __APPLE__
    /* The verifier may perform bounded state I/O. A disappearing daemon must
     * fail the probe without terminating the independent observer. */
    int one=1;
    if(setsockopt(fd,SOL_SOCKET,SO_NOSIGPIPE,&one,sizeof(one))) {
        (void)close(fd);return -1;
    }
#endif
    /* A would-block queue is not proof. Never block the observer or retry
     * against a newly appeared endpoint within this call. */
    if(fcntl(fd,F_SETFD,FD_CLOEXEC) || fcntl(fd,F_SETFL,O_NONBLOCK) ||
       connect(fd,(struct sockaddr *)&addr,length) || !verify_peer(fd,context) ||
       !directory_matches(directory,path) || !socket_node(directory,&after) ||
       (after.st_mode&07777)!=0600 || before.st_dev!=after.st_dev || before.st_ino!=after.st_ino) {
        (void)close(fd);return -1;
    }
    return fd;
}

int ohc_private_stack_endpoint_probe(int directory,const char *path,
    bool (*verify_peer)(int,void *),void *context) {
    return connect_endpoint(directory,path,0,verify_peer,context);
}

int ohc_private_stack_endpoint_connect_pinned(int directory,const char *path,
    uint64_t listener_inode,bool (*verify_peer)(int,void *),void *context) {
    return listener_inode?connect_endpoint(directory,path,listener_inode,verify_peer,context):-1;
}
