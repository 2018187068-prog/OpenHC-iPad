#define _XOPEN_SOURCE 700
#define _DARWIN_C_SOURCE 1
#define _POSIX_C_SOURCE 200809L
#include "ScanPrivateStackSession.h"
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <stdio.h>
#include <string.h>
#include <stdlib.h>
#include <sys/stat.h>
#include <sys/un.h>
#include <unistd.h>

bool ohc_private_stack_session_resolve(const char *directory,
    char *canonical_directory,size_t canonical_capacity,
    char *socket_path,size_t socket_capacity){
    if(!directory || directory[0]!='/' || !canonical_directory || !canonical_capacity ||
       !socket_path || !socket_capacity || strlen(directory)>=PATH_MAX)return false;
    char resolved[PATH_MAX];
    if(!realpath(directory,resolved) || strcmp(resolved,directory))return false;
    const size_t n=strlen(resolved);
    if(n+1>canonical_capacity || n+sizeof("/stack.sock")>socket_capacity ||
       n+sizeof("/stack.sock")>sizeof(((struct sockaddr_un *)0)->sun_path))return false;
    struct stat visible,pinned,endpoint;
    if(lstat(resolved,&visible) || !S_ISDIR(visible.st_mode) || visible.st_uid!=geteuid() ||
       (visible.st_mode&07777)!=0700)return false;
    int fd=open(resolved,O_RDONLY|O_DIRECTORY|O_NOFOLLOW|O_CLOEXEC);
    if(fd<0)return false;
    bool ok=!fstat(fd,&pinned) && S_ISDIR(pinned.st_mode) && pinned.st_uid==geteuid() &&
        (pinned.st_mode&07777)==0700 && pinned.st_dev==visible.st_dev && pinned.st_ino==visible.st_ino;
    if(ok){
        if(!fstatat(fd,"stack.sock",&endpoint,AT_SYMLINK_NOFOLLOW))ok=false;
        else if(errno!=ENOENT)ok=false;
    }
    close(fd);
    if(!ok)return false;
    memcpy(canonical_directory,resolved,n+1);
    int written=snprintf(socket_path,socket_capacity,"%s/stack.sock",resolved);
    return written>=0 && (size_t)written==n+sizeof("/stack.sock")-1;
}
