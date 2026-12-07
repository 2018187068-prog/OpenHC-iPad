#define _DARWIN_C_SOURCE 1
#define _XOPEN_SOURCE 700
#define _POSIX_C_SOURCE 200809L
#if defined(__linux__) && !defined(_GNU_SOURCE)
#define _GNU_SOURCE 1
#endif
#include "ScanPrivateStackSessionCreate.h"
#include <errno.h>
#include <dirent.h>
#include <fcntl.h>
#include <limits.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#if defined(__linux__)
#include <sys/random.h>
#endif
#include <unistd.h>

static bool secure_random(void *buffer,size_t size) {
#if defined(__APPLE__)
    arc4random_buf(buffer,size);return true;
#elif defined(__linux__)
    unsigned char *p=buffer;
    while(size) {
        ssize_t n=getrandom(p,size,0);
        if(n<0 && errno==EINTR)continue;
        if(n<=0)return false;
        p+=(size_t)n;size-=(size_t)n;
    }
    return true;
#else
    (void)buffer;(void)size;return false;
#endif
}

static bool same_directory(int parent,const char *name,int child,uint64_t device,uint64_t inode) {
    struct stat pinned,named;
    return !fstat(child,&pinned) && !fstatat(parent,name,&named,AT_SYMLINK_NOFOLLOW) &&
        S_ISDIR(pinned.st_mode) && S_ISDIR(named.st_mode) && pinned.st_uid==geteuid() &&
        (pinned.st_mode&07777)==0700 && (uint64_t)pinned.st_dev==device &&
        (uint64_t)pinned.st_ino==inode && pinned.st_dev==named.st_dev && pinned.st_ino==named.st_ino;
}

static bool canonical_directory(int parent_fd,const char *canonical_parent) {
    if(parent_fd<0 || !canonical_parent || canonical_parent[0]!='/' ||
       strlen(canonical_parent)>=OHC_PRIVATE_STACK_SESSION_PATH_MAX)return false;
    struct stat parent,visible;
    char resolved[PATH_MAX];
    return realpath(canonical_parent,resolved) && !strcmp(resolved,canonical_parent) &&
        !fstat(parent_fd,&parent) && S_ISDIR(parent.st_mode) && parent.st_uid==geteuid() &&
        !(parent.st_mode&0022) && !lstat(resolved,&visible) && S_ISDIR(visible.st_mode) &&
        visible.st_dev==parent.st_dev && visible.st_ino==parent.st_ino && visible.st_uid==geteuid();
}

static bool session_name(const char name[29]) {
    if(memcmp(name,"ohc-",4) || name[28])return false;
    for(unsigned i=4;i<28;i++)if(!((name[i]>='0' && name[i]<='9') || (name[i]>='a' && name[i]<='f')))return false;
    return true;
}

bool ohc_private_stack_parent_exclusive(int parent_fd,const char *allowed_name) {
    if(parent_fd<0 || (allowed_name && (strlen(allowed_name)!=28 || !session_name(allowed_name))))return false;
    const int scan=openat(parent_fd,".",O_RDONLY|O_DIRECTORY|O_NOFOLLOW|O_CLOEXEC);
    if(scan<0)return false;
    DIR *dir=fdopendir(scan);
    if(!dir) {close(scan);return false;}
    bool found=false,ok=true;
    errno=0;
    for(struct dirent *entry;(entry=readdir(dir));) {
        if(!strcmp(entry->d_name,".") || !strcmp(entry->d_name,".."))continue;
        if(found || !allowed_name || strcmp(entry->d_name,allowed_name)) {ok=false;break;}
        found=true;
    }
    ok=ok && !errno && found==(allowed_name!=NULL);
    return closedir(dir)==0 && ok;
}

bool ohc_private_stack_session_create(ohc_private_stack_session *out,int parent_fd,
    const char *canonical_parent) {
    if(!out || out->active || !canonical_directory(parent_fd,canonical_parent))return false;
    ohc_private_stack_session fresh={.parent_fd=-1,.directory_fd=-1};
    fresh.parent_fd=fcntl(parent_fd,F_DUPFD_CLOEXEC,8);
    if(fresh.parent_fd<0)return false;
    for(unsigned attempt=0;attempt<32;attempt++) {
        unsigned char random[12];if(!secure_random(random,sizeof(random)))goto fail;
        static const char hex[]="0123456789abcdef";
        memcpy(fresh.name,"ohc-",4);
        for(size_t i=0;i<sizeof(random);i++){
            fresh.name[4+2*i]=hex[random[i]>>4];fresh.name[5+2*i]=hex[random[i]&15];
        }
        fresh.name[28]='\0';
        int written=snprintf(fresh.path,sizeof(fresh.path),"%s/%s",canonical_parent,fresh.name);
        if(written<0 || (size_t)written>=sizeof(fresh.path) ||
           (size_t)written+sizeof("/stack.sock")>OHC_PRIVATE_STACK_SESSION_PATH_MAX)goto fail;
        if(mkdirat(fresh.parent_fd,fresh.name,0700)) {
            if(errno==EEXIST)continue;
            goto fail;
        }
        fresh.directory_fd=openat(fresh.parent_fd,fresh.name,O_RDONLY|O_DIRECTORY|O_NOFOLLOW|O_CLOEXEC);
        struct stat created;
        if(fresh.directory_fd<0 || fstat(fresh.directory_fd,&created))goto fail;
        fresh.device=(uint64_t)created.st_dev;fresh.inode=(uint64_t)created.st_ino;
        if(!S_ISDIR(created.st_mode) || created.st_uid!=geteuid() || (created.st_mode&07777)!=0700 ||
           !same_directory(fresh.parent_fd,fresh.name,fresh.directory_fd,fresh.device,fresh.inode)) {
            goto fail;
        }
        fresh.active=true;*out=fresh;return true;
    }
fail:
    if(fresh.directory_fd>=0)close(fresh.directory_fd);
    if(fresh.parent_fd>=0)close(fresh.parent_fd);
    return false;
}

bool ohc_private_stack_session_close_empty(ohc_private_stack_session *session) {
    if(!session || !session->active)return false;
    const bool removed=session->parent_fd>=0 && session->directory_fd>=0 &&
        same_directory(session->parent_fd,session->name,session->directory_fd,session->device,session->inode) &&
        !unlinkat(session->parent_fd,session->name,AT_REMOVEDIR) && !fsync(session->parent_fd);
    const bool child_closed=session->directory_fd>=0 && !close(session->directory_fd);
    const bool parent_closed=session->parent_fd>=0 && !close(session->parent_fd);
    *session=(ohc_private_stack_session){.parent_fd=-1,.directory_fd=-1};
    return removed && child_closed && parent_closed;
}


bool ohc_private_stack_session_export(const ohc_private_stack_session *s,ohc_private_stack_session_pin *out) {
    if(!out)return false;
    *out=(ohc_private_stack_session_pin){0};
    if(!s || !s->active || !s->inode || !session_name(s->name) ||
       !same_directory(s->parent_fd,s->name,s->directory_fd,s->device,s->inode))return false;
    out->device=s->device;out->inode=s->inode;
    memcpy(out->name,s->name,sizeof(out->name));
    return true;
}

bool ohc_private_stack_session_reopen(ohc_private_stack_session *out,int parent_fd,
    const char *parent,const ohc_private_stack_session_pin *pin) {
    if(!out || out->active || !pin || !pin->inode || !session_name(pin->name) || !canonical_directory(parent_fd,parent))return false;
    ohc_private_stack_session fresh={.parent_fd=-1,.directory_fd=-1,.device=pin->device,.inode=pin->inode};
    memcpy(fresh.name,pin->name,sizeof(pin->name));
    const int written=snprintf(fresh.path,sizeof(fresh.path),"%s/%s",parent,pin->name);
    if(written<0 || (size_t)written+sizeof("/stack.sock")>sizeof(fresh.path))return false;
    fresh.parent_fd=fcntl(parent_fd,F_DUPFD_CLOEXEC,8);
    if(fresh.parent_fd<0)return false;
    fresh.directory_fd=openat(fresh.parent_fd,pin->name,O_RDONLY|O_DIRECTORY|O_NOFOLLOW|O_CLOEXEC);
    if(fresh.directory_fd<0 || !same_directory(fresh.parent_fd,pin->name,fresh.directory_fd,pin->device,pin->inode) ||
       !canonical_directory(fresh.parent_fd,parent)) {
        if(fresh.directory_fd>=0)close(fresh.directory_fd);
        close(fresh.parent_fd);return false;
    }
    fresh.active=true;*out=fresh;
    return true;
}
void ohc_private_stack_session_release(ohc_private_stack_session *s) {
    if(!s || !s->active)return;
    if(s->directory_fd>=0)close(s->directory_fd);
    if(s->parent_fd>=0)close(s->parent_fd);
    *s=(ohc_private_stack_session){.parent_fd=-1,.directory_fd=-1};
}
