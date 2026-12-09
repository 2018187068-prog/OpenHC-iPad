#define _DARWIN_C_SOURCE 1
#define _POSIX_C_SOURCE 200809L
#include "ScanDevicePrivateStackRoot.h"
#include <dirent.h>
#include <errno.h>
#include <string.h>
#include <fcntl.h>
#include <sys/stat.h>
#include <unistd.h>

static int open_named_stack_root(const char *name,bool create) {
    if(geteuid()!=0)return -1;
    const int parent=open(OHC_DEVICE_STACK_PARENT,O_RDONLY|O_DIRECTORY|O_NOFOLLOW|O_CLOEXEC);
    if(parent<0)return -1;
    struct stat info,named;
    int root=-1;
    if(!fstat(parent,&info) && S_ISDIR(info.st_mode) && info.st_uid==0 && !(info.st_mode&0022) &&
       (!create || !mkdirat(parent,name,0700) || errno==EEXIST)) {
        root=openat(parent,name,O_RDONLY|O_DIRECTORY|O_NOFOLLOW|O_CLOEXEC);
        if(root>=0 && (fstat(root,&info) || !S_ISDIR(info.st_mode) || info.st_uid!=0 || (info.st_mode&07777)!=0700 ||
           fstatat(parent,name,&named,AT_SYMLINK_NOFOLLOW) || named.st_dev!=info.st_dev || named.st_ino!=info.st_ino ||
           (create && fsync(parent)))) {
            close(root);root=-1;
        }
    }
    close(parent);
    return root;
}

#define ARM_RETRY_ROOT_NAME "openhc-p1-arm-retry"
static const char *const root_names[]={OHC_DEVICE_STACK_NAME,OHC_DEVICE_STACK_MAINTENANCE_NAME,ARM_RETRY_ROOT_NAME,"openhc-p1-post-release"};
static const char *const root_paths[]={OHC_DEVICE_STACK_ROOT,OHC_DEVICE_STACK_MAINTENANCE_ROOT,
    OHC_DEVICE_STACK_PARENT "/" ARM_RETRY_ROOT_NAME,OHC_DEVICE_STACK_PARENT "/openhc-p1-post-release"};

const char *ohc_device_stack_root_path(ohc_device_stack_namespace space) {
    return (unsigned)space<=OHC_STACK_POST_RELEASE?root_paths[space]:NULL;
}

int ohc_device_stack_open_root(bool create,ohc_device_stack_namespace space) {
    return (unsigned)space<=OHC_STACK_POST_RELEASE?open_named_stack_root(root_names[space],create):-1;
}

int ohc_device_stack_open_preservation_archive(void) {
    return open_named_stack_root("openhc-p1-maint-archive",true);
}

/* Old root/session entries are evidence. A populated, malformed or raced
 * directory cannot establish endpoint absence and must stay fenced. */
static bool old_root_quiet(int root,const char *path) {
    const int scan=fcntl(root,F_DUPFD_CLOEXEC,8);
    if(scan<0)return false;
    DIR *dir=fdopendir(scan);
    if(!dir) {close(scan);return false;}
    ohc_private_stack_session_pin pin={0};
    bool ok=true;
    for(;;) {
        errno=0;
        const struct dirent *entry=readdir(dir);
        if(!entry) {if(errno)ok=false;break;}
        if(!strcmp(entry->d_name,".") || !strcmp(entry->d_name,".."))continue;
        struct stat st;
        if(pin.inode || strlen(entry->d_name)!=sizeof(pin.name)-1 ||
           fstatat(root,entry->d_name,&st,AT_SYMLINK_NOFOLLOW) || !S_ISDIR(st.st_mode)) {ok=false;break;}
        pin.device=st.st_dev;pin.inode=st.st_ino;
        memcpy(pin.name,entry->d_name,sizeof(pin.name));
    }
    if(closedir(dir) || !ok)return false;
    if(!pin.inode)return ohc_private_stack_parent_exclusive(root,NULL);
    ohc_private_stack_session session={0};
    if(!ohc_private_stack_session_reopen(&session,root,path,&pin))return false;
    ok=ohc_private_stack_parent_exclusive(root,pin.name) &&
        ohc_private_stack_parent_exclusive(session.directory_fd,NULL);
    ohc_private_stack_session_release(&session);
    return ok;
}

static bool stack_namespaces_quiet(bool require_empty_successor) {
    if(geteuid()!=0)return false;
    const int parent=open(OHC_DEVICE_STACK_PARENT,O_RDONLY|O_DIRECTORY|O_NOFOLLOW|O_CLOEXEC);
    if(parent<0)return false;
    struct stat st;
    bool ok=!fstat(parent,&st) && st.st_uid==0 && !(st.st_mode&0022);
    const ohc_device_stack_namespace last=require_empty_successor?OHC_STACK_POST_RELEASE:OHC_STACK_ARM_RETRY;
    for(ohc_device_stack_namespace space=OHC_STACK_NORMAL;ok && space<=last;space++) {
        if(fstatat(parent,root_names[space],&st,AT_SYMLINK_NOFOLLOW)) {
            ok=errno==ENOENT;
            continue;
        }
        const int root=ohc_device_stack_open_root(false,space);
        if(root<0) {ok=false;break;}
        struct stat named,pinned;
        ok=!fstat(root,&pinned) && pinned.st_dev==st.st_dev && pinned.st_ino==st.st_ino &&
            (space==OHC_STACK_POST_RELEASE?ohc_private_stack_parent_exclusive(root,NULL):
                old_root_quiet(root,root_paths[space])) &&
            !fstatat(parent,root_names[space],&named,AT_SYMLINK_NOFOLLOW) && S_ISDIR(named.st_mode) &&
            named.st_dev==pinned.st_dev && named.st_ino==pinned.st_ino;
        close(root);
    }
    close(parent);
    return ok;
}

bool ohc_device_stack_old_sessions_quiet(void) {
    return stack_namespaces_quiet(false);
}

bool ohc_device_stack_post_release_ready(void) {
    return stack_namespaces_quiet(true);
}

static bool reopen_fixed(ohc_private_stack_session *out,const ohc_private_stack_session_pin *pin,ohc_device_stack_namespace space) {
    const int root=ohc_device_stack_open_root(false,space);
    if(root<0)return false;
    const char *path=ohc_device_stack_root_path(space);
    const bool found=ohc_private_stack_session_reopen(out,root,path,pin);
    const bool clean=found && ohc_private_stack_parent_exclusive(root,out->name);
    close(root);
    if(found && !clean)ohc_private_stack_session_release(out);
    return clean;
}

bool ohc_device_stack_reopen_session(ohc_private_stack_session *out,const ohc_private_stack_session_pin *pin) {
    if(!out || out->active || !pin)return false;
    ohc_private_stack_session match={0};
    for(ohc_device_stack_namespace space=OHC_STACK_NORMAL;space<=OHC_STACK_POST_RELEASE;space++) {
        ohc_private_stack_session candidate={0};
        if(!reopen_fixed(&candidate,pin,space))continue;
        if(match.active) {
            ohc_private_stack_session_release(&match);
            ohc_private_stack_session_release(&candidate);
            return false;
        }
        match=candidate;
    }
    if(!match.active)return false;
    *out=match;
    return true;
}
