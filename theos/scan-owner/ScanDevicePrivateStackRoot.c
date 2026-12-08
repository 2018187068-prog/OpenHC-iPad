#define _DARWIN_C_SOURCE 1
#define _POSIX_C_SOURCE 200809L
#include "ScanDevicePrivateStackRoot.h"
#include <errno.h>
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

int ohc_device_stack_open_root(bool create,bool maintenance) {
    return open_named_stack_root(maintenance?OHC_DEVICE_STACK_MAINTENANCE_NAME:OHC_DEVICE_STACK_NAME,create);
}

int ohc_device_stack_open_preservation_archive(void) {
    return open_named_stack_root("openhc-p1-maint-archive",true);
}

static bool reopen_fixed(ohc_private_stack_session *out,const ohc_private_stack_session_pin *pin,bool maintenance) {
    const int root=ohc_device_stack_open_root(false,maintenance);
    if(root<0)return false;
    const char *path=maintenance?OHC_DEVICE_STACK_MAINTENANCE_ROOT:OHC_DEVICE_STACK_ROOT;
    const bool found=ohc_private_stack_session_reopen(out,root,path,pin);
    const bool clean=found && ohc_private_stack_parent_exclusive(root,out->name);
    close(root);
    if(found && !clean)ohc_private_stack_session_release(out);
    return clean;
}

bool ohc_device_stack_reopen_session(ohc_private_stack_session *out,const ohc_private_stack_session_pin *pin) {
    if(!out || out->active || !pin)return false;
    ohc_private_stack_session normal={0},maintenance={0};
    const bool old=reopen_fixed(&normal,pin,false);
    const bool next=reopen_fixed(&maintenance,pin,true);
    if(old==next) {
        ohc_private_stack_session_release(&normal);
        ohc_private_stack_session_release(&maintenance);
        return false;
    }
    *out=old?normal:maintenance;
    return true;
}
