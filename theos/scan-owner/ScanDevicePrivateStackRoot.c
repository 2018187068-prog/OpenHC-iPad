#define _DARWIN_C_SOURCE 1
#define _POSIX_C_SOURCE 200809L
#include "ScanDevicePrivateStackRoot.h"
#include <errno.h>
#include <fcntl.h>
#include <sys/stat.h>
#include <unistd.h>

int ohc_device_stack_open_root(bool create) {
    if(geteuid()!=0)return -1;
    const char *name=OHC_DEVICE_STACK_NAME;
    const int parent=open(OHC_DEVICE_STACK_PARENT,O_RDONLY|O_DIRECTORY|O_NOFOLLOW|O_CLOEXEC);
    if(parent<0)return -1;
    struct stat info;
    int root=-1;
    if(!fstat(parent,&info) && S_ISDIR(info.st_mode) && info.st_uid==0 && !(info.st_mode&0022) &&
       (!create || !mkdirat(parent,name,0700) || errno==EEXIST)) {
        root=openat(parent,name,O_RDONLY|O_DIRECTORY|O_NOFOLLOW|O_CLOEXEC);
        if(root>=0 && (fstat(root,&info) || !S_ISDIR(info.st_mode) || info.st_uid!=0 || (info.st_mode&07777)!=0700)) {
            close(root);root=-1;
        }
    }
    close(parent);
    return root;
}
