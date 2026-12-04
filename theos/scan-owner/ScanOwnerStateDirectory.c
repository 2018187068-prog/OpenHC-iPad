#define _POSIX_C_SOURCE 200809L
#ifdef __APPLE__
#define _DARWIN_C_SOURCE
#endif
#include "ScanOwnerStateDirectory.h"
#include <errno.h>
#include <fcntl.h>
#include <stdbool.h>
#include <sys/stat.h>
#include <unistd.h>

static bool verify_directory(int fd,uid_t owner,bool leaf) {
    struct stat st;
    if(fstat(fd,&st))return false;
    if(!S_ISDIR(st.st_mode)){errno=ENOTDIR;return false;}
    mode_t mode=st.st_mode&07777;
    if(st.st_uid!=owner || (leaf?mode!=0700:(mode&07022)!=0 || (mode&0500)!=0500)) {
        errno=EPERM;return false;
    }
    return true;
}

/* Check each opened object, not a pre-open stat that could name a different
 * inode. Trusted root must control its namespace for the whole transaction. */
static int open_leaf(int root,uid_t owner,const char *leaf) {
    const char *const parts[]={"var","lib","openhc",leaf};
    if(!verify_directory(root,owner,false))return -1;
    int parent=root;
    for(unsigned i=0;i<sizeof(parts)/sizeof(parts[0]);i++) {
        int child=openat(parent,parts[i],O_RDONLY|O_DIRECTORY|O_NOFOLLOW|O_CLOEXEC);
        int err=child<0?errno:0;
        if(parent!=root)close(parent);
        if(child<0){errno=err;return -1;}
        if(!verify_directory(child,owner,i+1==sizeof(parts)/sizeof(parts[0]))) {
            err=errno;close(child);errno=err;return -1;
        }
        parent=child;
    }
    return parent;
}

static int open_directory(int root,uid_t owner) {
    return open_leaf(root,owner,"owner");
}

int ohc_owner_state_directory_open(int verified_root) {
    return open_directory(verified_root,0);
}

int ohc_owner_noradio_state_directory_open(int verified_root) {
    return open_leaf(verified_root,0,"no-radio-once");
}
