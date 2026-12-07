#define _POSIX_C_SOURCE 200809L
#include "ScanPrivateStackObservation.h"
#include "ScanPrivateStackEndpoint.h"
#include <errno.h>
#include <fcntl.h>
#include <sys/stat.h>
#include <unistd.h>

static bool pinned_directory(int directory,const char *path,uint64_t device,uint64_t inode) {
    struct stat held,visible;
    return directory>=0 && path && path[0]=='/' && inode &&
        !fstat(directory,&held) && !lstat(path,&visible) && S_ISDIR(held.st_mode) &&
        S_ISDIR(visible.st_mode) && held.st_uid==geteuid() && (held.st_mode&07777)==0700 &&
        (uint64_t)held.st_dev==device && (uint64_t)held.st_ino==inode &&
        held.st_dev==visible.st_dev && held.st_ino==visible.st_ino;
}
bool ohc_private_stack_endpoint_absent(int directory,const char *path,uint64_t device,uint64_t inode) {
    struct stat entry;
    return pinned_directory(directory,path,device,inode) &&
        fstatat(directory,"stack.sock",&entry,AT_SYMLINK_NOFOLLOW)<0 && errno==ENOENT &&
        pinned_directory(directory,path,device,inode);
}
void ohc_private_stack_observe_endpoint(ohc_on_demand_facts *facts,int directory,
    const char *path,uint64_t device,uint64_t inode,bool (*verify_peer)(int,void *),void *context) {
    if(!facts)return;
    facts->endpoint=OHC_OD_ENDPOINT_UNKNOWN;
    facts->session_device=facts->session_inode=facts->endpoint_inode=0;
    if(!verify_peer || !pinned_directory(directory,path,device,inode))return;
    struct stat before,after;
    if(fstatat(directory,"stack.sock",&before,AT_SYMLINK_NOFOLLOW)) {
        if(errno==ENOENT && pinned_directory(directory,path,device,inode))
            facts->endpoint=OHC_OD_ENDPOINT_ABSENT;
        return;
    }
    const int peer=ohc_private_stack_endpoint_probe(directory,path,verify_peer,context);
    if(peer<0)return;
    const bool observed=!fstatat(directory,"stack.sock",&after,AT_SYMLINK_NOFOLLOW) &&
        S_ISSOCK(after.st_mode) && after.st_uid==geteuid() && (after.st_mode&07777)==0600 &&
        after.st_nlink==1 && before.st_dev==after.st_dev && before.st_ino==after.st_ino &&
        pinned_directory(directory,path,device,inode);
    close(peer);
    if(!observed)return;
    facts->endpoint=OHC_OD_ENDPOINT_OWNED;
    facts->session_device=device;facts->session_inode=inode;
    facts->endpoint_inode=(uint64_t)after.st_ino;
}
