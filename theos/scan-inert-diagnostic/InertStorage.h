#ifndef OHC_INERT_STORAGE_H
#define OHC_INERT_STORAGE_H
#include <stdbool.h>
#include <string.h>

/* Only the observed iOS app data-container namespace. Accept the /var
 * alias for comparing OS reports; use /private/var for opening. */
static inline const char *id_data_path(const char *path) {
    return path && !strncmp(path,"/private/var/",13)?path+8:path;
}
static inline bool id_data_home(const char *path) {
    static const char prefix[]="/var/mobile/Containers/Data/Application/";
    path=id_data_path(path);
    if(!path || strncmp(path,prefix,sizeof(prefix)-1))return false;
    path+=sizeof(prefix)-1;
    if(strlen(path)!=36)return false;
    for(unsigned i=0;i<36;i++) {
        char c=path[i];
        if(i==8 || i==13 || i==18 || i==23){if(c!='-')return false;}
        else if(!((c>='0' && c<='9') || (c>='A' && c<='F') || (c>='a' && c<='f')))return false;
    }
    return true;
}
static inline bool id_data_library(const char *home,const char *library) {
    if(!id_data_home(home) || !library)return false;
    home=id_data_path(home);library=id_data_path(library);
    size_t n=strlen(home);
    return !strncmp(home,library,n) && !strcmp(library+n,"/Library");
}

#ifdef ID_APP_STORAGE
#include "InertProcess.h"
#include <errno.h>
#include <fcntl.h>
#include <sys/stat.h>
#include <unistd.h>

static const char id_test_directory[]="com.gcbond.openhc-inert-diagnostic.v1";
#define ID_DIR_FLAGS (O_RDONLY|O_DIRECTORY|O_NOFOLLOW|O_CLOEXEC)

static inline bool id_check_directory(int fd,uid_t owner,bool dedicated,
        id_evidence *ev,const char *statStage,const char *ownerStage,const char *modeStage) {
    struct stat s;
    if(fstat(fd,&s))return id_note(ev,statStage,errno);
    if(s.st_uid!=owner)return id_note(ev,ownerStage,0);
    if(!S_ISDIR(s.st_mode) || (dedicated?(s.st_mode&07777)!=0700:(s.st_mode&022)!=0))
        return id_note(ev,modeStage,0);
    return true;
}

/* A prior unresolved marker (including a link) blocks the new location.
 * Never migrate/remove it, or treat an unsafe/unreadable old path as absent. */
static inline bool id_check_legacy(int library,id_evidence *ev) {
    int support=openat(library,"Application Support",ID_DIR_FLAGS);
    if(support<0)return errno==ENOENT || id_note(ev,"legacy-support-open",errno);
    int old=openat(support,id_test_directory,ID_DIR_FLAGS),err=errno;
    close(support);
    if(old<0)return err==ENOENT || id_note(ev,"legacy-directory-open",err);
    struct stat s;
    int r=fstatat(old,"inert-unresolved",&s,AT_SYMLINK_NOFOLLOW);err=errno;
    close(old);
    if(!r)return id_note(ev,"legacy-fence-present",0);
    return err==ENOENT || id_note(ev,"legacy-fence-stat",err);
}

static inline int id_open_test_directory(int library,uid_t owner,id_evidence *ev) {
    if(!id_check_legacy(library,ev))return -1;
    if(mkdirat(library,id_test_directory,0700) && errno!=EEXIST) {
        id_note(ev,"test-directory-mkdir",errno);return -1;
    }
    int dir=openat(library,id_test_directory,ID_DIR_FLAGS);
    if(dir<0){id_note(ev,"test-directory-open",errno);return -1;}
    if(!id_check_directory(dir,owner,true,ev,"test-directory-stat","test-directory-owner","test-directory-mode")) {
        close(dir);return -1;
    }
    if(fsync(library)){id_note(ev,"library-sync",errno);close(dir);return -1;}
    return dir;
}
#endif
#endif
