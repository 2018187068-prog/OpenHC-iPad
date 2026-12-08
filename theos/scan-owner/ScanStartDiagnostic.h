#ifndef OHC_START_DIAGNOSTIC_H
#define OHC_START_DIAGNOSTIC_H
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <sys/stat.h>
#include <unistd.h>

/* Only fixed labels and OS return codes reach this sink. The operator
 * pre-creates the file. No log creation, rotation, or journal mutation. */
static inline void ohc_start_diagnostic(const char *phase,const char *reason,int status) {
    const int saved=errno;
    if(geteuid()!=0)goto done;
    const int db=open("/var/jb/var/db",O_RDONLY|O_DIRECTORY|O_NOFOLLOW|O_CLOEXEC);
    if(db<0)goto done;
    struct stat st;
    const int root=(!fstat(db,&st) && st.st_uid==0 && !(st.st_mode&0022))?
        openat(db,"openhc-owner-candidate",O_RDONLY|O_DIRECTORY|O_NOFOLLOW|O_CLOEXEC):-1;
    close(db);
    if(root<0)goto done;
    struct stat entry;
    const int file=(!fstat(root,&st) && st.st_uid==0 && (st.st_mode&07777)==0700 &&
        !fstatat(root,"start-diagnostic.log",&entry,AT_SYMLINK_NOFOLLOW) && S_ISREG(entry.st_mode) &&
        entry.st_uid==0 && entry.st_nlink==1 && (entry.st_mode&07777)==0600)?
        openat(root,"start-diagnostic.log",O_WRONLY|O_APPEND|O_NONBLOCK|O_NOFOLLOW|O_CLOEXEC):-1;
    close(root);
    if(file<0)goto done;
    if(!fstat(file,&st) && S_ISREG(st.st_mode) && st.st_uid==0 && st.st_nlink==1 &&
       (st.st_mode&07777)==0600 && st.st_dev==entry.st_dev && st.st_ino==entry.st_ino && st.st_size>=0 && st.st_size<65536) {
        char line[160];
        const int n=snprintf(line,sizeof(line),"OPENHC_START_DIAG phase=%s reason=%s status=%d\n",phase,reason,status);
        if(n>0 && (size_t)n<sizeof(line))(void)write(file,line,(size_t)n);
    }
    close(file);
done:
    errno=saved;
}
#endif
