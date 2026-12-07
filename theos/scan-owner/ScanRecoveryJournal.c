#if defined(__linux__) && !defined(_POSIX_C_SOURCE)
#define _POSIX_C_SOURCE 200809L
#endif
#include "ScanRecoveryJournal.h"
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <string.h>
#include <sys/file.h>
#include <sys/stat.h>
#include <unistd.h>
static bool regular(int fd) {
    struct stat s;return !fstat(fd,&s) && S_ISREG(s.st_mode) && s.st_uid==geteuid() &&
        (s.st_mode&07777)==0600 && s.st_nlink==1;
}
static bool transfer(int fd,uint8_t *b,size_t n,bool writing) {
    while(n) {
        ssize_t got=writing?write(fd,b,n):read(fd,b,n);
        if(got<0 && errno==EINTR)continue;
        if(got<=0)return false;
        b+=got;n-=(size_t)got;
    }return true;
}
void ohc_recovery_journal_close(ohc_recovery_journal *j) {
    if(!j)return;
    if(j->file>=0)close(j->file);
    if(j->lock>=0)close(j->lock);
    if(j->directory>=0)close(j->directory);
    j->file=j->lock=j->directory=-1;j->writable=false;
}
bool ohc_recovery_journal_write(ohc_recovery_journal *j,const ohc_recovery_record *r) {
    uint8_t bytes[OHC_RECOVERY_RECORD_SIZE];
    if(!j || !j->writable || j->failed || !r || !ohc_recovery_record_encode(r,bytes) ||
       (j->last.sequence && !ohc_recovery_record_follows(&j->last,r)) ||
       (!j->last.sequence && (r->sequence!=1 || r->state!=OHC_N_NEW ||
        r->child!=OHC_R_NOT_STARTED || r->intent || r->revoked)))return false;
    if(!transfer(j->file,bytes,sizeof(bytes),true) || fsync(j->file) || fsync(j->directory)) {
        j->failed=true;j->writable=false;return false;
    }
    j->last=*r;return true;
}
static bool read_existing(int fd,ohc_recovery_record *out) {
    struct stat s;
    ohc_recovery_record last={0};
    if(fd<0 || !regular(fd) || fstat(fd,&s) || s.st_size<=0 ||
       s.st_size%OHC_RECOVERY_RECORD_SIZE || s.st_size>OHC_RECOVERY_MAX_RECORDS*OHC_RECOVERY_RECORD_SIZE)return false;
    for(off_t at=0;at<s.st_size;at+=OHC_RECOVERY_RECORD_SIZE) {
        uint8_t bytes[OHC_RECOVERY_RECORD_SIZE];ohc_recovery_record next;
        if(!transfer(fd,bytes,sizeof(bytes),false) || !ohc_recovery_record_decode(&next,bytes) ||
           (!at && (next.sequence!=1 || next.state!=OHC_N_NEW || next.child!=OHC_R_NOT_STARTED || next.intent || next.revoked)) ||
           (at && !ohc_recovery_record_follows(&last,&next)))return false;
        last=next;
    }
    struct stat after;
    if(fstat(fd,&after) || after.st_size!=s.st_size)return false;
    *out=last;
    return true;
}
static bool recovery_directory(int fd) {
    struct stat s;
    return !fstat(fd,&s) && S_ISDIR(s.st_mode) && s.st_uid==geteuid() && (s.st_mode&07777)==0700;
}
static int open_existing(int directory) {
    return openat(directory,"recovery.journal",O_RDONLY|O_NOFOLLOW|O_CLOEXEC|O_NONBLOCK);
}
static ohc_recovery_open_result record_status(const ohc_recovery_record *record) {
    return record->state==OHC_N_RESTORED?OHC_R_FINALIZED:OHC_R_OUTSTANDING;
}

ohc_recovery_open_result ohc_recovery_journal_inspect(int directory,ohc_recovery_record *out) {
    if(!out)return OHC_R_STORAGE_ERROR;
    *out=(ohc_recovery_record){0};
    if(!recovery_directory(directory))return OHC_R_STORAGE_ERROR;
    const int lock=openat(directory,"recovery.lock",O_RDONLY|O_NOFOLLOW|O_CLOEXEC|O_NONBLOCK);
    if(lock<0) {
        /* A newly created directory, absent lock, or raced startup cannot
         * establish idle. Never create a lock or recovery record here. */
        return OHC_R_STORAGE_ERROR;
    }
    ohc_recovery_open_result result=OHC_R_STORAGE_ERROR;
    if(regular(lock) && !flock(lock,LOCK_SH|LOCK_NB)) {
        const int fd=open_existing(directory);
        if(fd>=0) {
            if(read_existing(fd,out))result=record_status(out);
            close(fd);
        }
    }
    close(lock);
    return result;
}
static const char start_lock[]="start.lock";
static const char active_slot[]="active";

static bool same_named_inode(int directory,const char *name,int fd) {
    struct stat held,named;
    return !fstat(fd,&held) && !fstatat(directory,name,&named,AT_SYMLINK_NOFOLLOW) &&
        held.st_dev==named.st_dev && held.st_ino==named.st_ino;
}
bool ohc_recovery_journal_read_bound(int directory,const ohc_native_binding *binding,
    const uint8_t guard_incarnation[16],ohc_recovery_record *out) {
    if(!out)return false;
    *out=(ohc_recovery_record){0};
    if(!binding || !guard_incarnation || !recovery_directory(directory))return false;
    const int fd=open_existing(directory);
    if(fd<0)return false;
    ohc_recovery_record candidate;
    const bool matches=read_existing(fd,&candidate) && same_named_inode(directory,"recovery.journal",fd) &&
        ohc_native_bindings_equal(binding,&candidate.binding) &&
        !memcmp(guard_incarnation,candidate.guard_incarnation,sizeof(candidate.guard_incarnation));
    close(fd);
    if(matches)*out=candidate;
    return matches;
}
static bool start_locked(int root,int lock) {
    return recovery_directory(root) && regular(lock) && same_named_inode(root,start_lock,lock) &&
        !flock(lock,LOCK_EX|LOCK_NB);
}
int ohc_recovery_open_start_root(int database) {
    static const char name[]="openhc-owner-candidate";
    struct stat parent;
    if(fstat(database,&parent) || !S_ISDIR(parent.st_mode) || parent.st_uid!=geteuid() ||
       (parent.st_mode & 0022))return -1;
    if(mkdirat(database,name,0700) && errno!=EEXIST)return -1;
    const int root=openat(database,name,O_RDONLY|O_DIRECTORY|O_NOFOLLOW|O_CLOEXEC);
    if(root<0)return -1;
    if(recovery_directory(root) && same_named_inode(database,name,root) && !fsync(database))return root;
    close(root);
    return -1;
}
int ohc_recovery_start_lock(int root) {
    if(!recovery_directory(root))return -1;
    const int fd=openat(root,start_lock,O_RDWR|O_CREAT|O_NOFOLLOW|O_CLOEXEC|O_NONBLOCK,0600);
    if(fd<0)return -1;
    if(start_locked(root,fd))return fd;
    close(fd);
    return -1;
}
int ohc_recovery_start_reserve(int root,int lock) {
    if(!start_locked(root,lock))return -1;
    const int active=openat(root,active_slot,O_RDONLY|O_DIRECTORY|O_NOFOLLOW|O_CLOEXEC);
    if(active<0 && errno!=ENOENT)return -1;
    if(active>=0) {
        ohc_recovery_record record;
        bool finalized=ohc_recovery_journal_inspect(active,&record)==OHC_R_FINALIZED &&
            record.absent_baseline_query && !record.legacy_stack_unknown &&
            !record.legacy_endpoint_unknown && !record.intent && record.revoked;
        char archive[sizeof("recovered-")+2*sizeof(record.guard_incarnation)]="recovered-";
        static const char hex[]="0123456789abcdef";
        for(size_t i=0;finalized && i<sizeof(record.guard_incarnation);i++) {
            const uint8_t byte=record.guard_incarnation[i];
            archive[sizeof("recovered-")-1+2*i]=hex[byte>>4];
            archive[sizeof("recovered-")+2*i]=hex[byte&15];
        }
        struct stat existing;
        finalized=finalized && same_named_inode(root,active_slot,active) &&
            fstatat(root,archive,&existing,AT_SYMLINK_NOFOLLOW)<0 && errno==ENOENT &&
            !renameat(root,active_slot,root,archive) && !fsync(root);
        close(active);
        if(!finalized)return -1;
    }
    if(mkdirat(root,active_slot,0700) || fsync(root))return -1;
    const int reservation=openat(root,active_slot,O_RDONLY|O_DIRECTORY|O_NOFOLLOW|O_CLOEXEC);
    if(recovery_directory(reservation) && same_named_inode(root,active_slot,reservation))return reservation;
    if(reservation>=0)close(reservation);
    return -1;
}
bool ohc_recovery_start_discard_empty(int root,int lock,int reservation) {
    return start_locked(root,lock) && recovery_directory(reservation) &&
        same_named_inode(root,active_slot,reservation) &&
        !unlinkat(root,active_slot,AT_REMOVEDIR) && !fsync(root);
}
ohc_recovery_open_result ohc_recovery_journal_open(ohc_recovery_journal *j,int directory,
    const ohc_native_binding *binding,const uint8_t incarnation[16]) {
    if(!j)return OHC_R_STORAGE_ERROR;
    *j=(ohc_recovery_journal){.directory=-1,.lock=-1,.file=-1};
    if(!binding || !incarnation || !recovery_directory(directory))return OHC_R_STORAGE_ERROR;
    j->directory=fcntl(directory,F_DUPFD_CLOEXEC,8);if(j->directory<0)goto error;
    j->lock=openat(j->directory,"recovery.lock",O_RDWR|O_CREAT|O_NOFOLLOW|O_CLOEXEC|O_NONBLOCK,0600);
    if(j->lock<0 || !regular(j->lock) || flock(j->lock,LOCK_EX|LOCK_NB))goto error;
    j->file=openat(j->directory,"recovery.journal",O_WRONLY|O_APPEND|O_CREAT|O_EXCL|O_NOFOLLOW|O_CLOEXEC,0600);
    if(j->file>=0) {
        if(!regular(j->file))goto error;
        ohc_recovery_record first={.binding=*binding,.sequence=1,.state=OHC_N_NEW,.child=OHC_R_NOT_STARTED};
        memcpy(first.guard_incarnation,incarnation,16);j->writable=true;
        if(!ohc_recovery_journal_write(j,&first))goto error;
        return OHC_R_FRESH;
    }
    if(errno!=EEXIST)goto error;
    j->file=open_existing(j->directory);
    if(!read_existing(j->file,&j->last))goto error;
    /* Return the stored original binding for the existing transaction. */
    return record_status(&j->last);
error:
    ohc_recovery_journal_close(j);j->failed=true;return OHC_R_STORAGE_ERROR;
}
