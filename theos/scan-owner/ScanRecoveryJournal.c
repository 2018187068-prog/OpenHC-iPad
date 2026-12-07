#if defined(__linux__) && !defined(_POSIX_C_SOURCE)
#define _POSIX_C_SOURCE 200809L
#endif
#include "ScanRecoveryJournal.h"
#include <errno.h>
#include <fcntl.h>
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
