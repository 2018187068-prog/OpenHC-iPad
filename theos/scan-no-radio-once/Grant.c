#define _POSIX_C_SOURCE 200809L
#ifdef __APPLE__
#define _DARWIN_C_SOURCE
#endif
#include "Grant.h"
#include <errno.h>
#include <fcntl.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

static const char grant_name[]="terms";
static const char ready_name[]="published";
static const char spent_name[]="spent";
enum { HEADER=40, SIZE=HEADER+OHC_RECOVERY_RECORD_SIZE };

static bool encode(const ohc_once_terms *t,uint8_t bytes[SIZE]) {
    static const uint8_t zero[16]={0};
    if(!t || t->scope!=OHC_ONCE_NO_RADIO || !memcmp(t->boot,zero,16) ||
       t->signed_at<0 || t->signed_at>=t->binding.launch.deadline ||
       t->binding.launch.deadline-t->signed_at>OHC_LEASE_MAX_MS)return false;
    ohc_recovery_record r={.binding=t->binding,.sequence=1,
        .state=OHC_N_NEW,.child=OHC_R_NOT_STARTED};
    /* Reuse the checked transaction codec, not the recovery journal or its
     * state. This envelope has different magic, names and a fixed scope. */
    memcpy(r.guard_incarnation,t->boot,16);
    if(!ohc_recovery_record_encode(&r,bytes+HEADER))return false;
    ohc_recovery_record decoded;
    if(!ohc_recovery_record_decode(&decoded,bytes+HEADER) ||
       !ohc_native_bindings_equal(&decoded.binding,&t->binding))return false;
    memset(bytes,0,HEADER);
    memcpy(bytes,"OHCNR001",8);
    memcpy(bytes+8,t->boot,16);
    bytes[24]=OHC_ONCE_NO_RADIO;
    for(unsigned i=0;i<8;i++)bytes[32+i]=(uint8_t)((uint64_t)t->signed_at>>(8*i));
    return true;
}

static bool safe_dir(int fd) {
    struct stat s;
    return !fstat(fd,&s) && S_ISDIR(s.st_mode) && s.st_uid==geteuid() &&
        (s.st_mode&07777)==0700;
}

static bool absent(int dir,const char *name) {
    struct stat s;
    return fstatat(dir,name,&s,AT_SYMLINK_NOFOLLOW)==-1 && errno==ENOENT;
}

static bool regular(int fd,off_t length) {
    struct stat s;
    return !fstat(fd,&s) && S_ISREG(s.st_mode) && s.st_uid==geteuid() &&
        (s.st_mode&07777)==0600 && s.st_nlink==1 && s.st_size==length;
}

static bool transfer(int fd,uint8_t *b,size_t n,bool output) {
    while(n) {
        ssize_t got=output?write(fd,b,n):read(fd,b,n);
        if(got<0 && errno==EINTR)continue;
        if(got<=0)return false;
        b+=got;n-=(size_t)got;
    }
    return true;
}

static int create(int dir,const char *name) {
    return openat(dir,name,O_WRONLY|O_CREAT|O_EXCL|O_NOFOLLOW|O_CLOEXEC,0600);
}

static int open_read(int dir,const char *name) {
    return openat(dir,name,O_RDONLY|O_NOFOLLOW|O_CLOEXEC|O_NONBLOCK);
}

bool ohc_once_publish(int dir,const ohc_once_terms *t) {
    uint8_t bytes[SIZE];
    if(!safe_dir(dir) || !encode(t,bytes) || !absent(dir,spent_name) ||
       !absent(dir,ready_name))return false;
    int fd=create(dir,grant_name);
    if(fd<0)return false;
    bool ok=regular(fd,0) && transfer(fd,bytes,sizeof(bytes),true) &&
        fsync(fd)==0;
    if(close(fd) || !ok || fsync(dir))return false;
    /* The durable terms are published only now. Loss of this empty signal
     * at power loss can only cause denial. The consumer syncs the directory
     * before returning success. Never remove even a partial terms file. */
    fd=create(dir,ready_name);
    if(fd<0)return false;
    /* Exclusive creation is the publication point. This empty FD has no
     * pending writes; publication must not be reported failed after it. */
    (void)close(fd);
    return true;
}

bool ohc_once_consume(int dir,const ohc_once_terms *pinned,int64_t (*clock_ms)(void)) {
    uint8_t expected[SIZE],actual[SIZE];
    if(!clock_ms || !safe_dir(dir) || !encode(pinned,expected) || !absent(dir,spent_name))return false;
    int64_t start=pinned->signed_at,deadline=pinned->binding.launch.deadline;
    int64_t first=clock_ms();
    if(first<start || first>=deadline)return false;
    int fd=open_read(dir,ready_name);
    if(fd<0)return false;
    bool ok=regular(fd,0);
    if(close(fd) || !ok)return false;
    fd=open_read(dir,grant_name);
    if(fd<0)return false;
    ok=regular(fd,sizeof(actual)) && transfer(fd,actual,sizeof(actual),false) &&
        !memcmp(actual,expected,sizeof(expected));
    if(close(fd) || !ok)return false;
    /* Exclusive creation is the irreversible claim; all contenders and
     * future opens lose on ANY existing object, even an empty/partial one. */
    fd=create(dir,spent_name);
    if(fd<0)return false;
    ok=regular(fd,0) && transfer(fd,expected,sizeof(expected),true) && fsync(fd)==0;
    if(close(fd) || !ok || fsync(dir))return false;
    int64_t last=clock_ms();
    return last>=first && last<deadline;
}
