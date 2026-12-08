#include "receiver-recovery-test-support.h"
#include "StartTrustPolicy.h"
#include <assert.h>
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>
static uint64_t now_ms=100;
static int fault_phase, fault_root=-1, fail_sync, root_syncs;
static bool named(int fd,const char *name) {
    struct stat a,b;
    return !fstat(fd,&a) && !fstatat(fault_root,name,&b,0) &&
        a.st_dev==b.st_dev && a.st_ino==b.st_ino;
}
ssize_t ohc_test_write(int fd,const void *bytes,size_t length) {
    if((fault_phase==6 && named(fd,"maintenance-v1.original-pending")) ||
       (fault_phase==9 && named(fd,"maintenance-v1.pending"))) {
        fault_phase=0;errno=EIO;return -1;
    }
    return write(fd,bytes,length);
}
int ohc_test_renameat(int from,const char *source,int to,const char *target) {
    const bool archive=!strcmp(source,"maintenance-v1.original-pending");
    const bool publish=!strcmp(source,"maintenance-v1.pending");
    if((fault_phase==8 && archive) || (fault_phase==11 && publish)) {
        fault_phase=0;errno=EIO;return -1;
    }
    const int rc=renameat(from,source,to,target);
    if(!rc && ((fault_phase==5 && publish) || (fault_phase==12 && archive))) {
        fault_phase=0;fail_sync=1;
    }
    return rc;
}
int ohc_test_fsync(int fd) {
    struct stat a,b;
    if(fault_root>=0 && !fstat(fd,&a) && !fstat(fault_root,&b) && a.st_ino==b.st_ino && a.st_dev==b.st_dev) {
        root_syncs++;
        if((fault_phase==13 && root_syncs==1) || (fault_phase==14 && root_syncs==4)) {
            fault_phase=0;errno=EIO;return -1;
        }
    }
    if(fail_sync || (fault_phase==7 && named(fd,"maintenance-v1.original-pending")) ||
       (fault_phase==10 && named(fd,"maintenance-v1.pending"))) {
        fail_sync=0;fault_phase=0;errno=EIO;return -1;
    }
    return fsync(fd);
}
int fixture_sysctl(const char *name,void *out,size_t *length,void *newp,size_t newlen) {
    const char boot[]="00000000-0000-0000-0000-000000000001";
    (void)newp;(void)newlen;
    if(strcmp(name,"kern.bootsessionuuid") || *length<sizeof(boot))return -1;
    memcpy(out,boot,sizeof(boot));*length=sizeof(boot);return 0;
}
int fixture_clock(clockid_t id,struct timespec *ts) {
    (void)id;ts->tv_sec=now_ms/1000;ts->tv_nsec=(now_ms%1000)*1000000;return 0;
}
static size_t read_file(const char *path,uint8_t *bytes,size_t cap) {
    FILE *f=fopen(path,"rb");assert(f);size_t n=fread(bytes,1,cap,f);assert(!ferror(f));fclose(f);return n;
}
int main(int argc,char **argv) {
    assert(argc==3 || argc==8);
    const int root=open(argv[2],O_RDONLY|O_DIRECTORY|O_CLOEXEC);assert(root>=0);
    int lock=ohc_recovery_start_lock(root);assert(lock>=0);
    if(!strcmp(argv[1],"init")) {
        const int active=ohc_recovery_start_reserve(root,lock);assert(active>=0);
        ohc_recovery_record record=test_record();ohc_recovery_journal journal;
        assert(ohc_recovery_journal_open(&journal,active,&record.binding,record.guard_incarnation)==OHC_R_FRESH);
        record=journal.last;record.sequence++;record.state=OHC_N_UNRESOLVED;
        assert(ohc_recovery_journal_write(&journal,&record));ohc_recovery_journal_close(&journal);
        close(active);
    } else {
        assert(!strcmp(argv[1],"migrate") && argc==8);
        uint8_t bytes[512],oldticket[256],newticket[256];ohc_start_trust_policy old,current;
        size_t n=read_file(argv[3],bytes,sizeof(bytes));assert(ohc_start_trust_policy_verify(bytes,n,&old));
        n=read_file(argv[4],bytes,sizeof(bytes));assert(ohc_start_trust_policy_verify(bytes,n,&current));
        size_t a=read_file(argv[5],oldticket,sizeof(oldticket)),b=read_file(argv[6],newticket,sizeof(newticket));
        assert(ohc_recovery_maintenance_stage(root,lock,oldticket,a,ohc_start_trust_maintenance_verify,&old));
        now_ms=220;
        fault_root=root;fault_phase=atoi(argv[7]);
        assert(!ohc_recovery_maintenance_migrate(root,lock,newticket,b,ohc_start_trust_maintenance_verify,&old,&current));
        assert(!fault_phase && !fail_sync);
        int blocked=-1;
        assert(ohc_recovery_start_reserve_checked(root,lock,&blocked,ohc_start_trust_maintenance_verify,&current)<0);
        newticket[b-1]^=1;
        assert(!ohc_recovery_maintenance_migrate(root,lock,newticket,b,ohc_start_trust_maintenance_verify,&old,&current));
        newticket[b-1]^=1;
        close(lock);lock=ohc_recovery_start_lock(root);assert(lock>=0);
        assert(ohc_recovery_maintenance_migrate(root,lock,newticket,b,ohc_start_trust_maintenance_verify,&old,&current));
        const int saved=openat(root,"maintenance-v1.original-approval",O_RDONLY|O_NOFOLLOW);assert(saved>=0);
        assert(read(saved,bytes,sizeof(bytes))==(ssize_t)a && !memcmp(bytes,oldticket,a));close(saved);
        int legacy=-1;const int successor=ohc_recovery_start_reserve_checked(root,lock,&legacy,ohc_start_trust_maintenance_verify,&current);
        assert(successor>=0 && legacy>=0);
        assert(ohc_recovery_maintenance_begin_offer(root,lock,successor,legacy,ohc_start_trust_maintenance_verify,&current));
        assert(!ohc_recovery_maintenance_begin_offer(root,lock,successor,legacy,ohc_start_trust_maintenance_verify,&current));
        close(successor);close(legacy);
        assert(!ohc_recovery_maintenance_migrate(root,lock,newticket,b,ohc_start_trust_maintenance_verify,&old,&current));
        puts("APPLE_SIGNED_MIGRATION_END_TO_END_OK");
    }
    close(lock);close(root);return 0;
}
