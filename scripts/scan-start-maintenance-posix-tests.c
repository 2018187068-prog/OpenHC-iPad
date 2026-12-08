#if defined(__linux__) && !defined(_POSIX_C_SOURCE)
#define _POSIX_C_SOURCE 200809L
#endif
#include "receiver-recovery-test-support.h"
#include <assert.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <unistd.h>

static uint8_t legacy[2*OHC_RECOVERY_RECORD_SIZE];
static const uint8_t ticket[]="synthetic ticket; no release key";

static bool verify(const void *permit,const uint8_t *body,size_t n,const uint8_t *journal,size_t size) {
    return permit && n==sizeof(ticket) && !memcmp(ticket,body,n) &&
        size==sizeof(legacy) && !memcmp(journal,legacy,size);
}

static void child_done(pid_t pid,int expected) {
    int status;
    assert(waitpid(pid,&status,0)==pid && WIFEXITED(status) && WEXITSTATUS(status)==expected);
}

static void contender(int root,int inherited_lock) {
    const pid_t pid=fork();assert(pid>=0);
    if(!pid) {
        close(inherited_lock);
        assert(ohc_recovery_start_lock(root)<0);
        _exit(0);
    }
    child_done(pid,0);
}

static void check_old(int root,int lock,int old) {
    assert(ohc_recovery_start_reserve(root,lock)<0); /* older Launcher API */
    const int fd=openat(old,"recovery.journal",O_RDONLY|O_NOFOLLOW);
    uint8_t bytes[sizeof(legacy)];
    assert(fd>=0 && read(fd,bytes,sizeof(bytes))==(ssize_t)sizeof(bytes) && !memcmp(bytes,legacy,sizeof(bytes)));
    close(fd);
}

static void crash_case(bool offered) {
    char path[]="/tmp/ohc-maint-XXXXXX";
    assert(mkdtemp(path));
    const int root=open(path,O_RDONLY|O_DIRECTORY|O_CLOEXEC);
    assert(root>=0);
    int lock=ohc_recovery_start_lock(root),legacy_lock=-1;
    const int old=ohc_recovery_start_reserve_checked(root,lock,&legacy_lock,verify,ticket);
    assert(old>=0 && legacy_lock==-1);
    ohc_recovery_record original=test_record();
    ohc_recovery_journal j;
    assert(ohc_recovery_journal_open(&j,old,&original.binding,original.guard_incarnation)==OHC_R_FRESH);
    assert(ohc_recovery_record_encode(&j.last,legacy));
    ohc_recovery_record unresolved=j.last;
    unresolved.sequence++;unresolved.state=OHC_N_UNRESOLVED;
    assert(ohc_recovery_journal_write(&j,&unresolved));
    assert(ohc_recovery_record_encode(&j.last,legacy+OHC_RECOVERY_RECORD_SIZE));
    assert(!ohc_recovery_maintenance_stage(root,lock,ticket,sizeof(ticket),verify,ticket)); /* old writer */
    ohc_recovery_journal_close(&j);
    check_old(root,lock,old);
    assert(ohc_recovery_start_reserve_checked(root,lock,&legacy_lock,verify,ticket)<0);
    assert(!ohc_recovery_maintenance_stage(root,lock,ticket,sizeof(ticket),verify,NULL));
    assert(ohc_recovery_maintenance_stage(root,lock,ticket,sizeof(ticket),verify,ticket));
    assert(ohc_recovery_start_reserve_checked(root,lock,&legacy_lock,verify,NULL)<0);
    contender(root,lock);
    close(lock);

    const pid_t child=fork();assert(child>=0);
    if(!child) {
        lock=ohc_recovery_start_lock(root);
        assert(lock>=0);
        const int next=ohc_recovery_start_reserve_checked(root,lock,&legacy_lock,verify,ticket);
        assert(next>=0 && legacy_lock>=0);
        struct stat old_stat,new_stat;assert(!fstat(old,&old_stat) && !fstat(next,&new_stat));
        assert(old_stat.st_ino!=new_stat.st_ino);
        ohc_recovery_record blocked;
        assert(ohc_recovery_journal_inspect(old,&blocked)==OHC_R_STORAGE_ERROR);
        contender(root,lock);
        assert(!ohc_recovery_maintenance_begin_offer(root,lock,next,legacy_lock,verify,NULL));
        if(offered) {
            assert(ohc_recovery_maintenance_begin_offer(root,lock,next,legacy_lock,verify,ticket));
            original.guard_incarnation[0]^=1;
            assert(ohc_recovery_journal_open(&j,next,&original.binding,original.guard_incarnation)==OHC_R_FRESH);
        }
        _exit(37); /* Actual process interruption. No cleanup or lock release in user code. */
    }
    child_done(child,37);
    lock=ohc_recovery_start_lock(root);assert(lock>=0);
    check_old(root,lock,old);
    ohc_recovery_record observed;
    assert(ohc_recovery_journal_inspect(old,&observed)==OHC_R_OUTSTANDING && observed.state==OHC_N_UNRESOLVED);
    assert(ohc_recovery_start_reserve_checked(root,lock,&legacy_lock,verify,ticket)<0);
    if(offered) {
        assert(!ohc_recovery_maintenance_rollback(root,lock));
        const int next=openat(root,"maintenance-v1.active",O_RDONLY|O_DIRECTORY);
        assert(next>=0 && ohc_recovery_journal_inspect(next,&observed)==OHC_R_OUTSTANDING);
        assert(!unlinkat(next,"recovery.journal",0) && !unlinkat(next,"recovery.lock",0));
        close(next);
        assert(!unlinkat(root,"maintenance-v1.active",AT_REMOVEDIR));
        assert(!unlinkat(root,"maintenance-v1.used",AT_REMOVEDIR));
    } else {
        assert(ohc_recovery_maintenance_rollback(root,lock));
        assert(ohc_recovery_maintenance_rollback(root,lock));
        assert(ohc_recovery_start_reserve_checked(root,lock,&legacy_lock,verify,ticket)<0);
        assert(!unlinkat(root,"maintenance-v1.cancelled",AT_REMOVEDIR));
    }
    check_old(root,lock,old);
    assert(!unlinkat(old,"recovery.journal",0) && !unlinkat(old,"recovery.lock",0));
    close(old);
    assert(!unlinkat(root,"active",AT_REMOVEDIR) && !unlinkat(root,"maintenance-v1.approval",0));
    close(lock);
    assert(!unlinkat(root,"start.lock",0));
    close(root);assert(!rmdir(path));
}

int main(void) {
    crash_case(false);
    crash_case(true);
    puts("P1_MAINTENANCE_POSIX_OK;LEGACY_DENIED;CONTENTION;PRE_OFFER_ROLLBACK;POST_OFFER_FENCED;SYNTHETIC_AUTHORITY");
}
