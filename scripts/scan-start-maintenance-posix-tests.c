#if defined(__linux__) && !defined(_POSIX_C_SOURCE)
#define _POSIX_C_SOURCE 200809L
#endif
/* The test runner redirects the journal object's renameat to this binary.
 * The fixture itself retains the real syscall. */
#undef renameat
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

static const uint8_t replacement[]="different synthetic approval; no release key";
static const uint64_t early=100,expired=220;

static ohc_start_maintenance_status verify(const void *clock,const uint8_t *body,size_t n,
    const uint8_t *journal,size_t size) {
    if(!clock || size!=sizeof(legacy) || memcmp(journal,legacy,size))return OHC_MAINTENANCE_DENIED;
    const uint64_t now=*(const uint64_t *)clock;
    uint64_t begin,end;
    if(n==sizeof(ticket) && !memcmp(ticket,body,n)) {begin=100;end=220;}
    else if(n==sizeof(replacement) && !memcmp(replacement,body,n)) {begin=220;end=340;}
    else return OHC_MAINTENANCE_DENIED;
    if(now<begin)return OHC_MAINTENANCE_DENIED;
    return now<end?OHC_MAINTENANCE_VALID:OHC_MAINTENANCE_EXPIRED;
}

static int interrupt_publication;
int ohc_test_renameat(int from,const char *source,int to,const char *target) {
    const bool watched=!strcmp(source,"maintenance-v1.pending") && !strcmp(target,"maintenance-v1.approval");
    const bool archive=!strcmp(source,"maintenance-v1.original-pending") && !strcmp(target,"maintenance-v1.original-approval");
    if(archive && interrupt_publication==3)_exit(53);
    if(watched && interrupt_publication==1)_exit(51);
    const int result=renameat(from,source,to,target);
    if(watched && !result && interrupt_publication==2)_exit(52);
    if(archive && !result && interrupt_publication==4)_exit(54);
    return result;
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

static int create_original(int root,int lock) {
    int legacy_lock=-1;
    const int old=ohc_recovery_start_reserve_checked(root,lock,&legacy_lock,verify,&early);
    assert(old>=0 && legacy_lock==-1);
    ohc_recovery_record original=test_record();
    ohc_recovery_journal j;
    assert(ohc_recovery_journal_open(&j,old,&original.binding,original.guard_incarnation)==OHC_R_FRESH);
    assert(ohc_recovery_record_encode(&j.last,legacy));
    ohc_recovery_record unresolved=j.last;
    unresolved.sequence++;unresolved.state=OHC_N_UNRESOLVED;
    assert(ohc_recovery_journal_write(&j,&unresolved));
    assert(ohc_recovery_record_encode(&j.last,legacy+OHC_RECOVERY_RECORD_SIZE));
    assert(!ohc_recovery_maintenance_stage(root,lock,ticket,sizeof(ticket),verify,&early)); /* old writer */
    ohc_recovery_journal_close(&j);
    check_old(root,lock,old);
    assert(ohc_recovery_start_reserve_checked(root,lock,&legacy_lock,verify,&early)<0);
    assert(!ohc_recovery_maintenance_stage(root,lock,ticket,sizeof(ticket),verify,NULL));
    assert(ohc_recovery_maintenance_stage(root,lock,ticket,sizeof(ticket),verify,&early));
    assert(ohc_recovery_start_reserve_checked(root,lock,&legacy_lock,verify,NULL)<0);
    return old;
}

static void crash_case(bool offered) {
    char path[]="/tmp/ohc-maint-XXXXXX";
    assert(mkdtemp(path));
    const int root=open(path,O_RDONLY|O_DIRECTORY|O_CLOEXEC);
    assert(root>=0);
    int lock=ohc_recovery_start_lock(root),legacy_lock=-1;
    const int old=create_original(root,lock);
    ohc_recovery_record original=test_record();
    ohc_recovery_journal j;
    contender(root,lock);
    close(lock);

    const pid_t child=fork();assert(child>=0);
    if(!child) {
        lock=ohc_recovery_start_lock(root);
        assert(lock>=0);
        const int next=ohc_recovery_start_reserve_checked(root,lock,&legacy_lock,verify,&early);
        assert(next>=0 && legacy_lock>=0);
        struct stat old_stat,new_stat;assert(!fstat(old,&old_stat) && !fstat(next,&new_stat));
        assert(old_stat.st_ino!=new_stat.st_ino);
        ohc_recovery_record blocked;
        assert(ohc_recovery_journal_inspect(old,&blocked)==OHC_R_STORAGE_ERROR);
        contender(root,lock);
        assert(!ohc_recovery_maintenance_begin_offer(root,lock,next,legacy_lock,verify,NULL));
        assert(!ohc_recovery_maintenance_begin_offer(root,lock,next,legacy_lock,verify,&expired));
        if(offered) {
            assert(ohc_recovery_maintenance_begin_offer(root,lock,next,legacy_lock,verify,&early));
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
    assert(ohc_recovery_start_reserve_checked(root,lock,&legacy_lock,verify,&early)<0);
    assert(!ohc_recovery_maintenance_stage(root,lock,replacement,sizeof(replacement),verify,&expired));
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
        assert(!ohc_recovery_maintenance_stage(root,lock,replacement,sizeof(replacement),verify,&expired));
        assert(ohc_recovery_start_reserve_checked(root,lock,&legacy_lock,verify,&early)<0);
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

static void check_ticket(int root,const uint8_t *expected,size_t length) {
    const int fd=openat(root,"maintenance-v1.approval",O_RDONLY|O_NOFOLLOW);
    uint8_t bytes[OHC_START_MAINTENANCE_MAX];
    assert(fd>=0 && read(fd,bytes,sizeof(bytes))==(ssize_t)length && !memcmp(bytes,expected,length));
    close(fd);
}

static void renewal_case(void) {
    char path[]="/tmp/ohc-renew-XXXXXX";
    assert(mkdtemp(path));
    const int root=open(path,O_RDONLY|O_DIRECTORY|O_CLOEXEC);
    assert(root>=0);
    int lock=ohc_recovery_start_lock(root),legacy_lock=-1;
    const int old=create_original(root,lock);
    assert(!ohc_recovery_maintenance_stage(root,lock,replacement,sizeof(replacement),verify,&early));
    assert(!ohc_recovery_maintenance_stage(root,lock,ticket,sizeof(ticket),verify,&early));
    assert(!ohc_recovery_maintenance_stage(root,lock,ticket,sizeof(ticket),verify,&expired));
    assert(ohc_recovery_start_reserve_checked(root,lock,&legacy_lock,verify,&expired)<0);
    for(int phase=1;phase<=2;phase++) {
        check_ticket(root,ticket,sizeof(ticket));
        const pid_t child=fork();assert(child>=0);
        if(!child) {
            close(lock);
            assert(ohc_recovery_start_lock(root)<0);
            _exit(0);
        }
        child_done(child,0);
        close(lock);
        const pid_t publisher=fork();assert(publisher>=0);
        if(!publisher) {
            interrupt_publication=phase;
            lock=ohc_recovery_start_lock(root);assert(lock>=0);
            (void)ohc_recovery_maintenance_stage(root,lock,replacement,sizeof(replacement),verify,&expired);
            _exit(99);
        }
        child_done(publisher,50+phase);
        lock=ohc_recovery_start_lock(root);assert(lock>=0);
        check_old(root,lock,old);
    }
    check_ticket(root,replacement,sizeof(replacement));
    assert(!ohc_recovery_maintenance_stage(root,lock,replacement,sizeof(replacement),verify,&expired));
    const int next=ohc_recovery_start_reserve_checked(root,lock,&legacy_lock,verify,&expired);
    assert(next>=0 && legacy_lock>=0);
    assert(ohc_recovery_start_discard_checked(root,lock,next,legacy_lock));
    close(legacy_lock);close(next);
    assert(!ohc_recovery_maintenance_stage(root,lock,replacement,sizeof(replacement),verify,&expired));
    check_old(root,lock,old);
    assert(!unlinkat(old,"recovery.journal",0) && !unlinkat(old,"recovery.lock",0));
    close(old);
    assert(!unlinkat(root,"active",AT_REMOVEDIR) && !unlinkat(root,"maintenance-v1.approval",0));
    assert(!unlinkat(root,"maintenance-v1.cancelled",AT_REMOVEDIR));
    close(lock);assert(!unlinkat(root,"start.lock",0));
    close(root);assert(!rmdir(path));
}

typedef struct { uint64_t now; bool old; bool signature_ok; } policy_fixture;
static ohc_start_maintenance_status verify_policy(const void *context,const uint8_t *body,size_t n,
    const uint8_t *journal,size_t size) {
    const policy_fixture *policy=context;
    if(!policy || !policy->signature_ok ||
       (policy->old ? n!=sizeof(ticket) || memcmp(body,ticket,n) :
                      n!=sizeof(replacement) || memcmp(body,replacement,n)))return OHC_MAINTENANCE_DENIED;
    return verify(&policy->now,body,n,journal,size);
}

static void migration_case(int phase) {
    char path[]="/tmp/ohc-migrate-XXXXXX";
    assert(mkdtemp(path));
    const int root=open(path,O_RDONLY|O_DIRECTORY|O_CLOEXEC);
    assert(root>=0);
    int lock=ohc_recovery_start_lock(root);
    const int old=create_original(root,lock);
    policy_fixture prior={220,true,true}, current={220,false,true}, bad={220,true,false};
    assert(!ohc_recovery_maintenance_migrate(root,lock,replacement,sizeof(replacement),verify_policy,&bad,&current));
    assert(!ohc_recovery_maintenance_migrate(root,lock,replacement,sizeof(replacement),verify_policy,&current,&current));
    assert(!ohc_recovery_maintenance_migrate(root,lock,ticket,sizeof(ticket),verify_policy,&prior,&current));
    contender(root,lock);
    if(phase) {
        close(lock);
        const pid_t child=fork();assert(child>=0);
        if(!child) {
            interrupt_publication=phase;
            lock=ohc_recovery_start_lock(root);assert(lock>=0);
            (void)ohc_recovery_maintenance_migrate(root,lock,replacement,sizeof(replacement),verify_policy,&prior,&current);
            _exit(99);
        }
        child_done(child,50+phase);
        lock=ohc_recovery_start_lock(root);assert(lock>=0);
        if(phase!=2) {
            check_ticket(root,ticket,sizeof(ticket));
            assert(ohc_recovery_maintenance_migrate(root,lock,replacement,sizeof(replacement),verify_policy,&prior,&current));
        }
    } else assert(ohc_recovery_maintenance_migrate(root,lock,replacement,sizeof(replacement),verify_policy,&prior,&current));
    check_ticket(root,replacement,sizeof(replacement));
    const int archived=openat(root,"maintenance-v1.original-approval",O_RDONLY|O_NOFOLLOW);
    uint8_t bytes[sizeof(ticket)];
    assert(archived>=0 && read(archived,bytes,sizeof(bytes))==(ssize_t)sizeof(bytes) && !memcmp(bytes,ticket,sizeof(bytes)));
    close(archived);
    assert(!ohc_recovery_maintenance_migrate(root,lock,replacement,sizeof(replacement),verify_policy,&prior,&current));
    check_old(root,lock,old);
    assert(!unlinkat(old,"recovery.journal",0) && !unlinkat(old,"recovery.lock",0));
    close(old);
    assert(!unlinkat(root,"active",AT_REMOVEDIR) && !unlinkat(root,"maintenance-v1.approval",0));
    assert(!unlinkat(root,"maintenance-v1.original-approval",0));
    close(lock);assert(!unlinkat(root,"start.lock",0));close(root);assert(!rmdir(path));
}

int main(void) {
    crash_case(false);
    crash_case(true);
    renewal_case();
    migration_case(0);
    migration_case(1);
    migration_case(2);
    migration_case(3);
    migration_case(4);
    puts("P1_MAINTENANCE_POLICY_MIGRATION_SYNTHETIC_OK");
    puts("P1_MAINTENANCE_POSIX_OK;LEGACY_DENIED;CONTENTION;PRE_OFFER_ROLLBACK;POST_OFFER_FENCED;SYNTHETIC_AUTHORITY");
    puts("P1_MAINTENANCE_RENEWAL_POSIX_OK;EXPIRY;LOCK_CONTENTION;EXIT_BEFORE_AND_AFTER_RENAME;NO_REOPEN");
}
