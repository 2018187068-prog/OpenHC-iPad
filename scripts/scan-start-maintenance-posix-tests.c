#if defined(__linux__) && !defined(_POSIX_C_SOURCE)
#define _POSIX_C_SOURCE 200809L
#endif
/* The test runner redirects the journal object's renameat to this binary.
 * The fixture itself retains the real syscall. */
#undef renameat
#undef fsync
#undef write
#include "receiver-recovery-test-support.h"
#include <assert.h>
#include <fcntl.h>
#include <errno.h>
#include <inttypes.h>
#include <stdio.h>
#include <stdlib.h>
#include <sys/stat.h>
#include <sys/file.h>
#include <sys/wait.h>
#include <unistd.h>

static uint8_t legacy[2*OHC_RECOVERY_RECORD_SIZE];
static const uint8_t ticket[]="synthetic ticket; no release key";

static const uint8_t replacement[]="different synthetic approval; no release key";
static const uint8_t followup[]="third synthetic approval; no release key";
static const uint64_t early=100,expired=220;

static ohc_start_maintenance_status verify(const void *clock,const uint8_t *body,size_t n,
    const uint8_t *journal,size_t size) {
    if(!clock || size!=sizeof(legacy) || memcmp(journal,legacy,size))return OHC_MAINTENANCE_DENIED;
    const uint64_t now=*(const uint64_t *)clock;
    uint64_t begin,end;
    if(n==sizeof(ticket) && !memcmp(ticket,body,n)) {begin=100;end=220;}
    else if(n==sizeof(replacement) && !memcmp(replacement,body,n)) {begin=220;end=340;}
    else if(n==sizeof(followup) && !memcmp(followup,body,n)) {begin=340;end=460;}
    else return OHC_MAINTENANCE_DENIED;
    if(now<begin)return OHC_MAINTENANCE_DENIED;
    return now<end?OHC_MAINTENANCE_VALID:OHC_MAINTENANCE_EXPIRED;
}

static int interrupt_publication;
static int fail_directory_sync;
static int fault_phase, fault_root=-1, root_syncs;
static bool fault_named(int fd,const char *name) {
    struct stat a,b;
    return fault_root>=0 && !fstat(fd,&a) && !fstatat(fault_root,name,&b,0) &&
        a.st_dev==b.st_dev && a.st_ino==b.st_ino;
}
ssize_t ohc_test_write(int fd,const void *bytes,size_t length) {
    if((fault_phase==6 && fault_named(fd,"maintenance-v1.original-pending")) ||
       (fault_phase==9 && fault_named(fd,"maintenance-v1.pending"))) {
        fault_phase=0;errno=EIO;return -1;
    }
    return write(fd,bytes,length);
}
int ohc_test_fsync(int fd) {
    struct stat a,b;
    if(fault_root>=0 && !fstat(fd,&a) && !fstat(fault_root,&b) && a.st_ino==b.st_ino && a.st_dev==b.st_dev) {
        root_syncs++;
        if((fault_phase==13 && root_syncs==1) || (fault_phase==14 && root_syncs==4)) {
            fault_phase=0;errno=EIO;return -1;
        }
    }
    if(fail_directory_sync || (fault_phase==7 && fault_named(fd,"maintenance-v1.original-pending")) ||
       (fault_phase==10 && fault_named(fd,"maintenance-v1.pending"))) {
        fail_directory_sync=0;fault_phase=0;errno=EIO;return -1;
    }
    return fsync(fd);
}
int ohc_test_renameat(int from,const char *source,int to,const char *target) {
    const bool watched=!strcmp(source,"maintenance-v1.pending") && !strcmp(target,"maintenance-v1.approval");
    const bool arm_publish=!strcmp(source,"arm-retry-v1.pending") && !strcmp(target,"arm-retry-v1.approval");
    if(arm_publish && interrupt_publication==17)_exit(67);
    const bool post_publish=!strcmp(source,"post-release-v1.pending") && !strcmp(target,"post-release-v1.approval");
    if(post_publish && interrupt_publication==22)_exit(72);
    const bool archive=!strcmp(source,"maintenance-v1.original-pending");
    if((archive && fault_phase==8) || (watched && fault_phase==11)) {
        fault_phase=0;errno=EIO;return -1;
    }
    if(archive && interrupt_publication==3)_exit(53);
    if(watched && interrupt_publication==1)_exit(51);
    const bool preserve_slot=!strcmp(source,"maintenance-v1.active") && !strncmp(target,"maintenance-v1.saved.",21);
    if(preserve_slot && interrupt_publication==15)_exit(65);
    const int result=renameat(from,source,to,target);
    if(preserve_slot && !result && interrupt_publication==16)_exit(66);
    if(arm_publish && !result && interrupt_publication==18)_exit(68);
    if(post_publish && !result && interrupt_publication==23)_exit(73);
    if(arm_publish && !result && fault_phase==19) {fault_phase=0;fail_directory_sync=1;}
    if(watched && !result && interrupt_publication==2)_exit(52);
    if(watched && !result && interrupt_publication==5)fail_directory_sync=1;
    if(archive && !result && fault_phase==12) {fault_phase=0;fail_directory_sync=1;}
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

typedef struct { uint64_t now; unsigned generation; bool signature_ok; } policy_fixture;
static ohc_start_maintenance_status verify_policy(const void *context,const uint8_t *body,size_t n,
    const uint8_t *journal,size_t size) {
    const policy_fixture *policy=context;
    if(!policy || !policy->signature_ok)return OHC_MAINTENANCE_DENIED;
    const uint8_t *const tickets[]={ticket,replacement,followup};
    const size_t sizes[]={sizeof(ticket),sizeof(replacement),sizeof(followup)};
    if(policy->generation>=3 || n!=sizes[policy->generation] || memcmp(body,tickets[policy->generation],n))
        return OHC_MAINTENANCE_DENIED;
    return verify(&policy->now,body,n,journal,size);
}

static void migration_case(int phase,bool second) {
    char path[]="/tmp/ohc-migrate-XXXXXX";
    assert(mkdtemp(path));
    const int root=open(path,O_RDONLY|O_DIRECTORY|O_CLOEXEC);
    assert(root>=0);
    int lock=ohc_recovery_start_lock(root);
    const int old=create_original(root,lock);
    policy_fixture prior={220,0,true}, current={220,1,true};
    if(second) {
        assert(ohc_recovery_maintenance_migrate(root,lock,replacement,sizeof(replacement),verify_policy,&prior,&current));
        prior=(policy_fixture){340,1,true};current=(policy_fixture){340,2,true};
    }
    policy_fixture bad=prior;bad.signature_ok=false;
    const uint8_t *old_ticket=second?replacement:ticket, *next_ticket=second?followup:replacement;
    const size_t old_size=second?sizeof(replacement):sizeof(ticket), next_size=second?sizeof(followup):sizeof(replacement);
    assert(!ohc_recovery_maintenance_migrate(root,lock,next_ticket,next_size,verify_policy,&bad,&current));
    assert(!ohc_recovery_maintenance_migrate(root,lock,next_ticket,next_size,verify_policy,&current,&current));
    assert(!ohc_recovery_maintenance_migrate(root,lock,ticket,sizeof(ticket),verify_policy,&prior,&current));
    contender(root,lock);
    if(second && !phase) {
        const char *const fences[]={"maintenance-v1.active","maintenance-v1.used","maintenance-v1.cancelled"};
        for(size_t i=0;i<sizeof(fences)/sizeof(fences[0]);i++) {
            assert(!mkdirat(root,fences[i],0700));
            assert(!ohc_recovery_maintenance_migrate(root,lock,next_ticket,next_size,verify_policy,&prior,&current));
            check_ticket(root,old_ticket,old_size);
            assert(!unlinkat(root,fences[i],AT_REMOVEDIR));
        }
    }
    if(phase>=5) {
        if(phase==5)interrupt_publication=5;
        else {fault_root=root;fault_phase=phase;root_syncs=0;}
        assert(!ohc_recovery_maintenance_migrate(root,lock,next_ticket,next_size,verify_policy,&prior,&current));
        interrupt_publication=0;fault_root=-1;
        assert(!fault_phase);
        if(phase==5)check_ticket(root,next_ticket,next_size);
        int blocked_lock=-1;
        assert(ohc_recovery_start_reserve_checked(root,lock,&blocked_lock,verify_policy,&current)<0);
        assert(!ohc_recovery_maintenance_migrate(root,lock,next_ticket,next_size,verify_policy,&bad,&current));
        close(lock);lock=ohc_recovery_start_lock(root);assert(lock>=0);
        assert(ohc_recovery_maintenance_migrate(root,lock,next_ticket,next_size,verify_policy,&prior,&current));
        puts("MIGRATION_INJECTED_IO_FAILURE_FENCED_AND_RETRIED");
    } else if(phase) {
        close(lock);
        const pid_t child=fork();assert(child>=0);
        if(!child) {
            interrupt_publication=phase;
            lock=ohc_recovery_start_lock(root);assert(lock>=0);
            (void)ohc_recovery_maintenance_migrate(root,lock,next_ticket,next_size,verify_policy,&prior,&current);
            _exit(99);
        }
        child_done(child,50+phase);
        lock=ohc_recovery_start_lock(root);assert(lock>=0);
        if(phase!=2)check_ticket(root,old_ticket,old_size);
        assert(ohc_recovery_maintenance_migrate(root,lock,next_ticket,next_size,verify_policy,&prior,&current));
    } else assert(ohc_recovery_maintenance_migrate(root,lock,next_ticket,next_size,verify_policy,&prior,&current));
    check_ticket(root,next_ticket,next_size);
    const int archived=openat(root,"maintenance-v1.original-approval",O_RDONLY|O_NOFOLLOW);
    uint8_t bytes[sizeof(ticket)];
    assert(archived>=0 && read(archived,bytes,sizeof(bytes))==(ssize_t)sizeof(bytes) && !memcmp(bytes,ticket,sizeof(bytes)));
    close(archived);
    if(second) {
        const int previous=openat(root,"maintenance-v1.prior-approval.1",O_RDONLY|O_NOFOLLOW);
        uint8_t prior_bytes[sizeof(replacement)+1];
        assert(previous>=0 && read(previous,prior_bytes,sizeof(prior_bytes))==(ssize_t)sizeof(replacement));
        assert(!memcmp(replacement,prior_bytes,sizeof(replacement)));
        close(previous);
        assert(!unlinkat(root,"maintenance-v1.prior-approval.1",0));
    }
    assert(!ohc_recovery_maintenance_migrate(root,lock,next_ticket,next_size,verify_policy,&prior,&current));
    check_old(root,lock,old);
    assert(!unlinkat(old,"recovery.journal",0) && !unlinkat(old,"recovery.lock",0));
    close(old);
    assert(!unlinkat(root,"active",AT_REMOVEDIR) && !unlinkat(root,"maintenance-v1.approval",0));
    assert(!unlinkat(root,"maintenance-v1.original-approval",0));
    close(lock);assert(!unlinkat(root,"start.lock",0));close(root);assert(!rmdir(path));
}

static void pinned_recovery_slots(void) {
    char path[]="/tmp/openhc-recovery-pins-XXXXXX";
    assert(mkdtemp(path));
    int db=open(path,O_RDONLY|O_DIRECTORY);
    assert(db>=0);
    int root=ohc_recovery_open_start_root(db);
    assert(root>=0);
    const char *const names[]={"active","maintenance-v1.active"};
    for(size_t i=0;i<sizeof(names)/sizeof(names[0]);i++) {
        assert(!mkdirat(root,names[i],0700));
        struct stat entry;
        assert(!fstatat(root,names[i],&entry,0));
        int fd=ohc_recovery_open_pinned_slot(db,(uint64_t)entry.st_dev,(uint64_t)entry.st_ino);
        assert(fd>=0);
        struct stat held;
        assert(!fstat(fd,&held) && held.st_dev==entry.st_dev && held.st_ino==entry.st_ino);
        close(fd);
        assert(ohc_recovery_open_pinned_slot(db,(uint64_t)entry.st_dev+1,(uint64_t)entry.st_ino)<0);
        assert(!fchmodat(root,names[i],0755,0));
        assert(ohc_recovery_open_pinned_slot(db,(uint64_t)entry.st_dev,(uint64_t)entry.st_ino)<0);
        assert(!unlinkat(root,names[i],AT_REMOVEDIR));
    }
    close(root);
    assert(!unlinkat(db,"openhc-owner-candidate",AT_REMOVEDIR));
    close(db);
    assert(!rmdir(path));
}

static bool preservation_idle=true;
static bool check_idle(void) {return preservation_idle;}
static bool authorize_saved(const void *context,const uint8_t *bytes,size_t length) {
    return context && length==sizeof(ticket) && !memcmp(ticket,bytes,length);
}

static void preservation_case(int phase) {
    char path[]="/tmp/ohc-preserve-XXXXXX";
    assert(mkdtemp(path));
    const int root=open(path,O_RDONLY|O_DIRECTORY|O_CLOEXEC);assert(root>=0);
    int lock=ohc_recovery_start_lock(root);assert(lock>=0);
    const int old=create_original(root,lock);
    const char slot[]="maintenance-v1.active";
    assert(!mkdirat(root,slot,0700) && !mkdirat(root,"stack",0700) && !mkdirat(root,"archive",0700));
    const int stack=openat(root,"stack",O_RDONLY|O_DIRECTORY), archive=openat(root,"archive",O_RDONLY|O_DIRECTORY);
    assert(stack>=0 && archive>=0);
    ohc_empty_reservation_pins pins={.session="ohc-000000000000000000000001"};
    assert(!mkdirat(stack,pins.session,0700));
    struct stat st;
    assert(!fstatat(root,slot,&st,0));pins.recovery_device=st.st_dev;pins.recovery_inode=st.st_ino;
    assert(!fstatat(stack,pins.session,&st,0));pins.session_device=st.st_dev;pins.session_inode=st.st_ino;
#define PRESERVE(p,c) ohc_recovery_maintenance_preserve_empty(root,lock,stack,archive,p,verify,authorize_saved,c,check_idle)
    assert(!PRESERVE(&pins,&early));
    assert(!PRESERVE(&pins,NULL));
    ohc_empty_reservation_pins wrong=pins;wrong.session_inode++;
    assert(!PRESERVE(&wrong,&expired));
    preservation_idle=false;assert(!PRESERVE(&pins,&expired));preservation_idle=true;
    const char *const fences[]={"maintenance-v1.used","maintenance-v1.cancelled","maintenance-v1.migrating"};
    for(size_t i=0;i<sizeof(fences)/sizeof(fences[0]);i++) {
        assert(!mkdirat(root,fences[i],0700));assert(!PRESERVE(&pins,&expired));
        assert(!unlinkat(root,fences[i],AT_REMOVEDIR));
    }
    const int slot_fd=openat(root,slot,O_RDONLY|O_DIRECTORY);
    const int session_fd=openat(stack,pins.session,O_RDONLY|O_DIRECTORY);
    assert(slot_fd>=0 && session_fd>=0);
    const int dirs[]={slot_fd,session_fd};
    for(size_t i=0;i<2;i++) {
        int fd=openat(dirs[i],"evidence",O_CREAT|O_EXCL|O_WRONLY,0600);assert(fd>=0);close(fd);
        assert(!PRESERVE(&pins,&expired));assert(!unlinkat(dirs[i],"evidence",0));
    }
    contender(root,lock);
    if(phase) {
        close(lock);
        const pid_t child=fork();assert(child>=0);
        if(!child) {
            interrupt_publication=phase;
            lock=ohc_recovery_start_lock(root);assert(lock>=0);
            (void)PRESERVE(&pins,&expired);_exit(99);
        }
        child_done(child,phase+50);
        lock=ohc_recovery_start_lock(root);assert(lock>=0);
        int blocked=-1;
        assert(ohc_recovery_start_reserve_checked(root,lock,&blocked,verify,&early)<0);
        assert(!ohc_recovery_maintenance_rollback(root,lock));
        assert(!PRESERVE(&wrong,&expired));
    }
    assert(PRESERVE(&pins,&expired));
    assert(PRESERVE(&pins,&expired)); /* exact completed request is read-only/idempotent */
    assert(fstatat(root,slot,&st,0)<0 && errno==ENOENT);
    assert(fstatat(stack,pins.session,&st,0)<0 && errno==ENOENT);
    assert(!fstatat(archive,pins.session,&st,0) && (uint64_t)st.st_ino==pins.session_inode);
    char saved[80],done[96],intent[128];
    snprintf(saved,sizeof(saved),"maintenance-v1.saved.%016" PRIx64 ".%016" PRIx64,pins.recovery_device,pins.recovery_inode);
    assert(!fstatat(root,saved,&st,0) && (uint64_t)st.st_ino==pins.recovery_inode);
    check_old(root,lock,old);check_ticket(root,ticket,sizeof(ticket));
    snprintf(done,sizeof(done),"%s.done",saved);
    snprintf(intent,sizeof(intent),"%016" PRIx64 ".%016" PRIx64 ".%016" PRIx64 ".%016" PRIx64 ".%s",
        pins.recovery_device,pins.recovery_inode,pins.session_device,pins.session_inode,pins.session);
    int marker=openat(root,done,O_RDONLY|O_DIRECTORY);
    assert(marker>=0 && !unlinkat(marker,intent,AT_REMOVEDIR));close(marker);
    assert(!unlinkat(root,done,AT_REMOVEDIR) && !unlinkat(root,saved,AT_REMOVEDIR));
    assert(!unlinkat(archive,pins.session,AT_REMOVEDIR));
    close(slot_fd);close(session_fd);close(stack);close(archive);
    assert(!unlinkat(root,"stack",AT_REMOVEDIR) && !unlinkat(root,"archive",AT_REMOVEDIR));
    assert(!unlinkat(old,"recovery.journal",0) && !unlinkat(old,"recovery.lock",0));close(old);
    assert(!unlinkat(root,"active",AT_REMOVEDIR) && !unlinkat(root,"maintenance-v1.approval",0));
    close(lock);assert(!unlinkat(root,"start.lock",0));close(root);assert(!rmdir(path));
#undef PRESERVE
}

static const uint8_t retry_ticket[]="new synthetic ARM-only approval";
static const uint8_t renewed_retry_ticket[]="renewed synthetic ARM-only approval";
static uint8_t failed_journal[4*OHC_RECOVERY_RECORD_SIZE];
static bool arm_idle;
static bool check_arm_idle(ohc_native_presence baseline) {
    return arm_idle && baseline==OHC_N_PRESENT;
}
static ohc_start_maintenance_status verify_arm(const void *clock,const uint8_t *body,size_t n,
    const uint8_t *evidence,size_t size) {
    enum { header=12 };
    const uint8_t expected_header[header]={'O','H','C','A','R','M','0','1',0,sizeof(ticket),2,0};
    const bool initial=n==sizeof(retry_ticket) && !memcmp(body,retry_ticket,n);
    const bool renewed=n==sizeof(renewed_retry_ticket) && !memcmp(body,renewed_retry_ticket,n);
    if(!clock || (!initial && !renewed) || size!=header+sizeof(ticket)+sizeof(legacy)+sizeof(failed_journal) ||
       memcmp(evidence,expected_header,header) || memcmp(evidence+header,ticket,sizeof(ticket)) ||
       memcmp(evidence+header+sizeof(ticket),legacy,sizeof(legacy)) ||
       memcmp(evidence+header+sizeof(ticket)+sizeof(legacy),failed_journal,sizeof(failed_journal)))
        return OHC_MAINTENANCE_DENIED;
    const uint64_t now=*(const uint64_t *)clock;
    if(renewed)return now==expired?OHC_MAINTENANCE_VALID:OHC_MAINTENANCE_DENIED;
    return now==early?OHC_MAINTENANCE_VALID:OHC_MAINTENANCE_EXPIRED;
}
static void assert_bytes(int directory,const char *name,const uint8_t *expected,size_t n) {
    uint8_t bytes[sizeof(failed_journal)+1];
    const int fd=openat(directory,name,O_RDONLY|O_NOFOLLOW);
    assert(fd>=0 && n<sizeof(bytes) && read(fd,bytes,sizeof(bytes))==(ssize_t)n && !memcmp(bytes,expected,n));
    close(fd);
}

static uint8_t post_journal[20*OHC_RECOVERY_RECORD_SIZE];
static const uint8_t post_ticket[]="synthetic post-release approval";
static unsigned post_verifications;

static ohc_start_maintenance_status verify_post(const void *context,const uint8_t *body,size_t n,
    const uint8_t *evidence,size_t size) {
    post_verifications++;
    const uint8_t header[]={'O','H','C','P','O','S','T','1',0,sizeof(ticket),0,sizeof(retry_ticket),2,0,4,0};
    if(n!=sizeof(post_ticket) || memcmp(body,post_ticket,n) || *(const uint64_t *)context!=early ||
       size!=sizeof(header)+sizeof(ticket)+sizeof(retry_ticket)+sizeof(legacy)+sizeof(failed_journal)+sizeof(post_journal) ||
       memcmp(evidence,header,sizeof(header)))return OHC_MAINTENANCE_DENIED;
    const uint8_t *at=evidence+sizeof(header);
    if(memcmp(at,ticket,sizeof(ticket)))return OHC_MAINTENANCE_DENIED;
    at+=sizeof(ticket);
    if(memcmp(at,retry_ticket,sizeof(retry_ticket)))return OHC_MAINTENANCE_DENIED;
    at+=sizeof(retry_ticket);
    if(memcmp(at,legacy,sizeof(legacy)))return OHC_MAINTENANCE_DENIED;
    at+=sizeof(legacy);
    if(memcmp(at,failed_journal,sizeof(failed_journal)))return OHC_MAINTENANCE_DENIED;
    return !memcmp(at+sizeof(failed_journal),post_journal,sizeof(post_journal))?
        OHC_MAINTENANCE_VALID:OHC_MAINTENANCE_DENIED;
}

static void post_release_case(int db,int root,int *lock,int current,int phase) {
    ohc_recovery_record seed=test_record();
    seed.guard_incarnation[0]+=2;seed.binding.launch.connection+=2;
    ohc_recovery_journal journal;
    assert(ohc_recovery_journal_open(&journal,current,&seed.binding,seed.guard_incarnation)==OHC_R_FRESH);
    assert(ohc_recovery_record_encode(&journal.last,post_journal));
    const ohc_native_state states[]={OHC_N_NEW,OHC_N_NEW,OHC_N_NEW,OHC_N_RELEASE_APPLE,
        OHC_N_RELEASE_APPLE,OHC_N_RELEASE_APPLE,OHC_N_RELEASE_APPLE,OHC_N_RELEASE_APPLE,
        OHC_N_RELEASE_STACK,OHC_N_RELEASE_STACK,OHC_N_RELEASE_STACK,OHC_N_WAIT_EXIT,
        OHC_N_RESTORE_STACK_ABSENT,OHC_N_RESTORE_STACK_ABSENT,OHC_N_RESTORE_STACK_ABSENT,
        OHC_N_RESTORE_STACK_ABSENT,OHC_N_RESTORE_STACK_ABSENT,OHC_N_RESTORE_APPLE,OHC_N_UNRESOLVED};
    const unsigned intents[]={0,1,0,0,2,0,3,0,0,7,0,0,0,8,0,9,0,0,0};
    ohc_recovery_record record=journal.last;
    record.absent_baseline_query=1;
    for(size_t i=0;i<sizeof(intents)/sizeof(intents[0]);i++) {
        record.sequence++;record.state=states[i];record.intent=intents[i];record.revoked=i>=9;
        assert(ohc_recovery_journal_write(&journal,&record));
        assert(ohc_recovery_record_encode(&record,post_journal+(i+1)*OHC_RECOVERY_RECORD_SIZE));
    }
#define POST_STAGE() ohc_recovery_post_release_stage(root,*lock,post_ticket,sizeof(post_ticket),verify_post,&early,check_arm_idle)
    assert(!POST_STAGE()); /* third old journal remains locked */
    ohc_recovery_journal_close(&journal);
    arm_idle=false;assert(!POST_STAGE());arm_idle=true;
    assert(!fchmodat(current,"recovery.journal",0644,0));
    assert(!POST_STAGE());
    assert(!fchmodat(current,"recovery.journal",0600,0));
    const int history=openat(current,"recovery.journal",O_RDWR|O_NOFOLLOW);assert(history>=0);
    assert(!ftruncate(history,sizeof(post_journal)-OHC_RECOVERY_RECORD_SIZE));
    assert(!POST_STAGE());
    uint8_t forged[OHC_RECOVERY_RECORD_SIZE];record.state=OHC_N_VERIFY_BASELINE;
    assert(ohc_recovery_record_encode(&record,forged));
    const off_t tail=sizeof(post_journal)-sizeof(forged);
    assert(pwrite(history,forged,sizeof(forged),tail)==(ssize_t)sizeof(forged));
    const unsigned before=post_verifications;
    assert(!POST_STAGE() && post_verifications==before); /* recomputed CRC, false terminal state */
    assert(pwrite(history,post_journal+tail,sizeof(forged),tail)==(ssize_t)sizeof(forged));
    assert(!renameat(root,"arm-retry-v1.used",root,"held-arm-used"));
    assert(!POST_STAGE());
    assert(!renameat(root,"held-arm-used",root,"arm-retry-v1.used"));
    int locks[3]={-1,-1,-1};
    if(phase==22 || phase==23) {
        close(*lock);
        const pid_t child=fork();assert(child>=0);
        if(!child) {
            *lock=ohc_recovery_start_lock(root);assert(*lock>=0);
            interrupt_publication=phase;
            (void)POST_STAGE();_exit(99);
        }
        child_done(child,phase+50);
        *lock=ohc_recovery_start_lock(root);assert(*lock>=0);
        assert(ohc_recovery_post_release_selected(root));
        assert(ohc_recovery_post_release_reserve(root,*lock,locks,OHC_N_PRESENT,verify_post,&early)<0);
    }
    assert(POST_STAGE());
    assert(POST_STAGE());
    int legacy_lock=-1;
    assert(ohc_recovery_start_reserve_checked(root,*lock,&legacy_lock,verify,&early)<0 && legacy_lock<0);
    assert(!ohc_recovery_maintenance_rollback(root,*lock));
    const char *const retained_names[]={"active","active/recovery.lock","active/recovery.journal",
        "maintenance-v1.active","maintenance-v1.active/recovery.lock","maintenance-v1.active/recovery.journal",
        "arm-retry-v1.active","arm-retry-v1.active/recovery.lock","arm-retry-v1.active/recovery.journal",
        "maintenance-v1.used","arm-retry-v1.used","maintenance-v1.approval","arm-retry-v1.approval","start.lock"};
    struct stat retained[sizeof(retained_names)/sizeof(retained_names[0])];
    for(size_t i=0;i<sizeof(retained)/sizeof(retained[0]);i++)
        assert(!fstatat(root,retained_names[i],&retained[i],AT_SYMLINK_NOFOLLOW));
    assert(ohc_recovery_post_release_reserve(root,*lock,locks,OHC_N_ABSENT,verify_post,&early)<0);
    assert(ohc_recovery_post_release_reserve(root,*lock,locks,OHC_N_PRESENT,verify_post,&expired)<0);
    const int next=ohc_recovery_post_release_reserve(root,*lock,locks,OHC_N_PRESENT,verify_post,&early);
    assert(next>=0 && locks[0]>=0 && locks[1]>=0 && locks[2]>=0);
    const pid_t child=fork();assert(child>=0);
    if(!child) {
        ohc_recovery_post_release_unlock(locks);
        for(size_t i=0;i<3;i++) {
            const char *const names[]={"active/recovery.lock","maintenance-v1.active/recovery.lock","arm-retry-v1.active/recovery.lock"};
            const int fd=openat(root,names[i],O_RDONLY|O_NOFOLLOW);
            assert(fd>=0 && flock(fd,LOCK_EX|LOCK_NB)<0);close(fd);
        }
        _exit(0);
    }
    child_done(child,0);
    assert(ohc_recovery_journal_open(&journal,current,&seed.binding,seed.guard_incarnation)==OHC_R_STORAGE_ERROR);
    struct stat pin;
    assert(!fstat(next,&pin));
    const int reopened=ohc_recovery_open_pinned_slot(db,pin.st_dev,pin.st_ino);
    assert(reopened>=0);close(reopened);
    assert(!ohc_recovery_post_release_begin_offer(root,*lock,current,locks,OHC_N_PRESENT,verify_post,&early));
    assert(!ohc_recovery_post_release_begin_offer(root,*lock,next,locks,OHC_N_PRESENT,verify_post,&expired));
    assert(!fchmod(history,0644));
    assert(!ohc_recovery_post_release_begin_offer(root,*lock,next,locks,OHC_N_PRESENT,verify_post,&early));
    assert(!fchmod(history,0600));
    if(phase==24)fail_directory_sync=1;
    assert(ohc_recovery_post_release_begin_offer(root,*lock,next,locks,OHC_N_PRESENT,verify_post,&early)==(phase!=24));
    assert(!ohc_recovery_post_release_begin_offer(root,*lock,next,locks,OHC_N_PRESENT,verify_post,&early));
    ohc_recovery_post_release_unlock(locks);
    assert(!POST_STAGE());
    assert(ohc_recovery_post_release_reserve(root,*lock,locks,OHC_N_PRESENT,verify_post,&early)<0);
    uint8_t bytes[sizeof(post_journal)];
    assert(pread(history,bytes,sizeof(bytes),0)==(ssize_t)sizeof(bytes) && !memcmp(bytes,post_journal,sizeof(bytes)));
    close(history);close(next);
    for(size_t i=0;i<sizeof(retained)/sizeof(retained[0]);i++) {
        struct stat after;
        assert(!fstatat(root,retained_names[i],&after,AT_SYMLINK_NOFOLLOW) && after.st_dev==retained[i].st_dev &&
            after.st_ino==retained[i].st_ino && after.st_mode==retained[i].st_mode && after.st_size==retained[i].st_size);
    }
    assert(!unlinkat(root,"post-release-v1.approval",0));
    assert(!unlinkat(root,"post-release-v1.used",AT_REMOVEDIR));
    assert(!unlinkat(root,"post-release-v1.active",AT_REMOVEDIR));
    assert(!unlinkat(current,"recovery.journal",0) && !unlinkat(current,"recovery.lock",0));
#undef POST_STAGE
}

static void arm_retry_case(int phase) {
    char path[]="/tmp/ohc-arm-retry-XXXXXX";
    assert(mkdtemp(path));
    const int db=open(path,O_RDONLY|O_DIRECTORY|O_CLOEXEC);assert(db>=0);
    const int root=ohc_recovery_open_start_root(db);assert(root>=0);
    int lock=ohc_recovery_start_lock(root);assert(lock>=0);
    const int old=create_original(root,lock);
    int old_lock=-1;
    const int failed=ohc_recovery_start_reserve_checked(root,lock,&old_lock,verify,&early);
    assert(failed>=0 && old_lock>=0 && ohc_recovery_maintenance_begin_offer(root,lock,failed,old_lock,verify,&early));
    ohc_recovery_record current=test_record();
    current.guard_incarnation[0]++;
    current.binding.launch.connection++;
    ohc_recovery_journal j;
    assert(ohc_recovery_journal_open(&j,failed,&current.binding,current.guard_incarnation)==OHC_R_FRESH);
    assert(ohc_recovery_record_encode(&j.last,failed_journal));
    ohc_recovery_record record=j.last;
    record.sequence++;record.absent_baseline_query=1;
    assert(ohc_recovery_journal_write(&j,&record));
    assert(ohc_recovery_record_encode(&record,failed_journal+OHC_RECOVERY_RECORD_SIZE));
    record.sequence++;record.intent=OHC_N_ARM+1;
    assert(ohc_recovery_journal_write(&j,&record));
    assert(ohc_recovery_record_encode(&record,failed_journal+2*OHC_RECOVERY_RECORD_SIZE));
    record.sequence++;record.state=OHC_N_UNRESOLVED;
    assert(ohc_recovery_journal_write(&j,&record));
    assert(ohc_recovery_record_encode(&record,failed_journal+3*OHC_RECOVERY_RECORD_SIZE));
#define ARM_STAGE(bytes,length,clock) ohc_recovery_arm_retry_stage(root,lock,bytes,length,verify_arm,clock,check_arm_idle)
    arm_idle=true;
    assert(!ARM_STAGE(retry_ticket,sizeof(retry_ticket),&early)); /* both histories locked */
    close(old_lock);
    assert(!ARM_STAGE(retry_ticket,sizeof(retry_ticket),&early)); /* failed history still locked */
    ohc_recovery_journal_close(&j);
    assert(!ARM_STAGE(ticket,sizeof(ticket),&early));
    assert(!ARM_STAGE(retry_ticket,sizeof(retry_ticket),&expired));
    arm_idle=false;assert(!ARM_STAGE(retry_ticket,sizeof(retry_ticket),&early));arm_idle=true;
    assert(!renameat(root,"maintenance-v1.used",root,"held-used"));
    assert(!ARM_STAGE(retry_ticket,sizeof(retry_ticket),&early));
    assert(!renameat(root,"held-used",root,"maintenance-v1.used"));
    uint8_t other[sizeof(failed_journal)];
    memcpy(other,failed_journal,sizeof(other));
    record.intent=0;assert(ohc_recovery_record_encode(&record,other+3*OHC_RECOVERY_RECORD_SIZE));
    const int history=openat(failed,"recovery.journal",O_RDWR|O_NOFOLLOW);assert(history>=0);
    assert(pwrite(history,other,sizeof(other),0)==(ssize_t)sizeof(other));
    assert(!ARM_STAGE(retry_ticket,sizeof(retry_ticket),&early));
    assert(pwrite(history,failed_journal,sizeof(failed_journal),0)==(ssize_t)sizeof(failed_journal));
    assert(pwrite(history,failed_journal,OHC_RECOVERY_RECORD_SIZE,sizeof(failed_journal))==OHC_RECOVERY_RECORD_SIZE);
    assert(!ARM_STAGE(retry_ticket,sizeof(retry_ticket),&early));
    assert(!ftruncate(history,sizeof(failed_journal)));

    int locks[2]={-1,-1};
    if(phase==17 || phase==18) {
        close(lock);
        const pid_t child=fork();assert(child>=0);
        if(!child) {
            lock=ohc_recovery_start_lock(root);assert(lock>=0);
            interrupt_publication=phase;
            (void)ARM_STAGE(retry_ticket,sizeof(retry_ticket),&early);
            _exit(99);
        }
        child_done(child,phase+50);
        lock=ohc_recovery_start_lock(root);assert(lock>=0);
        assert(ohc_recovery_arm_retry_selected(root));
        assert(ohc_recovery_arm_retry_reserve(root,lock,locks,OHC_N_PRESENT,verify_arm,&early)<0);
    }
    if(phase==19) {
        fault_phase=phase;
        assert(!ARM_STAGE(retry_ticket,sizeof(retry_ticket),&early));
        assert(!fault_phase && !fail_directory_sync);
        assert(ohc_recovery_arm_retry_reserve(root,lock,locks,OHC_N_PRESENT,verify_arm,&early)<0);
    }
    assert(ARM_STAGE(retry_ticket,sizeof(retry_ticket),&early));
    assert(ARM_STAGE(retry_ticket,sizeof(retry_ticket),&early));
    const uint8_t *active_ticket=retry_ticket;
    size_t active_length=sizeof(retry_ticket);
    const uint64_t *current_clock=&early,*wrong_clock=&expired;
    if(phase==21) {
        assert(!ARM_STAGE(renewed_retry_ticket,sizeof(renewed_retry_ticket),&early));
        fault_phase=19;
        assert(!ARM_STAGE(renewed_retry_ticket,sizeof(renewed_retry_ticket),&expired));
        assert(!fault_phase && !fail_directory_sync);
        assert(ohc_recovery_arm_retry_reserve(root,lock,locks,OHC_N_PRESENT,verify_arm,&expired)<0);
        assert(ARM_STAGE(renewed_retry_ticket,sizeof(renewed_retry_ticket),&expired));
        assert(!ARM_STAGE(retry_ticket,sizeof(retry_ticket),&early));
        assert_bytes(root,"arm-retry-v1.prior-approval.0",retry_ticket,sizeof(retry_ticket));
        assert(!unlinkat(root,"arm-retry-v1.prior-approval.0",0));
        active_ticket=renewed_retry_ticket;active_length=sizeof(renewed_retry_ticket);
        current_clock=&expired;wrong_clock=&early;
    }
    check_old(root,lock,old);check_ticket(root,ticket,sizeof(ticket));
    assert_bytes(failed,"recovery.journal",failed_journal,sizeof(failed_journal));
    assert(ohc_recovery_start_reserve_checked(root,lock,&old_lock,verify,&early)<0);
    assert(ohc_recovery_arm_retry_reserve(root,lock,locks,OHC_N_ABSENT,verify_arm,current_clock)<0);
    assert(ohc_recovery_arm_retry_reserve(root,lock,locks,OHC_N_PRESENT,verify_arm,wrong_clock)<0);
    assert(locks[0]<0 && locks[1]<0);
    const int next=ohc_recovery_arm_retry_reserve(root,lock,locks,OHC_N_PRESENT,verify_arm,current_clock);
    assert(next>=0 && locks[0]>=0 && locks[1]>=0);
    struct stat pinned;
    assert(!fstat(next,&pinned));
    const int opened=ohc_recovery_open_pinned_slot(db,pinned.st_dev,pinned.st_ino);
    assert(opened>=0 && !fstat(opened,&pinned));
    close(opened);
    assert(ohc_recovery_journal_open(&j,failed,&current.binding,current.guard_incarnation)==OHC_R_STORAGE_ERROR);
    assert(!ohc_recovery_arm_retry_begin_offer(root,lock,failed,locks,OHC_N_PRESENT,verify_arm,current_clock));
    assert(!ohc_recovery_arm_retry_begin_offer(root,lock,next,locks,OHC_N_PRESENT,verify_arm,wrong_clock));
    failed_journal[22]^=1;
    assert(!ohc_recovery_arm_retry_begin_offer(root,lock,next,locks,OHC_N_PRESENT,verify_arm,current_clock));
    failed_journal[22]^=1;
    close(history);
    if(phase==20)fail_directory_sync=1;
    assert(ohc_recovery_arm_retry_begin_offer(root,lock,next,locks,OHC_N_PRESENT,verify_arm,current_clock)==(phase!=20));
    assert(!ohc_recovery_arm_retry_begin_offer(root,lock,next,locks,OHC_N_PRESENT,verify_arm,current_clock));
    ohc_recovery_arm_retry_unlock(locks);
    assert(!ARM_STAGE(active_ticket,active_length,current_clock));
    assert(ohc_recovery_arm_retry_reserve(root,lock,locks,OHC_N_PRESENT,verify_arm,current_clock)<0);
    check_old(root,lock,old);check_ticket(root,ticket,sizeof(ticket));
    assert_bytes(failed,"recovery.journal",failed_journal,sizeof(failed_journal));
    assert_bytes(root,"arm-retry-v1.approval",active_ticket,active_length);
    struct stat marker;
    assert(!fstatat(root,"maintenance-v1.used",&marker,AT_SYMLINK_NOFOLLOW) && S_ISDIR(marker.st_mode));
    assert(!fstatat(root,"arm-retry-v1.used",&marker,AT_SYMLINK_NOFOLLOW) && S_ISDIR(marker.st_mode));
    if(phase>=22)post_release_case(db,root,&lock,next,phase);
    close(next);
    const int histories[]={old,failed};
    for(size_t i=0;i<2;i++) {
        assert(!unlinkat(histories[i],"recovery.journal",0) && !unlinkat(histories[i],"recovery.lock",0));
        close(histories[i]);
    }
    const char *const dirs[]={"active","maintenance-v1.active","maintenance-v1.used","arm-retry-v1.active","arm-retry-v1.used"};
    for(size_t i=0;i<sizeof(dirs)/sizeof(dirs[0]);i++)assert(!unlinkat(root,dirs[i],AT_REMOVEDIR));
    assert(!unlinkat(root,"maintenance-v1.approval",0) && !unlinkat(root,"arm-retry-v1.approval",0));
    close(lock);assert(!unlinkat(root,"start.lock",0));close(root);
    assert(!unlinkat(db,"openhc-owner-candidate",AT_REMOVEDIR));close(db);assert(!rmdir(path));
#undef ARM_STAGE
}

int main(void) {
    arm_retry_case(0);
    for(int phase=17;phase<=21;phase++)arm_retry_case(phase);
    puts("P1_ARM_ONLY_RETRY_POSIX_OK=6;LOCKS_AND_AUTHORIZATION;PRE_AND_POST_RENAME_EXIT;PUBLICATION_AND_CONSUMPTION_IO_FAILURE;HISTORY_BYTES_RETAINED");
    for(int phase=22;phase<=24;phase++)arm_retry_case(phase);
    puts("P1_POST_RELEASE_POSIX_OK=3;EXACT_TRACE;THREE_LOCKS;BEFORE_AND_AFTER_RENAME_EXIT;PERMISSION;CLOSED_AFTER_OFFER_FAILURE");
    preservation_case(0);preservation_case(15);preservation_case(16);
    puts("P1_EMPTY_RESERVATION_PRESERVATION_OK");
    pinned_recovery_slots();
    crash_case(false);
    crash_case(true);
    renewal_case();
    for(int phase=0;phase<=14;phase++) {
        migration_case(phase,false);
        migration_case(phase,true);
    }
    puts("P1_SECOND_MIGRATION_ARCHIVE_AND_RETRY_OK");
    puts("P1_MAINTENANCE_POLICY_MIGRATION_SYNTHETIC_OK");
    puts("P1_MAINTENANCE_POSIX_OK;LEGACY_DENIED;CONTENTION;PRE_OFFER_ROLLBACK;POST_OFFER_FENCED;SYNTHETIC_AUTHORITY");
    puts("P1_MAINTENANCE_RENEWAL_POSIX_OK;EXPIRY;LOCK_CONTENTION;EXIT_BEFORE_AND_AFTER_RENAME;NO_REOPEN");
}
