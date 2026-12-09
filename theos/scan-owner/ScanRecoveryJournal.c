#if defined(__linux__) && !defined(_POSIX_C_SOURCE)
#define _POSIX_C_SOURCE 200809L
#endif
#include "ScanRecoveryJournal.h"
#include "ScanStartDiagnostic.h"
#include <dirent.h>
#include <errno.h>
#include <inttypes.h>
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
    if(ohc_recovery_post_release_selected(root))return -1;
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
static const char approval[]="maintenance-v1.approval";
static const char approval_pending[]="maintenance-v1.pending";
static const char successor[]="maintenance-v1.active";
static const char arm_slot[]="arm-retry-v1.active";
static const char arm_approval[]="arm-retry-v1.approval";
static const char arm_pending[]="arm-retry-v1.pending";
static const char arm_used[]="arm-retry-v1.used";
static const char arm_publishing[]="arm-retry-v1.publishing";
static const char arm_archive_pending[]="arm-retry-v1.archive-pending";
static const char post_slot[]="post-release-v1.active";
static const char post_approval[]="post-release-v1.approval";
static const char post_pending[]="post-release-v1.pending";
static const char post_used[]="post-release-v1.used";
static const char post_publishing[]="post-release-v1.publishing";
static const char post_archive_pending[]="post-release-v1.archive-pending";
static const char used[]="maintenance-v1.used";
static const char cancelled[]="maintenance-v1.cancelled";
static const char preserving[]="maintenance-v1.preserving";
static const char migrating[]="maintenance-v1.migrating";
static const char original_approval[]="maintenance-v1.original-approval";

static bool missing(int root,const char *name) {
    struct stat st;
    return fstatat(root,name,&st,AT_SYMLINK_NOFOLLOW)<0 && errno==ENOENT;
}

/* Keep the old slot named so prior Launchers still encounter UNRESOLVED.
 * An exclusive lock also excludes old journal users that support the lock. */
static int lock_history(int root,const char *slot) {
    const int old=openat(root,slot,O_RDONLY|O_DIRECTORY|O_NOFOLLOW|O_CLOEXEC);
    if(old<0)return -1;
    int lock=-1;
    if(recovery_directory(old) && same_named_inode(root,slot,old)) {
        lock=openat(old,"recovery.lock",O_RDWR|O_NOFOLLOW|O_CLOEXEC|O_NONBLOCK);
        if(lock>=0 && (!regular(lock) || !same_named_inode(old,"recovery.lock",lock) || flock(lock,LOCK_EX|LOCK_NB))) {
            close(lock);lock=-1;
        }
    }
    close(old);
    return lock;
}

static int maintenance_legacy_lock(int root) {
    return lock_history(root,active_slot);
}

static size_t read_exact_file(int directory,const char *name,int fd,uint8_t *bytes,size_t capacity) {
    struct stat st,after;
    uint8_t extra;
    if(fd<0 || !regular(fd) || fstat(fd,&st) || st.st_size<=0 || (uintmax_t)st.st_size>capacity ||
       lseek(fd,0,SEEK_SET)!=0 || !transfer(fd,bytes,(size_t)st.st_size,false) || read(fd,&extra,1)!=0 ||
       fstat(fd,&after) || after.st_size!=st.st_size || !same_named_inode(directory,name,fd))return 0;
    return (size_t)st.st_size;
}

static ohc_start_maintenance_status verify_legacy(int root,int legacy_lock,
    ohc_start_maintenance_verify verify,const void *context,const uint8_t *ticket,size_t length) {
    if(!verify || !ticket || !length || length>OHC_START_MAINTENANCE_MAX || !regular(legacy_lock))
        return OHC_MAINTENANCE_DENIED;
    const int old=openat(root,active_slot,O_RDONLY|O_DIRECTORY|O_NOFOLLOW|O_CLOEXEC);
    if(old<0) {
        ohc_start_diagnostic("legacy_record","slot_open",errno);return OHC_MAINTENANCE_DENIED;
    }
    const char *reason="slot_or_lock_identity";
    ohc_start_maintenance_status result=OHC_MAINTENANCE_DENIED;
    if(recovery_directory(old) && same_named_inode(root,active_slot,old) &&
       same_named_inode(old,"recovery.lock",legacy_lock) && !flock(legacy_lock,LOCK_EX|LOCK_NB)) {
        const int fd=open_existing(old);
        reason="journal_open";
        if(fd>=0) {
            ohc_recovery_record last;
            uint8_t bytes[OHC_RECOVERY_MAX_RECORDS*OHC_RECOVERY_RECORD_SIZE];
            const size_t n=read_exact_file(old,"recovery.journal",fd,bytes,sizeof(bytes));
            if(!n || lseek(fd,0,SEEK_SET)!=0 || !read_existing(fd,&last))reason="journal_read_or_chain";
            else if(last.state!=OHC_N_UNRESOLVED)reason="journal_state";
            else {
                const ohc_start_maintenance_status status=verify(context,ticket,length,bytes,n);
                if(!same_named_inode(root,active_slot,old) || !same_named_inode(old,"recovery.journal",fd))
                    reason="slot_or_journal_changed";
                else {
                    result=status;
                    reason=status==OHC_MAINTENANCE_DENIED?"verification":NULL;
                }
            }
            close(fd);
        }
    }
    close(old);
    if(reason)ohc_start_diagnostic("legacy_record",reason,0);
    return result;
}

static ohc_start_maintenance_status approval_status(int root,int old,ohc_start_maintenance_verify verify,
    const void *context) {
    const int fd=openat(root,approval,O_RDONLY|O_NOFOLLOW|O_CLOEXEC|O_NONBLOCK);
    if(fd<0) {
        ohc_start_diagnostic("reservation","approval_open",errno);return OHC_MAINTENANCE_DENIED;
    }
    uint8_t ticket[OHC_START_MAINTENANCE_MAX];
    const size_t n=read_exact_file(root,approval,fd,ticket,sizeof(ticket));
    const ohc_start_maintenance_status status=verify_legacy(root,old,verify,context,ticket,n);
    close(fd);
    if(!n)ohc_start_diagnostic("reservation","approval_read_or_identity",0);
    return status;
}

/* A previously interrupted publisher can leave only this temporary inode.
 * It is never a source of Start authority. Reuse it only under start.lock. */
static bool clear_pending(int root,const char *name) {
    const int fd=openat(root,name,O_RDONLY|O_NOFOLLOW|O_CLOEXEC|O_NONBLOCK);
    if(fd<0)return errno==ENOENT;
    const bool cleared=regular(fd) && same_named_inode(root,name,fd) &&
        !unlinkat(root,name,0);
    close(fd);
    return cleared;
}

static bool clear_pending_approval(int root) {
    return clear_pending(root,approval_pending);
}

static bool publish_approval(int root,int old,const uint8_t *ticket,size_t length,
    ohc_start_maintenance_verify verify,const void *context) {
    if(!clear_pending_approval(root))return false;
    const int fd=openat(root,approval_pending,O_WRONLY|O_CREAT|O_EXCL|O_NOFOLLOW|O_CLOEXEC,0600);
    if(fd<0)return false;
    bool ok=regular(fd);
    for(size_t written=0;ok && written<length;) {
        const ssize_t n=write(fd,ticket+written,length-written);
        if(n<0 && errno==EINTR)continue;
        if(n<=0)ok=false;
        else written+=(size_t)n;
    }
    ok=ok && !fsync(fd) && same_named_inode(root,approval_pending,fd) &&
        verify_legacy(root,old,verify,context,ticket,length)==OHC_MAINTENANCE_VALID &&
        !renameat(root,approval_pending,root,approval) && !fsync(root);
    close(fd);
    if(!ok)(void)clear_pending_approval(root);
    return ok;
}

bool ohc_recovery_maintenance_stage(int root,int lock,const uint8_t *ticket,size_t length,
    ohc_start_maintenance_verify verify,const void *context) {
    if(ohc_recovery_post_release_selected(root))return false;
    if(!start_locked(root,lock) || !missing(root,successor) || !missing(root,used) ||
       !missing(root,cancelled) || !missing(root,migrating) || !missing(root,preserving))return false;
    const int old=maintenance_legacy_lock(root);
    if(old<0)return false;
    const bool ok=(missing(root,approval) || approval_status(root,old,verify,context)==OHC_MAINTENANCE_EXPIRED) &&
        verify_legacy(root,old,verify,context,ticket,length)==OHC_MAINTENANCE_VALID &&
        publish_approval(root,old,ticket,length,verify,context);
    close(old);
    return ok;
}

/* Number later copies without changing the first-migration evidence path.
 * Never reuse a committed archive name. A bounded history fails closed. */
static bool approval_archive(int root,const char *prefix,const char *first,char name[64],
    uint8_t *previous,size_t *n) {
    for(unsigned i=0;i<256;i++) {
        char candidate[64];
        if(i || !first)snprintf(candidate,sizeof(candidate),"%s.prior-approval.%u",prefix,i);
        else snprintf(candidate,sizeof(candidate),"%s",first);
        const int fd=openat(root,candidate,O_RDONLY|O_NOFOLLOW|O_CLOEXEC|O_NONBLOCK);
        if(fd<0) {
            if(errno!=ENOENT)return false;
            snprintf(name,64,"%s",candidate);
            return true;
        }
        *n=read_exact_file(root,candidate,fd,previous,OHC_START_MAINTENANCE_MAX);
        close(fd);
        if(!*n)return false;
    }
    return false;
}

/* Keep a durable byte-for-byte copy before replacing the active approval. */
static bool preserve_approval(int root,int source,const char *active,const char *pending,
    const char *archive,uint8_t *original,size_t n) {
    if(!missing(root,archive) || !clear_pending(root,pending))return false;
    const int fd=openat(root,pending,O_WRONLY|O_CREAT|O_EXCL|O_NOFOLLOW|O_CLOEXEC,0600);
    if(fd<0)return false;
    bool ok=regular(fd) && transfer(fd,original,n,true) && !fsync(fd) &&
        same_named_inode(root,pending,fd) && same_named_inode(root,active,source) &&
        !renameat(root,pending,root,archive) && !fsync(root);
    close(fd);
    return ok;
}

bool ohc_recovery_maintenance_migrate(int root,int lock,const uint8_t *ticket,size_t length,
    ohc_start_maintenance_verify verify,const void *old_policy,const void *current_policy) {
    if(ohc_recovery_post_release_selected(root))return false;
    if(!start_locked(root,lock) || !missing(root,successor) || !missing(root,used) ||
       !missing(root,cancelled) || !missing(root,preserving))return false;
    const int old=maintenance_legacy_lock(root);
    if(old<0)return false;
    const int source=openat(root,approval,O_RDONLY|O_NOFOLLOW|O_CLOEXEC|O_NONBLOCK);
    uint8_t active[OHC_START_MAINTENANCE_MAX],previous[OHC_START_MAINTENANCE_MAX];
    char archive[64];
    size_t previous_n=0;
    const size_t active_n=source<0?0:read_exact_file(root,approval,source,active,sizeof(active));
    const bool retry=!missing(root,migrating);
    bool ok=active_n && approval_archive(root,"maintenance-v1",original_approval,archive,previous,&previous_n) &&
        verify_legacy(root,old,verify,current_policy,ticket,length)==OHC_MAINTENANCE_VALID;
    const bool replacing=ok && verify_legacy(root,old,verify,old_policy,active,active_n)==OHC_MAINTENANCE_EXPIRED;
    if(ok && !replacing)ok=retry && active_n==length && !memcmp(active,ticket,length) && previous_n &&
        verify_legacy(root,old,verify,old_policy,previous,previous_n)==OHC_MAINTENANCE_EXPIRED;
    if(ok && !retry)ok=!mkdirat(root,migrating,0700);
    const int marker=ok?openat(root,migrating,O_RDONLY|O_DIRECTORY|O_NOFOLLOW|O_CLOEXEC):-1;
    ok=ok && marker>=0 && recovery_directory(marker) && same_named_inode(root,migrating,marker) && !fsync(root);
    if(ok && replacing) {
        const bool already_preserved=active_n==previous_n && !memcmp(active,previous,active_n);
        ok=(already_preserved || preserve_approval(root,source,approval,"maintenance-v1.original-pending",archive,active,active_n)) &&
            publish_approval(root,old,ticket,length,verify,current_policy);
    }
    /* The archive, new approval and marker are durable before lifting the fence.
     * A crash can resurrect the marker and require the same verified retry. */
    if(ok)ok=!fsync(root) && same_named_inode(root,migrating,marker) &&
        !unlinkat(root,migrating,AT_REMOVEDIR);
    if(marker>=0)close(marker);
    if(source>=0)close(source);
    close(old);
    return ok;
}

int ohc_recovery_start_reserve_checked(int root,int lock,int *legacy_lock,
    ohc_start_maintenance_verify verify,const void *context) {
    if(!legacy_lock)return -1;
    *legacy_lock=-1;
    if(ohc_recovery_post_release_selected(root))return -1;
    const char *reason=NULL;
    if(!start_locked(root,lock))reason="start_lock";
    else if(!missing(root,migrating) || !missing(root,preserving))reason="migration_pending";
    else if(!missing(root,successor))reason="successor";
    else if(!missing(root,used))reason="used";
    else if(!missing(root,cancelled))reason="cancelled";
    if(reason) {
        ohc_start_diagnostic("reservation",reason,0);return -1;
    }
    if(missing(root,approval)) {
        const int normal=ohc_recovery_start_reserve(root,lock);
        if(normal<0)ohc_start_diagnostic("reservation","legacy_path_denied",0);
        return normal;
    }
    const int old=maintenance_legacy_lock(root);
    if(old<0) {
        ohc_start_diagnostic("reservation","legacy_lock",0);return -1;
    }
    int status=0;
    if(approval_status(root,old,verify,context)!=OHC_MAINTENANCE_VALID)reason="approval_or_legacy_record";
    else if(mkdirat(root,successor,0700)) {reason="slot_create";status=errno;}
    else if(fsync(root)) {reason="slot_sync";status=errno;}
    else {
        const int fd=openat(root,successor,O_RDONLY|O_DIRECTORY|O_NOFOLLOW|O_CLOEXEC);
        if(fd>=0) {
            if(recovery_directory(fd) && same_named_inode(root,successor,fd)) {
                *legacy_lock=old;
                return fd;
            }
            reason="slot_identity";
            close(fd);
        } else {reason="slot_open";status=errno;}
    }
    close(old);
    ohc_start_diagnostic("reservation",reason,status);
    return -1;
}

int ohc_recovery_open_pinned_slot(int database,uint64_t device,uint64_t inode) {
    const char *const slots[]={active_slot,successor,arm_slot,post_slot};
    struct stat parent;
    if(!inode || fstat(database,&parent) || !S_ISDIR(parent.st_mode) ||
       parent.st_uid!=geteuid() || (parent.st_mode&0022))return -1;
    const int root=openat(database,"openhc-owner-candidate",O_RDONLY|O_DIRECTORY|O_NOFOLLOW|O_CLOEXEC);
    if(root<0)return -1;
    if(!recovery_directory(root) || !same_named_inode(database,"openhc-owner-candidate",root)) {
        close(root);return -1;
    }
    int match=-1;
    for(size_t i=0;i<sizeof(slots)/sizeof(slots[0]);i++) {
        const int fd=openat(root,slots[i],O_RDONLY|O_DIRECTORY|O_NOFOLLOW|O_CLOEXEC);
        if(fd<0)continue;
        struct stat held;
        if(recovery_directory(fd) && same_named_inode(root,slots[i],fd) && !fstat(fd,&held) &&
           (uint64_t)held.st_dev==device && (uint64_t)held.st_ino==inode) {
            if(match>=0) {
                close(fd);close(match);close(root);return -1;
            }
            match=fd;
        } else close(fd);
    }
    close(root);
    return match;
}

/* ARM is journaled before the Observer checks the baseline. A lost ACK can
 * leave the Observer armed in memory. Its load paths require a previous
 * unload attempt, which cannot precede record 5 or fit in this prefix. */
static bool arm_only(const uint8_t *bytes,size_t length,ohc_recovery_record *last) {
    if(length!=4*OHC_RECOVERY_RECORD_SIZE)return false;
    const unsigned states[]={OHC_N_NEW,OHC_N_NEW,OHC_N_NEW,OHC_N_UNRESOLVED};
    ohc_recovery_record record={0};
    for(size_t i=0;i<4;i++) {
        ohc_recovery_record next;
        if(!ohc_recovery_record_decode(&next,bytes+i*OHC_RECOVERY_RECORD_SIZE) ||
           next.sequence!=i+1 || next.state!=states[i] || next.revoked ||
           next.child!=OHC_R_NOT_STARTED || next.stack_child!=OHC_R_NOT_STARTED ||
           next.legacy_stack_unknown || next.legacy_endpoint_unknown || next.stack_transport_blocked ||
           next.intent!=(i>=2 ? OHC_N_ARM+1 : 0) || (!!next.absent_baseline_query)!=(i>0) ||
           (i && !ohc_recovery_record_follows(&record,&next)))return false;
        record=next;
    }
    *last=record;
    return true;
}

static size_t read_named(int root,const char *name,uint8_t *bytes,size_t capacity) {
    const int fd=openat(root,name,O_RDONLY|O_NOFOLLOW|O_CLOEXEC|O_NONBLOCK);
    if(fd<0)return 0;
    const size_t n=read_exact_file(root,name,fd,bytes,capacity);
    close(fd);
    return n;
}

static size_t read_history(int root,const char *slot,int lock,uint8_t *bytes,size_t capacity,
    ohc_recovery_record *last,bool (*prefix)(const uint8_t *,size_t,ohc_recovery_record *)) {
    const int directory=openat(root,slot,O_RDONLY|O_DIRECTORY|O_NOFOLLOW|O_CLOEXEC);
    if(directory<0)return 0;
    size_t n=0;
    if(recovery_directory(directory) && regular(lock) && same_named_inode(directory,"recovery.lock",lock) &&
       !flock(lock,LOCK_EX|LOCK_NB)) {
        const int fd=open_existing(directory);
        n=read_exact_file(directory,"recovery.journal",fd,bytes,capacity);
        if(!n || (prefix ? !prefix(bytes,n,last) :
            (lseek(fd,0,SEEK_SET)!=0 || !read_existing(fd,last))) ||
           !same_named_inode(root,slot,directory))n=0;
        if(fd>=0)close(fd);
    }
    close(directory);
    return n;
}

static bool arm_retry_eligible(int root) {
    const int marker=openat(root,used,O_RDONLY|O_DIRECTORY|O_NOFOLLOW|O_CLOEXEC);
    if(marker<0)return false;
    const bool ok=recovery_directory(marker) && same_named_inode(root,used,marker) &&
        missing(root,cancelled) && missing(root,preserving) && missing(root,migrating) &&
        missing(root,approval_pending) && missing(root,arm_used);
    close(marker);
    return ok;
}

static ohc_start_maintenance_status verify_arm_retry(int root,const int *locks,const uint8_t *ticket,size_t length,
    ohc_start_maintenance_verify verify,const void *context,ohc_native_presence *baseline) {
    enum { header=12,max_prior=OHC_RECOVERY_MAX_RECORDS*OHC_RECOVERY_RECORD_SIZE,
        failed_size=4*OHC_RECOVERY_RECORD_SIZE };
    uint8_t evidence[header+OHC_START_MAINTENANCE_MAX+max_prior+failed_size]="OHCARM01";
    if(!verify || !length || length>OHC_START_MAINTENANCE_MAX || !arm_retry_eligible(root))return OHC_MAINTENANCE_DENIED;
    const size_t consumed=read_named(root,approval,evidence+header,OHC_START_MAINTENANCE_MAX);
    ohc_recovery_record original,failed;
    const size_t prior=read_history(root,active_slot,locks[0],evidence+header+consumed,max_prior,&original,NULL);
    const size_t retry=read_history(root,successor,locks[1],evidence+header+consumed+prior,failed_size,&failed,arm_only);
    if(!consumed || !prior || !retry || original.state!=OHC_N_UNRESOLVED ||
       !memcmp(original.guard_incarnation,failed.guard_incarnation,sizeof(original.guard_incarnation))) {
        ohc_start_diagnostic("arm_retry","history_or_arm_prefix",0);
        return OHC_MAINTENANCE_DENIED;
    }
    evidence[8]=(uint8_t)(consumed>>8);evidence[9]=(uint8_t)consumed;
    evidence[10]=(uint8_t)(prior>>8);evidence[11]=(uint8_t)prior;
    *baseline=failed.apple_baseline_absent?OHC_N_ABSENT:OHC_N_PRESENT;
    return verify(context,ticket,length,evidence,header+consumed+prior+retry);
}

/* ARM completed, both Apple jobs unloaded and reloaded, and no private
 * stack or Owner start intent was ever written. */
static bool post_release_trace(const uint8_t *bytes,size_t length,ohc_recovery_record *last) {
    static const ohc_native_state states[]={OHC_N_NEW,OHC_N_NEW,OHC_N_NEW,OHC_N_NEW,
        OHC_N_RELEASE_APPLE,OHC_N_RELEASE_APPLE,OHC_N_RELEASE_APPLE,OHC_N_RELEASE_APPLE,OHC_N_RELEASE_APPLE,
        OHC_N_RELEASE_STACK,OHC_N_RELEASE_STACK,OHC_N_RELEASE_STACK,OHC_N_WAIT_EXIT,
        OHC_N_RESTORE_STACK_ABSENT,OHC_N_RESTORE_STACK_ABSENT,OHC_N_RESTORE_STACK_ABSENT,
        OHC_N_RESTORE_STACK_ABSENT,OHC_N_RESTORE_STACK_ABSENT,OHC_N_RESTORE_APPLE,OHC_N_UNRESOLVED};
    static const unsigned intents[]={0,0,OHC_N_ARM+1,0,0,OHC_N_UNLOAD_DAEMON+1,0,OHC_N_UNLOAD_TOOL+1,0,0,
        OHC_N_REVOKE+1,0,0,0,OHC_N_LOAD_TOOL+1,0,OHC_N_LOAD_DAEMON+1,0,0,0};
    if(length!=sizeof(states)/sizeof(states[0])*OHC_RECOVERY_RECORD_SIZE)return false;
    ohc_recovery_record record={0};
    for(size_t i=0;i<sizeof(states)/sizeof(states[0]);i++) {
        ohc_recovery_record next;
        uint8_t canonical[OHC_RECOVERY_RECORD_SIZE];
        const uint8_t *entry=bytes+i*OHC_RECOVERY_RECORD_SIZE;
        if(!ohc_recovery_record_decode(&next,entry) || !ohc_recovery_record_encode(&next,canonical) ||
           memcmp(entry,canonical,sizeof(canonical)) || next.sequence!=i+1 || next.state!=states[i] ||
           next.intent!=intents[i] || next.revoked!=(i>=10) || (!!next.absent_baseline_query)!=(i>0) ||
           next.apple_baseline_absent || next.child!=OHC_R_NOT_STARTED || next.stack_child!=OHC_R_NOT_STARTED ||
           next.stack_session_device || next.stack_session_inode || next.stack_endpoint_inode ||
           next.stack_transport_blocked || (i && !ohc_recovery_record_follows(&record,&next)))return false;
        record=next;
    }
    *last=record;
    return true;
}

static bool directory_entries(int parent,const char *only);

static bool consumed_marker(int root,const char *name) {
    const int fd=openat(root,name,O_RDONLY|O_DIRECTORY|O_NOFOLLOW|O_CLOEXEC);
    if(fd<0)return false;
    const bool ok=recovery_directory(fd) && directory_entries(fd,NULL) && same_named_inode(root,name,fd);
    close(fd);
    return ok;
}

static ohc_start_maintenance_status verify_post_release(int root,const int *locks,const uint8_t *ticket,size_t length,
    ohc_start_maintenance_verify verify,const void *context,ohc_native_presence *baseline) {
    enum { header=16,max_prior=OHC_RECOVERY_MAX_RECORDS*OHC_RECOVERY_RECORD_SIZE,
        arm_size=4*OHC_RECOVERY_RECORD_SIZE,failed_size=20*OHC_RECOVERY_RECORD_SIZE };
    uint8_t evidence[header+2*OHC_START_MAINTENANCE_MAX+max_prior+arm_size+failed_size]="OHCPOST1";
    if(!verify || !length || length>OHC_START_MAINTENANCE_MAX || !consumed_marker(root,used) ||
       !consumed_marker(root,arm_used) || !missing(root,cancelled) || !missing(root,preserving) ||
       !missing(root,migrating) || !missing(root,approval_pending) ||
       !missing(root,"maintenance-v1.original-pending") || !missing(root,arm_pending) ||
       !missing(root,arm_publishing) || !missing(root,arm_archive_pending) || !missing(root,post_used))
        return OHC_MAINTENANCE_DENIED;
    const char *const slots[]={active_slot,successor,arm_slot};
    const size_t caps[]={max_prior,arm_size,failed_size};
    bool (*const predicates[])(const uint8_t *,size_t,ohc_recovery_record *)={NULL,arm_only,post_release_trace};
    const size_t old=read_named(root,approval,evidence+header,OHC_START_MAINTENANCE_MAX);
    const size_t arm=read_named(root,arm_approval,evidence+header+old,OHC_START_MAINTENANCE_MAX);
    if(!old || !arm)return OHC_MAINTENANCE_DENIED;
    size_t at=header+old+arm;
    ohc_recovery_record records[3];
    size_t sizes[4]={old,arm,0,0};
    for(size_t i=0;i<3;i++) {
        const size_t n=read_history(root,slots[i],locks[i],evidence+at,caps[i],&records[i],predicates[i]);
        if(!n || records[i].state!=OHC_N_UNRESOLVED)return OHC_MAINTENANCE_DENIED;
        for(size_t k=0;k<i;k++)
            if(!memcmp(records[k].guard_incarnation,records[i].guard_incarnation,16))return OHC_MAINTENANCE_DENIED;
        if(i<2)sizes[i+2]=n;
        at+=n;
    }
    if(records[1].apple_baseline_absent)return OHC_MAINTENANCE_DENIED;
    for(size_t i=0;i<4;i++) {
        evidence[8+2*i]=(uint8_t)(sizes[i]>>8);
        evidence[9+2*i]=(uint8_t)sizes[i];
    }
    *baseline=OHC_N_PRESENT;
    return verify(context,ticket,length,evidence,at);
}

typedef struct {
    const char *name,*slot,*approval,*pending,*used,*publishing,*archive_pending;
    size_t histories;
    ohc_start_maintenance_status (*verify_history)(int,const int *,const uint8_t *,size_t,
        ohc_start_maintenance_verify,const void *,ohc_native_presence *);
} retry_lane;

static const retry_lane arm_lane={"arm-retry-v1",arm_slot,arm_approval,arm_pending,arm_used,
    arm_publishing,arm_archive_pending,2,verify_arm_retry};
static const retry_lane post_lane={"post-release-v1",post_slot,post_approval,post_pending,post_used,
    post_publishing,post_archive_pending,3,verify_post_release};

static void unlock_retry_history(const retry_lane *lane,int *locks) {
    for(size_t i=0;i<lane->histories;i++) {
        if(locks[i]>=0)close(locks[i]);
        locks[i]=-1;
    }
}

static bool lock_retry_history(int root,const retry_lane *lane,int *locks) {
    const char *const slots[]={active_slot,successor,arm_slot};
    for(size_t i=0;i<lane->histories;i++)locks[i]=-1;
    for(size_t i=0;i<lane->histories;i++) {
        locks[i]=lock_history(root,slots[i]);
        if(locks[i]<0) {
            unlock_retry_history(lane,locks);
            return false;
        }
    }
    return true;
}

/* Publish/renew can be recovered only by root staging. Ordinary Start
 * cannot complete a failed publication, even after the signed file appears. */
static bool retry_publication_fence(const retry_lane *lane,int root,bool lift) {
    if(!lift && mkdirat(root,lane->publishing,0700) && errno!=EEXIST)return false;
    const int marker=openat(root,lane->publishing,O_RDONLY|O_DIRECTORY|O_NOFOLLOW|O_CLOEXEC);
    if(marker<0)return false;
    const bool ok=recovery_directory(marker) && same_named_inode(root,lane->publishing,marker) && !fsync(root) &&
        (!lift || (!unlinkat(root,lane->publishing,AT_REMOVEDIR) && !fsync(root)));
    close(marker);
    return ok;
}

static bool publish_retry_approval(const retry_lane *lane,int root,const int *locks,const uint8_t *ticket,size_t length,
    ohc_start_maintenance_verify verify,const void *context) {
    if(!retry_publication_fence(lane,root,false) || !clear_pending(root,lane->pending))return false;
    const int fd=openat(root,lane->pending,O_WRONLY|O_CREAT|O_EXCL|O_NOFOLLOW|O_CLOEXEC,0600);
    if(fd<0)return false;
    ohc_native_presence baseline;
    const bool ok=regular(fd) && transfer(fd,(uint8_t *)ticket,length,true) && !fsync(fd) &&
        same_named_inode(root,lane->pending,fd) &&
        lane->verify_history(root,locks,ticket,length,verify,context,&baseline)==OHC_MAINTENANCE_VALID &&
        !renameat(root,lane->pending,root,lane->approval) && !fsync(root);
    close(fd);
    return ok;
}

static bool replace_expired_retry_approval(const retry_lane *lane,int root,const int *locks,const uint8_t *ticket,size_t length,
    ohc_start_maintenance_verify verify,const void *context) {
    const int source=openat(root,lane->approval,O_RDONLY|O_NOFOLLOW|O_CLOEXEC|O_NONBLOCK);
    if(source<0)return false;
    uint8_t active[OHC_START_MAINTENANCE_MAX],previous[OHC_START_MAINTENANCE_MAX];
    const size_t active_n=read_exact_file(root,lane->approval,source,active,sizeof(active));
    ohc_native_presence baseline;
    bool ok=false;
    if(active_n==length && !memcmp(active,ticket,length)) {
        ok=missing(root,lane->pending) && missing(root,lane->archive_pending) && !fsync(root);
    } else if(lane->verify_history(root,locks,active,active_n,verify,context,&baseline)==OHC_MAINTENANCE_EXPIRED) {
        char archive[64];size_t previous_n=0;
        if(approval_archive(root,lane->name,NULL,archive,previous,&previous_n) && retry_publication_fence(lane,root,false)) {
            const bool retained=active_n==previous_n && !memcmp(active,previous,active_n);
            ok=(retained || preserve_approval(root,source,lane->approval,lane->archive_pending,
                archive,active,active_n)) && !fsync(root) && publish_retry_approval(lane,root,locks,ticket,length,verify,context);
        }
    }
    close(source);
    return ok;
}

static bool retry_stage(const retry_lane *lane,int root,int lock,const uint8_t *ticket,size_t length,
    ohc_start_maintenance_verify verify,const void *context,ohc_arm_retry_idle idle) {
    int locks[3]={-1,-1,-1};
    if(!ticket || !idle || !start_locked(root,lock) || !missing(root,lane->slot) ||
       !lock_retry_history(root,lane,locks))return false;
    ohc_native_presence baseline;
    bool ok=lane->verify_history(root,locks,ticket,length,verify,context,&baseline)==OHC_MAINTENANCE_VALID;
    if(ok && !idle(baseline)) {
        ohc_start_diagnostic(lane->name,"idle_baseline_unconfirmed",0);
        ok=false;
    }
    if(ok)ok=missing(root,lane->approval)?publish_retry_approval(lane,root,locks,ticket,length,verify,context):
        replace_expired_retry_approval(lane,root,locks,ticket,length,verify,context);
    if(ok && !missing(root,lane->publishing))ok=retry_publication_fence(lane,root,true);
    unlock_retry_history(lane,locks);
    return ok;
}

static bool retry_selected(const retry_lane *lane,int root) {
    return !missing(root,lane->approval) || !missing(root,lane->slot) || !missing(root,lane->used) ||
        !missing(root,lane->pending) || !missing(root,lane->archive_pending) || !missing(root,lane->publishing);
}

static bool retry_approval_valid(const retry_lane *lane,int root,const int *locks,ohc_native_presence baseline,
    ohc_start_maintenance_verify verify,const void *context) {
    uint8_t ticket[OHC_START_MAINTENANCE_MAX];
    ohc_native_presence pinned;
    const size_t n=read_named(root,lane->approval,ticket,sizeof(ticket));
    return missing(root,lane->pending) && missing(root,lane->archive_pending) && missing(root,lane->publishing) &&
        lane->verify_history(root,locks,ticket,n,verify,context,&pinned)==OHC_MAINTENANCE_VALID && pinned==baseline;
}

static int retry_reserve(const retry_lane *lane,int root,int lock,int *locks,ohc_native_presence baseline,
    ohc_start_maintenance_verify verify,const void *context) {
    if(!start_locked(root,lock) || !missing(root,lane->slot) || !lock_retry_history(root,lane,locks))return -1;
    int reservation=-1;
    if(retry_approval_valid(lane,root,locks,baseline,verify,context) && !fsync(root) &&
       !mkdirat(root,lane->slot,0700) && !fsync(root)) {
        reservation=openat(root,lane->slot,O_RDONLY|O_DIRECTORY|O_NOFOLLOW|O_CLOEXEC);
        if(recovery_directory(reservation) && same_named_inode(root,lane->slot,reservation))return reservation;
        if(reservation>=0)close(reservation);
    }
    unlock_retry_history(lane,locks);
    return -1;
}

static bool retry_begin_offer(const retry_lane *lane,int root,int lock,int reservation,const int *locks,
    ohc_native_presence baseline,ohc_start_maintenance_verify verify,const void *context) {
    return start_locked(root,lock) && recovery_directory(reservation) && same_named_inode(root,lane->slot,reservation) &&
        retry_approval_valid(lane,root,locks,baseline,verify,context) && !mkdirat(root,lane->used,0700) && !fsync(root);
}

void ohc_recovery_arm_retry_unlock(int locks[2]) {
    unlock_retry_history(&arm_lane,locks);
}

bool ohc_recovery_arm_retry_selected(int root) {
    return retry_selected(&arm_lane,root);
}

bool ohc_recovery_arm_retry_stage(int root,int lock,const uint8_t *ticket,size_t length,
    ohc_start_maintenance_verify verify,const void *context,ohc_arm_retry_idle idle) {
    if(ohc_recovery_post_release_selected(root))return false;
    return retry_stage(&arm_lane,root,lock,ticket,length,verify,context,idle);
}

int ohc_recovery_arm_retry_reserve(int root,int lock,int locks[2],ohc_native_presence baseline,
    ohc_start_maintenance_verify verify,const void *context) {
    if(ohc_recovery_post_release_selected(root))return -1;
    return retry_reserve(&arm_lane,root,lock,locks,baseline,verify,context);
}

bool ohc_recovery_arm_retry_begin_offer(int root,int lock,int reservation,const int locks[2],
    ohc_native_presence baseline,ohc_start_maintenance_verify verify,const void *context) {
    if(ohc_recovery_post_release_selected(root))return false;
    return retry_begin_offer(&arm_lane,root,lock,reservation,locks,baseline,verify,context);
}

void ohc_recovery_post_release_unlock(int locks[3]) {
    unlock_retry_history(&post_lane,locks);
}

bool ohc_recovery_post_release_selected(int root) {
    return retry_selected(&post_lane,root);
}

bool ohc_recovery_post_release_stage(int root,int lock,const uint8_t *ticket,size_t length,
    ohc_start_maintenance_verify verify,const void *context,ohc_arm_retry_idle idle) {
    return retry_stage(&post_lane,root,lock,ticket,length,verify,context,idle);
}

int ohc_recovery_post_release_reserve(int root,int lock,int locks[3],ohc_native_presence baseline,
    ohc_start_maintenance_verify verify,const void *context) {
    return retry_reserve(&post_lane,root,lock,locks,baseline,verify,context);
}

bool ohc_recovery_post_release_begin_offer(int root,int lock,int reservation,const int locks[3],
    ohc_native_presence baseline,ohc_start_maintenance_verify verify,const void *context) {
    return retry_begin_offer(&post_lane,root,lock,reservation,locks,baseline,verify,context);
}

bool ohc_recovery_maintenance_begin_offer(int root,int lock,int reservation,int legacy_lock,
    ohc_start_maintenance_verify verify,const void *context) {
    if(ohc_recovery_post_release_selected(root))return false;
    return start_locked(root,lock) && recovery_directory(reservation) &&
        same_named_inode(root,successor,reservation) && missing(root,migrating) && missing(root,preserving) && missing(root,used) && missing(root,cancelled) &&
        approval_status(root,legacy_lock,verify,context)==OHC_MAINTENANCE_VALID && !mkdirat(root,used,0700) && !fsync(root);
}

/* Check emptiness via a fresh description. Never move a populated directory. */
static bool directory_entries(int parent,const char *only) {
    const int fd=openat(parent,".",O_RDONLY|O_DIRECTORY|O_NOFOLLOW|O_CLOEXEC);
    if(fd<0)return false;
    DIR *dir=fdopendir(fd);
    if(!dir) {close(fd);return false;}
    bool ok=true,found=false;
    errno=0;
    for(struct dirent *entry;(entry=readdir(dir));) {
        if(!strcmp(entry->d_name,".") || !strcmp(entry->d_name,".."))continue;
        if(!only || found || strcmp(entry->d_name,only)) {ok=false;break;}
        found=true;
    }
    ok=ok && !errno && found==(only!=NULL);
    return closedir(dir)==0 && ok;
}

static int open_empty_pinned(int parent,const char *name,uint64_t dev,uint64_t ino) {
    const int fd=openat(parent,name,O_RDONLY|O_DIRECTORY|O_NOFOLLOW|O_CLOEXEC);
    if(fd<0)return -1;
    struct stat st;
    if(recovery_directory(fd) && same_named_inode(parent,name,fd) && !fstat(fd,&st) &&
       (uint64_t)st.st_dev==dev && (uint64_t)st.st_ino==ino && directory_entries(fd,NULL))return fd;
    close(fd);return -1;
}

static bool preserve_directory(int parent,const char *name,int archive,const char *saved,int fd,bool moved) {
    if(!directory_entries(fd,NULL))return false;
    if(!moved && (!same_named_inode(parent,name,fd) || !missing(archive,saved) ||
       renameat(parent,name,archive,saved)))return false;
    return missing(parent,name) && same_named_inode(archive,saved,fd) && !fsync(archive) &&
        (parent==archive || !fsync(parent));
}

bool ohc_recovery_maintenance_preserve_empty(int root,int lock,int stack,int stack_archive,
    const ohc_empty_reservation_pins *pins,ohc_start_maintenance_verify verify,
    ohc_preservation_authorize authorize,const void *context,ohc_preservation_idle idle) {
    if(ohc_recovery_post_release_selected(root))return false;
    if(!pins || !pins->recovery_inode || !pins->session_inode || !authorize || !idle ||
       memcmp(pins->session,"ohc-",4) || pins->session[28] ||
       !start_locked(root,lock) || !recovery_directory(stack) || !recovery_directory(stack_archive) ||
       !missing(root,used) || !missing(root,cancelled) || !missing(root,migrating))return false;
    for(size_t i=4;i<28;i++)if(!pins->session[i] || !strchr("0123456789abcdef",pins->session[i]))return false;
    char saved[80],intent[128];
    snprintf(saved,sizeof(saved),"maintenance-v1.saved.%016" PRIx64 ".%016" PRIx64,
        pins->recovery_device,pins->recovery_inode);
    snprintf(intent,sizeof(intent),"%016" PRIx64 ".%016" PRIx64 ".%016" PRIx64 ".%016" PRIx64 ".%s",
        pins->recovery_device,pins->recovery_inode,pins->session_device,pins->session_inode,pins->session);
    const int old=maintenance_legacy_lock(root);
    if(old<0)return false;
    uint8_t ticket[OHC_START_MAINTENANCE_MAX];
    const int source=openat(root,approval,O_RDONLY|O_NOFOLLOW|O_CLOEXEC|O_NONBLOCK);
    const size_t n=read_exact_file(root,approval,source,ticket,sizeof(ticket));
    const bool retry=!missing(root,preserving), moved_slot=missing(root,successor), moved_session=missing(stack,pins->session);
    char complete[96];
    snprintf(complete,sizeof(complete),"%s.done",saved);
    const bool completed=!retry && moved_slot && moved_session && !missing(root,complete);
    int slot=-1,session=-1,marker=-1;
    bool ok=n && authorize(context,ticket,n) &&
        verify_legacy(root,old,verify,context,ticket,n)==OHC_MAINTENANCE_EXPIRED &&
        (retry || completed || (!moved_slot && !moved_session)) && (moved_slot || !moved_session) &&
        (moved_slot || missing(root,saved)) && (moved_session || missing(stack_archive,pins->session)) &&
        directory_entries(stack,moved_session?NULL:pins->session);
    if(ok) {
        slot=open_empty_pinned(root,moved_slot?saved:successor,pins->recovery_device,pins->recovery_inode);
        session=open_empty_pinned(moved_session?stack_archive:stack,pins->session,pins->session_device,pins->session_inode);
        ok=slot>=0 && session>=0 && idle();
    }
    if(ok && !retry && !completed)ok=missing(root,complete) && !mkdirat(root,preserving,0700);
    const char *marker_name=completed?complete:preserving;
    if(ok)marker=openat(root,marker_name,O_RDONLY|O_DIRECTORY|O_NOFOLLOW|O_CLOEXEC);
    ok=ok && marker>=0 && recovery_directory(marker) && same_named_inode(root,marker_name,marker);
    if(ok && !moved_slot && !moved_session && directory_entries(marker,NULL))ok=!mkdirat(marker,intent,0700);
    /* Lock the exact signed identities into the durable fence before either rename. */
    if(ok)ok=directory_entries(marker,intent) && !fsync(marker) && !fsync(root) &&
        preserve_directory(root,successor,root,saved,slot,moved_slot) &&
        directory_entries(stack,moved_session?NULL:pins->session) &&
        preserve_directory(stack,pins->session,stack_archive,pins->session,session,moved_session) &&
        idle() && directory_entries(stack,NULL) && same_named_inode(root,approval,source) &&
        verify_legacy(root,old,verify,context,ticket,n)==OHC_MAINTENANCE_EXPIRED;
    /* Moving the completed marker preserves intent and makes its removal a
     * single rename after both archives are durable. */
    if(ok && !completed)ok=missing(root,complete) && same_named_inode(root,preserving,marker) &&
        !renameat(root,preserving,root,complete);
    if(ok)ok=!fsync(root);
    if(marker>=0)close(marker);
    if(session>=0)close(session);
    if(slot>=0)close(slot);
    if(source>=0)close(source);
    close(old);
    return ok;
}

bool ohc_recovery_maintenance_rollback(int root,int lock) {
    if(ohc_recovery_post_release_selected(root))return false;
    if(!start_locked(root,lock) || !missing(root,used) || !missing(root,preserving) || missing(root,approval))return false;
    /* Persist denial before removal so an interrupted rollback is retryable. */
    if(mkdirat(root,cancelled,0700) && errno!=EEXIST)return false;
    const int marker=openat(root,cancelled,O_RDONLY|O_DIRECTORY|O_NOFOLLOW|O_CLOEXEC);
    if(marker<0)return false;
    const bool ok=recovery_directory(marker) && same_named_inode(root,cancelled,marker) && !fsync(root) &&
        (missing(root,successor) || (!unlinkat(root,successor,AT_REMOVEDIR) && !fsync(root)));
    close(marker);
    return ok;
}

bool ohc_recovery_start_discard_checked(int root,int lock,int reservation,int legacy_lock) {
    if(legacy_lock<0)return ohc_recovery_start_discard_empty(root,lock,reservation);
    return start_locked(root,lock) && recovery_directory(reservation) &&
        same_named_inode(root,successor,reservation) && ohc_recovery_maintenance_rollback(root,lock);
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
