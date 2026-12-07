#define _DARWIN_C_SOURCE 1
#define _XOPEN_SOURCE 700
#define _POSIX_C_SOURCE 200809L
#include "ScanOnDemandJournal.h"
#include <sys/stat.h>
#include <fcntl.h>
#include <limits.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

bool ohc_on_demand_apple_baseline_matches(const ohc_recovery_record *r,const ohc_native_sample *s) {
    return r && r->absent_baseline_query && ohc_on_demand_apple_services(s)==
        (r->apple_baseline_absent?OHC_N_ABSENT:OHC_N_PRESENT);
}
bool ohc_on_demand_pin_baseline(ohc_recovery_journal *journal, const ohc_on_demand_facts *facts,
    uint64_t query) {
    if (!journal || !journal->writable || journal->failed || journal->last.sequence != 1 ||
        !ohc_on_demand_facts_match(facts, &journal->last.binding, journal->last.guard_incarnation,
            query, OHC_OD_BEFORE_ARM)) return false;
    ohc_recovery_record next = journal->last;
    next.sequence++;
    next.absent_baseline_query = query;
    next.apple_baseline_absent=ohc_on_demand_apple_services(&facts->sample)==OHC_N_ABSENT;
    return ohc_recovery_journal_write(journal, &next);
}

bool ohc_on_demand_verify_recovery(const ohc_recovery_journal *journal,
    const ohc_on_demand_facts *facts, uint64_t query, ohc_native_child direct_child,
    ohc_on_demand_checkpoint checkpoint) {
    if (!journal || !journal->writable || journal->failed || !facts) return false;
    const ohc_recovery_record *r = &journal->last;
    if (!r->absent_baseline_query || query <= r->absent_baseline_query || !r->revoked || r->intent ||
        (checkpoint == OHC_OD_BEFORE_FINALIZE ? r->state != OHC_N_VERIFY_OFF :
         checkpoint == OHC_OD_AFTER_FINALIZE ? r->state != OHC_N_VERIFY_FINAL : true) ||
        facts->sample.original != direct_child || !ohc_on_demand_apple_baseline_matches(r,&facts->sample)) return false;
    ohc_on_demand_facts evidence = *facts;
    /* Ignore observer claims about Guard-local child custody. */
    evidence.child_proof = OHC_OD_CHILD_PROOF_UNKNOWN;
    if (r->child == OHC_R_NOT_STARTED && direct_child == OHC_N_NOT_STARTED)
        evidence.child_proof = OHC_OD_CHILD_PROOF_NOT_SPAWNED;
    if (r->child == OHC_R_EXITED && direct_child == OHC_N_CHILD_EXITED)
        evidence.child_proof = OHC_OD_CHILD_PROOF_DIRECTLY_REAPED;
    return ohc_on_demand_facts_match(&evidence, &r->binding, r->guard_incarnation, query, checkpoint);
}
static bool pin_stack_session(ohc_recovery_journal *journal,const ohc_private_stack_session *session_handle,
    bool transport_blocked) {
    struct stat session,named,record_directory,path_stat;
    char canonical[PATH_MAX];
    if(!journal || !journal->writable || journal->failed || !session_handle || !session_handle->active ||
       session_handle->parent_fd<0 || session_handle->directory_fd<0 ||
       !memchr(session_handle->name,0,sizeof(session_handle->name)) ||
       !memchr(session_handle->path,0,sizeof(session_handle->path)) || !session_handle->name[0] ||
       !session_handle->path[0] || fstat(session_handle->directory_fd,&session) ||
       fstatat(session_handle->parent_fd,session_handle->name,&named,AT_SYMLINK_NOFOLLOW) ||
       !S_ISDIR(session.st_mode) || session.st_uid!=geteuid() || (session.st_mode&07777)!=0700 ||
       session.st_dev!=named.st_dev || session.st_ino!=named.st_ino ||
       (uint64_t)session.st_dev!=session_handle->device || (uint64_t)session.st_ino!=session_handle->inode ||
       !realpath(session_handle->path,canonical) || strcmp(canonical,session_handle->path) ||
       lstat(canonical,&path_stat) || path_stat.st_dev!=session.st_dev || path_stat.st_ino!=session.st_ino ||
       fstat(journal->directory,&record_directory) ||
       (session.st_dev==record_directory.st_dev && session.st_ino==record_directory.st_ino) ||
       !journal->last.absent_baseline_query || journal->last.state!=OHC_N_RELEASE_STACK ||
       journal->last.child!=OHC_R_NOT_STARTED || journal->last.stack_child!=OHC_R_NOT_STARTED ||
       journal->last.stack_session_device || journal->last.stack_session_inode ||
       journal->last.intent!=OHC_N_LOAD_STACK+1 || journal->last.revoked)return false;
    ohc_recovery_record next=journal->last;
    next.sequence++;next.stack_transport_blocked=transport_blocked;next.stack_child=OHC_R_SPAWN_INTENT;next.legacy_stack_unknown=false;
    next.stack_session_device=(uint64_t)session.st_dev;next.stack_session_inode=(uint64_t)session.st_ino;
    return ohc_recovery_journal_write(journal,&next);
}

bool ohc_on_demand_pin_stack_session(ohc_recovery_journal *journal,const ohc_private_stack_session *session) {
    return pin_stack_session(journal,session,false);
}
bool ohc_on_demand_pin_stack_session_blocked(ohc_recovery_journal *journal,const ohc_private_stack_session *session) {
    return pin_stack_session(journal,session,true);
}
bool ohc_on_demand_stack_grant_transport(ohc_recovery_journal *journal) {
    if(!journal || !journal->writable || journal->failed || !journal->last.stack_transport_blocked ||
       journal->last.state!=OHC_N_RELEASE_STACK || journal->last.revoked ||
       journal->last.intent!=OHC_N_LOAD_STACK+1 || journal->last.stack_child!=OHC_R_RUNNING)return false;
    ohc_recovery_record next=journal->last;
    next.sequence++;next.stack_transport_blocked=false;
    return ohc_recovery_journal_write(journal,&next);
}

bool ohc_on_demand_stack_spawned(ohc_recovery_journal *journal) {
    if(!journal || !journal->writable || journal->failed ||
       journal->last.state!=OHC_N_RELEASE_STACK || journal->last.revoked ||
       journal->last.intent!=OHC_N_LOAD_STACK+1 || journal->last.stack_child!=OHC_R_SPAWN_INTENT ||
       !journal->last.stack_session_inode)return false;
    ohc_recovery_record next=journal->last;
    next.sequence++;next.stack_child=OHC_R_RUNNING;
    return ohc_recovery_journal_write(journal,&next);
}

bool ohc_on_demand_stack_reaped(ohc_recovery_journal *journal) {
    if(!journal || !journal->writable || journal->failed ||
       journal->last.state!=OHC_N_WAIT_EXIT || !journal->last.revoked ||
       journal->last.intent!=OHC_N_UNLOAD_STACK+1 || journal->last.stack_child!=OHC_R_RUNNING ||
       !journal->last.stack_session_inode)return false;
    ohc_recovery_record next=journal->last;
    next.sequence++;next.stack_child=OHC_R_EXITED;
    return ohc_recovery_journal_write(journal,&next);
}


bool ohc_on_demand_pin_stack_endpoint(ohc_recovery_journal *journal,const ohc_on_demand_facts *facts) {
    if(!journal || !journal->writable || journal->failed || !facts)return false;
    const ohc_recovery_record *r=&journal->last;
    if(!r->absent_baseline_query || r->intent || r->child!=OHC_R_NOT_STARTED ||
       r->stack_child!=OHC_R_RUNNING || r->stack_endpoint_inode ||
       (r->state!=OHC_N_START && r->state!=OHC_N_WAIT_EXIT) ||
       facts->sample.query<=r->absent_baseline_query ||
       !ohc_native_sample_matches(&facts->sample,&r->binding,r->guard_incarnation,facts->sample.query) ||
       facts->sample.stack_job!=OHC_N_ABSENT || facts->sample.stack_process!=OHC_N_PRESENT ||
       facts->sample.recovery_helpers!=OHC_N_ABSENT || facts->competing_session!=OHC_N_ABSENT ||
       facts->endpoint!=OHC_OD_ENDPOINT_OWNED || !facts->endpoint_inode ||
       facts->session_device!=r->stack_session_device || facts->session_inode!=r->stack_session_inode)return false;
    ohc_recovery_record next=*r;next.sequence++;next.stack_endpoint_inode=facts->endpoint_inode;
    return ohc_recovery_journal_write(journal,&next);
}
