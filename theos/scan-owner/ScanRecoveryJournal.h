#ifndef OHC_SCAN_RECOVERY_JOURNAL_H
#define OHC_SCAN_RECOVERY_JOURNAL_H
#include "ScanNativeRecoveryCandidate.h"
#include "../mach-receipt-candidate/StartTrustPolicy.h"
#include <sys/types.h>
/* Internal recovery storage, never admission. The issuer pins the directory
 * and the independent guard's random incarnation. No PID, key, identity,
 * address, UI boolean or client-provided path belongs in this format.
 * CRC detects corruption only; filesystem ownership and sealed issuer remain
 * necessary. A restarted guard cannot inherit a waitpid relationship. */
enum { OHC_RECOVERY_RECORD_SIZE=256, OHC_RECOVERY_MAX_RECORDS=64 };
typedef enum { OHC_R_NOT_STARTED, OHC_R_SPAWN_INTENT, OHC_R_RUNNING,
    OHC_R_EXITED, OHC_R_CHILD_UNKNOWN } ohc_recovery_child;
typedef struct {
    ohc_native_binding binding;
    uint8_t guard_incarnation[16];
    uint64_t sequence;
    ohc_native_state state;
    ohc_recovery_child child;
    unsigned intent; /* zero or fixed effect + 1; written BEFORE effects */
    bool revoked;
    /* Nonzero only for a validated on-demand absent baseline; immutable after pin. */
    uint64_t absent_baseline_query;
    /* OHCRJ005: all tracked Apple BT jobs/processes were independently absent
     * at baseline. Prior versions support only the original present baseline. */
    bool apple_baseline_absent;
    /* Separate direct-child custody for the private BTstack daemon. The directory
     * inode is persisted with SPAWN_INTENT before exec; never recover by PID. */
    ohc_recovery_child stack_child;
    uint64_t stack_session_device,stack_session_inode;
    /* First independently observed listener inode, immutable through cleanup. */
    uint64_t stack_endpoint_inode;
    /* OHCRJ003 lacks endpoint binding. Decoded records remain status-only. */
    bool legacy_endpoint_unknown;
    /* Decode-only marker: OHCRJ002 had no stack-child field. It may
     * continue as legacy UNKNOWN, but cannot be treated as a new unresolved
     * record or silently upgraded into custody. */
    bool legacy_stack_unknown;
    /* Persisted before exec and cleared before sending the one transport grant.
     * Old records and records after the grant remain conservatively fenced. */
    bool stack_transport_blocked;
} ohc_recovery_record;
bool ohc_recovery_record_encode(const ohc_recovery_record *,uint8_t[OHC_RECOVERY_RECORD_SIZE]);
bool ohc_recovery_record_decode(ohc_recovery_record *,const uint8_t[OHC_RECOVERY_RECORD_SIZE]);
/* Exact original binding/incarnation, contiguous sequence, monotonic child
 * knowledge/revocation. Only the absent baseline may restore without a spawn. */
bool ohc_recovery_record_follows(const ohc_recovery_record *,const ohc_recovery_record *);
typedef enum { OHC_R_STORAGE_ERROR, OHC_R_FRESH, OHC_R_OUTSTANDING,
    OHC_R_FINALIZED } ohc_recovery_open_result;
typedef struct {
    int directory,lock,file;
    bool writable,failed;
    ohc_recovery_record last;
} ohc_recovery_journal;
/* Borrow directory; duplicate/validate before use, hold exclusive flock until
 * close. Names are fixed, no path parser. Existing valid records are returned
 * read-only, including finalized status: never a new grant or recovery proof.
 * A partial/corrupt/oversized record retains the file and denies all effects. */
ohc_recovery_open_result ohc_recovery_journal_open(ohc_recovery_journal *,int directory,
    const ohc_native_binding *,const uint8_t guard_incarnation[16]);
/* Inspect existing durable history without creating storage or adopting an
 * authority. Busy, missing, untrusted and corrupt data all return STORAGE_ERROR
 * and clear out. FINALIZED is historical and never proves current idle. */
ohc_recovery_open_result ohc_recovery_journal_inspect(int directory,ohc_recovery_record *out);
/* Observe a validated snapshot while Guard holds its exclusive journal lock.
 * Directory and exact transaction pins come from sealed Observer custody.
 * A snapshot is transaction metadata, never proof of an effect or live idle. */
bool ohc_recovery_journal_read_bound(int directory,const ohc_native_binding *,
    const uint8_t guard_incarnation[16],ohc_recovery_record *out);
/* Deployment-wide Start serialization. The caller supplies its protected
 * recovery root from deployment policy and holds the returned lock until the
 * original Guard has exited. The lock does not authorize platform effects. */
int ohc_recovery_start_lock(int root);
/* Open or create the fixed private recovery root under the trusted database directory. */
int ohc_recovery_open_start_root(int database);
int ohc_recovery_open_pinned_slot(int database,uint64_t device,uint64_t inode);
/* Reserve a durable active directory while holding that lock, after a fresh
 * independent idle sample. Archive only a verified on-demand FINALIZED journal.
 * Empty, busy, corrupt or outstanding active directories keep Start fenced.
 * The returned directory belongs to the original Guard transaction. */
int ohc_recovery_start_reserve(int root,int lock);
/* Release only an empty reservation this process still holds exclusively.
 * The active inode must match exactly. If custody was offered, the caller must
 * first reap the original Guard. A Guard cannot change platform state without
 * creating the journal, and rmdir preserves every nonempty reservation. */
bool ohc_recovery_start_discard_empty(int root,int lock,int reservation);
/* Optional one-shot maintenance admission. Production supplies only the fixed
 * release verifier. The old journal lock stays held until Launcher cleanup. */
enum { OHC_START_MAINTENANCE_MAX = 196 };
typedef ohc_start_maintenance_status (*ohc_start_maintenance_verify)(const void *,const uint8_t *,size_t,
    const uint8_t *,size_t);
bool ohc_recovery_maintenance_stage(int root,int lock,const uint8_t *,size_t,
    ohc_start_maintenance_verify,const void *);
bool ohc_recovery_maintenance_migrate(int root,int lock,const uint8_t *,size_t,
    ohc_start_maintenance_verify,const void *old_policy,const void *current_policy);
int ohc_recovery_start_reserve_checked(int root,int lock,int *legacy_lock,
    ohc_start_maintenance_verify,const void *);
bool ohc_recovery_maintenance_begin_offer(int root,int lock,int reservation,int legacy_lock,
    ohc_start_maintenance_verify,const void *);
/* Pins are encoded by the signed maintenance-preservation envelope. */
typedef struct {
    uint64_t recovery_device,recovery_inode,session_device,session_inode;
    char session[29];
} ohc_empty_reservation_pins;
typedef bool (*ohc_preservation_authorize)(const void *,const uint8_t *,size_t);
typedef bool (*ohc_preservation_idle)(void);
bool ohc_recovery_maintenance_preserve_empty(int root,int lock,int stack,int stack_archive,
    const ohc_empty_reservation_pins *,ohc_start_maintenance_verify,ohc_preservation_authorize,
    const void *,ohc_preservation_idle);
/* One new Start, with separate records and private namespace. Both previous
 * journal locks are held from reservation until ingress teardown. */
typedef bool (*ohc_arm_retry_idle)(ohc_native_presence baseline);
bool ohc_recovery_arm_retry_stage(int root,int lock,const uint8_t *,size_t,
    ohc_start_maintenance_verify,const void *,ohc_arm_retry_idle);
bool ohc_recovery_arm_retry_selected(int root);
int ohc_recovery_arm_retry_reserve(int root,int lock,int locks[2],ohc_native_presence,
    ohc_start_maintenance_verify,const void *);
bool ohc_recovery_arm_retry_begin_offer(int root,int lock,int reservation,const int locks[2],
    ohc_native_presence,ohc_start_maintenance_verify,const void *);
void ohc_recovery_arm_retry_unlock(int locks[2]);
bool ohc_recovery_post_release_stage(int root,int lock,const uint8_t *,size_t,
    ohc_start_maintenance_verify,const void *,ohc_arm_retry_idle);
bool ohc_recovery_post_release_selected(int root);
int ohc_recovery_post_release_reserve(int root,int lock,int locks[3],ohc_native_presence,
    ohc_start_maintenance_verify,const void *);
bool ohc_recovery_post_release_begin_offer(int root,int lock,int reservation,const int locks[3],
    ohc_native_presence,ohc_start_maintenance_verify,const void *);
void ohc_recovery_post_release_unlock(int locks[3]);
bool ohc_recovery_maintenance_rollback(int root,int lock);
bool ohc_recovery_start_discard_checked(int root,int lock,int reservation,int legacy_lock);
bool ohc_recovery_journal_write(ohc_recovery_journal *,const ohc_recovery_record *);
void ohc_recovery_journal_close(ohc_recovery_journal *);
/* Native guard attaches its fresh locked journal before ARM. Every native
 * effect and original spawn is denied without that attachment. */
/* Only the on-demand Guard after its own persisted START intent and sealed
 * Owner-role import. This performs direct exec only, not service takeover or
 * a second journal transition. The caller must commit RUNNING or quiesce. */
bool ohc_native_fixed_start_on_demand_owner(ohc_native_authority *,const ohc_recovery_journal *);
/* Private Guard's sealed release provider must authenticate this direct exec
 * over its dedicated rendezvous and obtain the private daemon's receipt before
 * releasing it. Set definitely_unsent only when no release send was attempted.
 * Both journal and rendezvous are borrowed; PID alone is not proof. */
#define OHC_OWNER_EXEC_RELEASE_FD 6
typedef bool (*ohc_owner_exec_release)(ohc_native_authority *,const ohc_recovery_journal *,
    pid_t,int,int64_t,bool *definitely_unsent,void *);
bool ohc_native_fixed_start_on_demand_owner_released(ohc_native_authority *,const ohc_recovery_journal *,
    ohc_owner_exec_release,void *);
/* Cancel only this attached Guard's staged roles and directly owned original,
 * after its durable REVOKE intent. The caller completes the intent. */
bool ohc_native_fixed_revoke_on_demand_owner(ohc_native_authority *,const ohc_recovery_journal *);
bool ohc_native_fixed_attach_recovery(ohc_native_authority *,ohc_recovery_journal *);
bool ohc_native_fixed_checkpoint(ohc_native_authority *,const ohc_native_candidate *);
/* Failure cleanup keeps the journal/fence and never restores services. It
 * cancels/reaps ONLY the guard's own unreaped original, even if storage failed. */
bool ohc_native_fixed_quiesce(ohc_native_authority *);
#endif
