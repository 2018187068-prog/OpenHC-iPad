#ifndef OHC_SCAN_RECOVERY_JOURNAL_H
#define OHC_SCAN_RECOVERY_JOURNAL_H
#include "ScanNativeRecoveryCandidate.h"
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
 * releasing it. Both journal and rendezvous are borrowed; PID alone is not proof. */
#define OHC_OWNER_EXEC_RELEASE_FD 6
typedef bool (*ohc_owner_exec_release)(ohc_native_authority *,const ohc_recovery_journal *,
    pid_t,int,int64_t,void *);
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
