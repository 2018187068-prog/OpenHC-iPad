#ifndef OHC_SCAN_TARGET_RECOVERY_FACTS_H
#define OHC_SCAN_TARGET_RECOVERY_FACTS_H
#include "ScanRecoveryObserverChannel.h"

#ifdef OHC_DEMO_LOCAL_OBSERVER
/* Internal Observer-to-Guard diagnostic codes; never raw command output. */
enum {
    OHC_DEMO_OBS_NONE, OHC_DEMO_OBS_BUDGET, OHC_DEMO_OBS_JOB_BEFORE,
    OHC_DEMO_OBS_JOB_CONFLICT, OHC_DEMO_OBS_PID_LIST_BEFORE,
    OHC_DEMO_OBS_PID_PATH, OHC_DEMO_OBS_PID_LIST_AFTER, OHC_DEMO_OBS_PID_CHURN,
    OHC_DEMO_OBS_PROCESS_CONFLICT, OHC_DEMO_OBS_INVENTORY_UNKNOWN,
    OHC_DEMO_OBS_DAEMON_PID_MISMATCH, OHC_DEMO_OBS_JOB_AFTER_UNKNOWN,
    OHC_DEMO_OBS_JOB_CHANGED, OHC_DEMO_OBS_TRANSPORT
};
typedef struct {
    uint32_t daemon_job, tool_job, le_job, apple_processes, private_processes;
    uint32_t le_running, job, reason;
    int32_t launch_status;
} ohc_demo_bluetooth_sample;
int ohc_target_demo_sample(ohc_demo_bluetooth_sample *, int64_t not_after);
#endif

/* Supplied locally by the authenticated transaction owner, NOT by the request
 * wire frame, launchctl, BTdaemon, an Owner ACK, or this collector. The caller
 * must keep the metadata valid for this one serialized serve call. */
typedef struct {
    ohc_observer_phase phase;
    ohc_native_child original;
    ohc_native_fence fence;
    int64_t cleanup_at;
} ohc_target_recovery_transaction;

/* Read-only Bluetooth baseline before an original binding exists. Call while
 * holding the deployment's exclusive start/recovery custody. A known result
 * describes the Apple jobs and matching live inventory only. The caller must
 * separately establish hotspot/network state and check durable recovery. */
ohc_native_presence ohc_target_bluetooth_baseline(int64_t not_after);
bool ohc_target_reservation_idle(int64_t not_after);
bool ohc_target_reservation_idle_with_baseline(int64_t not_after,ohc_native_presence expected);

/* Independent observer entry. An exclusive already-adopted and pinned channel
 * is required. Does not provision the channel, authorize an effect, or install
 * anything. Run only in the dedicated observer (sole reaper of its subprocess,
 * default SIGCHLD disposition, standard descriptors 0..2 open). Darwin
 * needs root, complete libproc/launchctl visibility, and peer audit-token
 * attribution to the exact independently observed live BTdaemon. A socket
 * activated by launchd (including the recorded ch.ringwald.BTstack Listeners
 * configuration) is intentionally not connected: OFF stays UNKNOWN. */
/* Private direct-spawn collector. Supplied only by the sealed observer link.
 * The verifier must authenticate the connected daemon's immutable code identity,
 * exact live incarnation and original Guard transaction, including the supplied
 * independently enumerated sole BTdaemon PID, before any GET_STATE request.
 * UID, a PID, pathname, or this structure alone conveys no authority.
 * The callback is bounded by not_after and is called again after state I/O.
 * Session descriptors and context are borrowed for one serialized serve call. */
typedef struct {
    int directory;
    const char *canonical_directory;
    const char *authenticated_program;
    uint64_t device,inode;
    bool (*verify_peer)(int fd,uint32_t independently_observed_pid,int64_t not_after,void *);
    void *context;
    /* Optional live check for the provisioner's exclusive namespace, not
     * for shared /tmp. The device Observer supplies it for every turn. */
    bool (*namespace_clean)(void *);
} ohc_target_private_stack;
bool ohc_target_recovery_serve_on_demand(ohc_observer_channel *,int64_t idle_limit,
    const ohc_target_recovery_transaction *,const ohc_target_private_stack *);

/* The sealed Observer supplies fresh transaction state for each authenticated
 * query. The callback reads independent local custody, with no wire phase or
 * reply fields as inputs. Context is borrowed for the serialized serve call. */
typedef bool (*ohc_target_recovery_transaction_source)(void *,int64_t not_after,
    ohc_target_recovery_transaction *);
bool ohc_target_recovery_serve_bound(ohc_observer_channel *,int64_t idle_limit,
    ohc_target_recovery_transaction_source,void *,const ohc_target_private_stack *);

/* Use the sealed Guard journal for transaction metadata on the verified
 * channel. The independent cleanup timestamp must already be available to
 * the Observer before a final query. Zero leaves final verification closed. */
bool ohc_target_recovery_serve_journal(ohc_observer_channel *,int64_t idle_limit,
    int recovery_directory,int64_t observed_cleanup_at,const ohc_target_private_stack *);

/* Serialized checkpoints for a provisioned Observer. Initialize to zero and
 * never share between channels. No caller-supplied cleanup time: FINAL needs
 * a prior, independently verified VERIFY_OFF checkpoint and a new sample.
 * Keep the original channel, directory and private stack pins unchanged for
 * this object's lifetime. After FINAL, keep the original peer alive through
 * the Guard acknowledging/reaping the transaction; do not reply again. */
typedef struct {
    const ohc_observer_channel *original_channel;
    uint64_t last_sequence, last_query;
    int64_t independently_clean_at;
    bool final_sent, failed, service_owned;
    bool armed, finalized, private_off_witnessed;
} ohc_target_journal_observer;
bool ohc_target_recovery_serve_next(ohc_target_journal_observer *,ohc_observer_channel *,
    int64_t idle_limit,int recovery_directory,const ohc_target_private_stack *);

/* Formal Observer service, after the signed launcher/Guard turn. The original
 * baseline comes from this Observer's earlier independent sample. A crash
 * repair restores fixed Apple jobs and retains an unresolved journal. */
bool ohc_target_recovery_service(ohc_observer_channel *,int recovery_directory,
    const ohc_target_private_stack *,ohc_native_presence original_apple,uint32_t guard_pid);

/* Standalone preparation witness, not the formal Start Observer loop.
 * Serve exactly two PREARM turns on a fresh verified channel, using the
 * sealed recovery directory and independently pinned exclusive namespace.
 * The second turn reads the prepared NEW baseline and collects fresh facts
 * again. Neither turn probes a controller or witnesses ARM/FINALIZE. */
bool ohc_target_recovery_serve_preparation(ohc_observer_channel *,int64_t idle_limit,
    int recovery_directory,const ohc_target_private_stack *);

/* Current device cut: single independent PREARM response, with private
 * endpoint, competition and OFF explicitly unknown. Cannot authorize ARM. */
bool ohc_target_recovery_serve_prearm_unprovisioned(ohc_observer_channel *,int64_t,int);

bool ohc_target_recovery_serve(ohc_observer_channel *, int64_t idle_limit,
    const ohc_target_recovery_transaction *);
#endif
