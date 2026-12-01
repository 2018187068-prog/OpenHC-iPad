#ifndef OHC_SCAN_LAUNCH_CANDIDATE_H
#define OHC_SCAN_LAUNCH_CANDIDATE_H
#include "ScanLeaseProtocol.h"
#include <stddef.h>
/* Uninstalled candidate coordinator. The endpoint supplies only a connected
 * descriptor, never these records. A platform backend must bind all fields to
 * a freshly sampled kernel peer and its own fixed-code launch transaction.
 * There is no production backend yet; the linked deployment backend denies.
 * No test macro or runtime switch can change the deployment backend. */
typedef struct {
    uint8_t instance[16];
    uint32_t caller_token[8], guard_token[8];
    uint64_t generation, policy_epoch, connection;
    int64_t deadline;
} ohc_launch_binding;
static inline bool ohc_guard_incarnation_valid(const uint8_t incarnation[16]) {
    if(!incarnation)return false;
    for(size_t i=0;i<16;i++)if(incarnation[i])return true;
    return false;
}
typedef struct ohc_launch_actor ohc_launch_actor;
typedef enum { OHC_LAUNCH_UNKNOWN, OHC_LAUNCH_ACTIVE,
    OHC_LAUNCH_FENCED, OHC_LAUNCH_RESTORED } ohc_launch_status;
/* Backend returns facts from the independent recovery actor, not worker/UI
 * claims. No raw address, identity, PIN, key or payload belongs in this record.
 * OFF verification and fence finalization are distinct from shell RESTORED. */
typedef struct {
    ohc_launch_binding binding;
    uint8_t guard_incarnation[16];
    uint64_t query;
    bool actor_live, original_execution_exited, apple_jobs_restored;
    bool baseline_registered, btstack_off_observed, guard_finalized;
} ohc_launch_observation;
typedef struct {
    ohc_launch_actor *actor;
    ohc_launch_binding binding;
    uint8_t guard_incarnation[16];
    uint64_t query;
    int64_t last_now;
    ohc_launch_status status;
    bool stop_requested;
} ohc_launch_candidate;
void ohc_launch_init(ohc_launch_candidate *);
/* Descriptor is borrowed; backend duplicates only after validating. Successful
 * binding does not open ScanOwner's production admission; that remains denied.
 * Guard must be independent and armed before any fixed takeover/worker effect. */
bool ohc_launch_begin(ohc_launch_candidate *,int connected_fd,int64_t now);
void ohc_launch_stop(ohc_launch_candidate *);
/* Explicit owner-bound recovery controls. These wrappers never accept a UI
 * boolean: generation and immutable launch binding are checked against the
 * same independent actor before a result is returned. */
bool ohc_launch_revoke(ohc_launch_candidate *,uint64_t generation);
bool ohc_launch_query(ohc_launch_candidate *,int64_t now,ohc_launch_observation *out);
bool ohc_launch_recovery_complete(ohc_launch_candidate *,int64_t now);
/* Fresh query over the SAME trusted actor transport; query binds the reply.
 * Missing/EOF/wrong-incarnation/worker ACK/local WITHDRAWN never releases fence.
 * Restart requires platform_open's authoritative outstanding-owner lookup,
 * never a fresh local IDLE guess. */
bool ohc_launch_refresh(ohc_launch_candidate *,int64_t now);
bool ohc_launch_resume(ohc_launch_candidate *,int connected_fd,int64_t now);
void ohc_launch_dispose(ohc_launch_candidate *);
/* Private linked backend interface, not RPC or a caller-supplied vtable. Fixed
 * deployment implementation below is unavailable. Test executable links its
 * own inert actor implementation, not a switch compiled into production. */
/* Outputs are pinned by verified attachment to the original transaction,
 * independently of query replies. Historical journal status is not an actor. */
ohc_launch_actor *ohc_launch_platform_open(int fd,bool resume,ohc_launch_binding *,uint8_t guard_incarnation[16]);
bool ohc_launch_platform_arm(ohc_launch_actor *,const ohc_launch_binding *);
bool ohc_launch_platform_start_original(ohc_launch_actor *,const ohc_launch_binding *);
void ohc_launch_platform_stop(ohc_launch_actor *,const ohc_launch_binding *);
bool ohc_launch_platform_query(ohc_launch_actor *,uint64_t,ohc_launch_observation *);
void ohc_launch_platform_close(ohc_launch_actor *);
#endif
