#ifndef OHC_SCAN_NATIVE_RECOVERY_CANDIDATE_H
#define OHC_SCAN_NATIVE_RECOVERY_CANDIDATE_H
#include "ScanLaunchCandidate.h"
#include "ScanVideoChannel.h"
/* Uninstalled, separate-link candidate. Neither a client record nor fd/PID/UID/
 * path/verified flag constructs an authority. The deployment issuer is NULL.
 * The future issuer must pin the original launch transaction and independent
 * guard incarnation; LOCAL_PEERTOKEN alone is explicitly insufficient. */
typedef struct ohc_native_authority ohc_native_authority;
typedef struct { ohc_launch_binding launch; ohc_video_binding video; } ohc_native_binding;
bool ohc_native_bindings_equal(const ohc_native_binding *,const ohc_native_binding *);
typedef enum { OHC_N_UNKNOWN, OHC_N_ABSENT, OHC_N_PRESENT } ohc_native_presence;
typedef enum { OHC_N_CHILD_UNKNOWN, OHC_N_NOT_STARTED, OHC_N_CHILD_RUNNING,
    OHC_N_CHILD_EXITED } ohc_native_child;
typedef enum { OHC_N_FENCE_UNKNOWN, OHC_N_FENCE_ARMED, OHC_N_FENCE_FINALIZED,
    OHC_N_FENCE_PREARM } ohc_native_fence;
typedef enum { OHC_N_OFF_UNKNOWN, OHC_N_OFF_OBSERVED } ohc_native_off;
typedef struct {
    ohc_native_binding binding; uint64_t query;
    uint8_t guard_incarnation[16];
    ohc_native_child original; ohc_native_fence fence;
    /* Release checks the two fixed Apple jobs and relevant processes; restored
     * Apple service additionally requires its exact BTServer.le registration.
     * Populate separately from the same live sample, never infer from load. */
    ohc_native_presence apple_jobs, apple_processes, apple_btserver_le_job;
    ohc_native_presence stack_job, stack_process;
    /* ABSENT only after observing both CarDisplaySim and carplay_bt absent.
     * Reaping the original owner child does not establish this fact. */
    ohc_native_presence recovery_helpers;
    ohc_native_off off;
} ohc_native_sample;
bool ohc_native_sample_matches(const ohc_native_sample *,const ohc_native_binding *,
    const uint8_t guard_incarnation[16],uint64_t query);
typedef enum { OHC_N_ARM, OHC_N_UNLOAD_DAEMON, OHC_N_UNLOAD_TOOL,
    OHC_N_UNLOAD_STACK, OHC_N_LOAD_STACK, OHC_N_START_ORIGINAL,
    OHC_N_REVOKE, OHC_N_LOAD_TOOL, OHC_N_LOAD_DAEMON, OHC_N_FINALIZE,
    OHC_N_EFFECT_COUNT } ohc_native_effect;
typedef enum { OHC_N_NEW, OHC_N_RELEASE_APPLE, OHC_N_RELEASE_STACK,
    OHC_N_START, OHC_N_ACTIVE, OHC_N_WAIT_EXIT, OHC_N_RESTORE_STACK_ABSENT,
    OHC_N_RESTORE_APPLE, OHC_N_VERIFY_BASELINE, OHC_N_VERIFY_OFF,
    OHC_N_VERIFY_FINAL, OHC_N_RESTORED, OHC_N_UNRESOLVED } ohc_native_state;
/* Serial Guard-local evidence source: this is not an issuer or effect hook. */
typedef enum { OHC_N_SAMPLE_PREARM, OHC_N_SAMPLE_RUNNING, OHC_N_SAMPLE_FINAL } ohc_native_sample_phase;
typedef bool (*ohc_native_sample_source)(void *,uint64_t,ohc_native_sample_phase,ohc_native_sample *);
typedef struct {
    ohc_native_authority *authority; ohc_native_binding binding;
    uint8_t guard_incarnation[16];
    ohc_native_state state; uint64_t query; int64_t last_now;
    bool revoked;
    ohc_native_sample_source sample; void *sample_context;
} ohc_native_candidate;
/* Binding and incarnation come from the fresh attached original journal, not
 * a sample. The guard supplies its own monotonic clock; never a client time. */
bool ohc_native_begin(ohc_native_candidate *,ohc_native_authority *,const ohc_native_binding *,
    const uint8_t guard_incarnation[16],int64_t (*monotonic_now)(void));
/* The live fixed Guard exclusively uses this entry; no authority-sample fallback. */
bool ohc_native_begin_observed(ohc_native_candidate *,ohc_native_authority *,const ohc_native_binding *,
    const uint8_t guard_incarnation[16],int64_t (*monotonic_now)(void),ohc_native_sample_source,void *);
bool ohc_native_tick(ohc_native_candidate *,int64_t now);
bool ohc_native_stop(ohc_native_candidate *,uint64_t generation);
/* Only releases a typed SAME actor recovery result after all distinct gates.
 * Intended for existing ohc_launch_recovery_complete, never a UI boolean. */
bool ohc_native_recovery_observation(ohc_native_candidate *,uint64_t query,int64_t now,ohc_launch_observation *);
/* Sealed linked issuer/observer. No callback table, env grant or input parser.
 * A production implementation is intentionally NOT supplied. Tests link a
 * different inert implementation in an executable with no platform effects. */
ohc_native_authority *ohc_native_authority_acquire(void);
bool ohc_native_authority_binding(ohc_native_authority *,ohc_native_binding *);
/* Each successful sample is fresh evidence for this query on this actor's
 * channel. PREARM is permitted only for the live guard's fresh journal before
 * ARM, never from saved state. The pre-ARM observer must bound its own work by
 * the pinned original deadline. Launcher READY may report ARMED only after
 * the live guard persists successful ARM and its next checkpoint. OFF requires
 * live daemon provenance, not an unauthenticated socket or the journal. */
bool ohc_native_authority_sample(ohc_native_authority *,uint64_t,ohc_native_sample *);
/* The issuer must recheck the pinned binding and its own monotonic deadline
 * at the work state transition itself (including ARM); an earlier caller-side
 * clock check is not authorization. Preserve the separate recovery contract. */
bool ohc_native_authority_effect(ohc_native_authority *,ohc_native_effect);
/* Native fixed backend: no command/path/uid/pid parameter can cross this API.
 * Not a trust check: every effect still needs the unavailable sealed issuer. */
const char *const *ohc_native_fixed_argv(ohc_native_effect);
bool ohc_native_fixed_apply(ohc_native_authority *,ohc_native_effect);
bool ohc_native_fixed_launch_guard(ohc_native_authority *);
ohc_native_child ohc_native_fixed_original_state(ohc_native_authority *);
/* One-time owner-only pair from the issuer's pinned role provisioner.
 * OWNER_CONTROL maps to fixed child fd3; OWNER_MEDIA maps to fd4. The issuer
 * validates the same authority/binding/deadline and leaves every non-NULL
 * output -1 on failure; both outputs must be distinct and non-NULL. Success
 * transfers ownership to the caller, which closes both source descriptors
 * after spawn setup on every outcome.
 * Foreground and lease roles are not transferred by this owner launch API. */
bool ohc_native_authority_owner_descriptors(ohc_native_authority *,int64_t now,
    int *owner_control,int *owner_media);
/* Exactly-once role transfer from the SAME provisioner. Owner lease maps to
 * fd5; independent guard retains the opposite role. No inherited fd is trust. */
int ohc_native_authority_lease_descriptor(ohc_native_authority *,bool owner,int64_t now);
/* Borrowed recovery directory and expected guard incarnation, pinned by the
 * same sealed transaction before guard spawn; guard reads the same pin for
 * its initial journal record. Not derived from a sample or a client claim.
 * Deployment provider refuses unconditionally. */
bool ohc_native_authority_recovery(ohc_native_authority *,int *directory,uint8_t incarnation[16]);
/* At the original owner's FE35 start boundary, the sealed issuer chooses the
 * already-running/OFF or private-daemon branch from the same durable Guard
 * transaction and returns one connected stream whose kernel peer, endpoint
 * incarnation and OWNER role are authenticated for this binding/deadline.
 * No pathname, PID, UID, GET_STATE reply or client claim is accepted as proof.
 * The caller owns the returned FD. Failure writes -1 and must not fall back. */
bool ohc_native_authority_owner_btstack_descriptor(ohc_native_authority *,
    const ohc_native_binding *,int64_t now,int *authenticated_descriptor);
#endif
