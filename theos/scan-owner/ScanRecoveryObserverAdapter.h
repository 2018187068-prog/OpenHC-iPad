#ifndef OHC_SCAN_RECOVERY_OBSERVER_ADAPTER_H
#define OHC_SCAN_RECOVERY_OBSERVER_ADAPTER_H
#include "ScanOnDemandFacts.h"

/* Internal Guard adapter, not a wire record. The linked observer must be a
 * separately authenticated live collector, pinned to the original Guard
 * incarnation BEFORE querying. Never construct this source from Owner/UI,
 * process-local state, a journal or a successful command's exit status. */
#define OHC_OBSERVER_WINDOW_MS 1000

typedef enum { OHC_OBSERVE_PREARM, OHC_OBSERVE_RUNNING, OHC_OBSERVE_FINAL } ohc_observer_phase;
typedef struct {
    ohc_native_sample sample;
    int64_t sampled_at;
    /* Authenticated live Guard cleanup milestone, not the Owner's ACK.
     * Required for FINAL and must precede this query. */
    int64_t cleanup_at;
    /* Only the separately provisioned OHCO04 on-demand wire carries these facts.
     * Guard-local child proof never crosses this transport. */
    ohc_on_demand_endpoint endpoint;
    uint64_t session_device,session_inode,endpoint_inode;
    ohc_native_presence competing_session;
    /* Exact individual launchd registrations. A missing/ambiguous lookup is UNKNOWN. */
    ohc_native_presence apple_daemon_job, apple_tool_job;
} ohc_observer_reply;
typedef struct {
    void *context;
    /* Pin to the trusted, already authenticated independent channel. Must not
     * infer the expected Guard identity from what the caller wants to see. */
    bool (*matches)(void *, const ohc_native_binding *, const uint8_t guard[16]);
    /* Bounded on the collector side too. Only fresh collection AFTER receiving
     * this query in the same monotonic clock domain can answer it. Query and
     * timestamps must travel with the authenticated reply, not be rewritten. */
    bool (*collect)(void *, uint64_t query, ohc_observer_phase, int64_t not_after,
        ohc_observer_reply *);
} ohc_recovery_source;
typedef int64_t (*ohc_adapter_clock)(void *);

typedef struct {
    ohc_recovery_source source;
    ohc_native_binding binding;
    uint8_t guard[16];
    ohc_adapter_clock clock;
    void *clock_context;
    int64_t last_now, baseline_at, cleanup_at;
    uint64_t last_query;
    bool initialized, failed, collecting, has_baseline, recovering;
} ohc_recovery_observer;

/* Zero-init and do not copy or reinitialize. Serialize on the Guard executor;
 * export no pointer to this state over IPC. If foreground delivery uses this
 * in-process seam it must serialize access too, never perform collect on main. */
bool ohc_recovery_observer_init(ohc_recovery_observer *, const ohc_recovery_source *,
    const ohc_native_binding *, const uint8_t guard[16], ohc_adapter_clock, void *clock_context);
/* Adapt into the existing ohc_native_authority_sample query points. The native
 * Guard still owns all effect, original-child wait, and finalize decisions. */
bool ohc_recovery_observer_sample(ohc_recovery_observer *, uint64_t query,
    ohc_observer_phase, ohc_native_sample *);
/* Fresh RUNNING observation for a future Guard-to-launcher handoff. Bounds
 * collection by the original Start deadline and PREARM freshness window;
 * does not authorize delivery, recovery, or FE35 readiness. The caller must
 * separately establish persisted ACTIVE and the direct child's wait relation. */
bool ohc_recovery_observer_sample_foreground(ohc_recovery_observer *, uint64_t query,
    ohc_native_sample *);
bool ohc_recovery_observer_admits(const ohc_recovery_observer *, const ohc_native_binding *,
    const uint8_t guard[16], int64_t now);
/* Fixed link until a genuine independent target observer exists. */
const ohc_recovery_source *ohc_recovery_production_source(void);
#endif
