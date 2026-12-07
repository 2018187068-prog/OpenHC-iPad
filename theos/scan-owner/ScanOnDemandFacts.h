#ifndef OHC_SCAN_ON_DEMAND_FACTS_H
#define OHC_SCAN_ON_DEMAND_FACTS_H

#include "ScanNativeRecoveryCandidate.h"

/* Offline candidate policy. These facts must come from an independent,
 * transaction-bound observer. No observed enum value conveys authority. */
typedef enum {
    OHC_OD_ENDPOINT_UNKNOWN,
    OHC_OD_ENDPOINT_ABSENT,
    OHC_OD_ENDPOINT_OWNED
} ohc_on_demand_endpoint;

typedef enum {
    OHC_OD_CHILD_PROOF_UNKNOWN,
    OHC_OD_CHILD_PROOF_NOT_SPAWNED,
    OHC_OD_CHILD_PROOF_DIRECTLY_REAPED
} ohc_on_demand_child_proof;

typedef struct {
    ohc_native_sample sample;
    /* The shared launchd stack_job remains ABSENT for this direct-spawn
     * candidate. OWNED requires the private executable, live daemon incarnation
     * and endpoint peer to match this Guard transaction. */
    ohc_on_demand_endpoint endpoint;
    /* For OWNED, identity captured by the independent observer after peer
     * authentication; absent/unknown must not claim a pinned inode. */
    uint64_t session_device,session_inode,endpoint_inode;
    /* Durable journal says spawn never started, or this Guard directly reaped it. */
    ohc_on_demand_child_proof child_proof;
    /* Independent inventory covers competing jobs, processes and clients. */
    ohc_native_presence competing_session;
} ohc_on_demand_facts;

typedef enum {
    OHC_OD_BEFORE_ARM,
    OHC_OD_BEFORE_RELEASE_APPLE,
    OHC_OD_BEFORE_LOAD,
    OHC_OD_BEFORE_OWNER,
    OHC_OD_BEFORE_FINALIZE,
    OHC_OD_AFTER_FINALIZE
} ohc_on_demand_checkpoint;

/* Only coherent, complete inventory can establish Apple service presence. */
ohc_native_presence ohc_on_demand_apple_services(const ohc_native_sample *);
bool ohc_on_demand_facts_match(const ohc_on_demand_facts *,
    const ohc_native_binding *, const uint8_t guard[16], uint64_t query,
    ohc_on_demand_checkpoint);

#endif
