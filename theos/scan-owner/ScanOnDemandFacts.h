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

typedef struct {
    ohc_native_sample sample;
    /* OWNED requires the reserved job, executable, live daemon incarnation
     * and endpoint peer to match this Guard transaction. */
    ohc_on_demand_endpoint endpoint;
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

bool ohc_on_demand_facts_match(const ohc_on_demand_facts *,
    const ohc_native_binding *, const uint8_t guard[16], uint64_t query,
    ohc_on_demand_checkpoint);

#endif
