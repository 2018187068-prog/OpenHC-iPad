#include "ScanOnDemandFacts.h"

bool ohc_on_demand_facts_match(const ohc_on_demand_facts *facts,
    const ohc_native_binding *binding, const uint8_t guard[16], uint64_t query,
    ohc_on_demand_checkpoint checkpoint) {
    if (!facts || !ohc_native_sample_matches(&facts->sample, binding, guard, query) ||
        facts->competing_session != OHC_N_ABSENT ||
        facts->sample.recovery_helpers != OHC_N_ABSENT) return false;
    if((facts->endpoint==OHC_OD_ENDPOINT_OWNED && (!facts->session_inode || !facts->endpoint_inode)) ||
       (facts->endpoint==OHC_OD_ENDPOINT_ABSENT &&
        (facts->session_device || facts->session_inode || facts->endpoint_inode)))return false;

    const ohc_native_sample *sample = &facts->sample;
    const bool stack_absent = sample->stack_job == OHC_N_ABSENT &&
        sample->stack_process == OHC_N_ABSENT && facts->endpoint == OHC_OD_ENDPOINT_ABSENT &&
        sample->off == OHC_N_OFF_UNKNOWN;
    const bool apple_present = sample->apple_jobs == OHC_N_PRESENT &&
        sample->apple_processes == OHC_N_PRESENT && sample->apple_btserver_le_job == OHC_N_PRESENT;
    const bool apple_absent = sample->apple_jobs == OHC_N_ABSENT &&
        sample->apple_processes == OHC_N_ABSENT && sample->apple_btserver_le_job == OHC_N_ABSENT;

    switch (checkpoint) {
        case OHC_OD_BEFORE_ARM:
        case OHC_OD_BEFORE_RELEASE_APPLE:
            return sample->fence == (checkpoint == OHC_OD_BEFORE_ARM ?
                OHC_N_FENCE_PREARM : OHC_N_FENCE_ARMED) && sample->original == OHC_N_NOT_STARTED &&
                apple_present && stack_absent;
        case OHC_OD_BEFORE_LOAD:
            return sample->fence == OHC_N_FENCE_ARMED && sample->original == OHC_N_NOT_STARTED &&
                apple_absent && stack_absent;
        case OHC_OD_BEFORE_OWNER:
            return sample->fence == OHC_N_FENCE_ARMED && sample->original == OHC_N_NOT_STARTED &&
                apple_absent && sample->stack_job == OHC_N_PRESENT && sample->stack_process == OHC_N_PRESENT &&
                facts->endpoint == OHC_OD_ENDPOINT_OWNED && sample->off == OHC_N_OFF_OBSERVED;
        case OHC_OD_BEFORE_FINALIZE:
        case OHC_OD_AFTER_FINALIZE: {
            const bool unspawned = sample->original == OHC_N_NOT_STARTED &&
                facts->child_proof == OHC_OD_CHILD_PROOF_NOT_SPAWNED;
            const bool reaped = sample->original == OHC_N_CHILD_EXITED &&
                facts->child_proof == OHC_OD_CHILD_PROOF_DIRECTLY_REAPED;
            return sample->fence == (checkpoint == OHC_OD_BEFORE_FINALIZE ?
                OHC_N_FENCE_ARMED : OHC_N_FENCE_FINALIZED) && (unspawned || reaped) &&
                apple_present && stack_absent;
        }
    }
    return false;
}
