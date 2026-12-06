#include "ScanOnDemandJournal.h"

bool ohc_on_demand_pin_baseline(ohc_recovery_journal *journal, const ohc_on_demand_facts *facts,
    uint64_t query) {
    if (!journal || !journal->writable || journal->failed || journal->last.sequence != 1 ||
        !ohc_on_demand_facts_match(facts, &journal->last.binding, journal->last.guard_incarnation,
            query, OHC_OD_BEFORE_ARM)) return false;
    ohc_recovery_record next = journal->last;
    next.sequence++;
    next.absent_baseline_query = query;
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
        facts->sample.original != direct_child) return false;
    ohc_on_demand_facts evidence = *facts;
    /* Ignore observer claims about Guard-local child custody. */
    evidence.child_proof = OHC_OD_CHILD_PROOF_UNKNOWN;
    if (r->child == OHC_R_NOT_STARTED && direct_child == OHC_N_NOT_STARTED)
        evidence.child_proof = OHC_OD_CHILD_PROOF_NOT_SPAWNED;
    if (r->child == OHC_R_EXITED && direct_child == OHC_N_CHILD_EXITED)
        evidence.child_proof = OHC_OD_CHILD_PROOF_DIRECTLY_REAPED;
    return ohc_on_demand_facts_match(&evidence, &r->binding, r->guard_incarnation, query, checkpoint);
}
