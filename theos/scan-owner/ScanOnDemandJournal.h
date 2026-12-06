#ifndef OHC_SCAN_ON_DEMAND_JOURNAL_H
#define OHC_SCAN_ON_DEMAND_JOURNAL_H
#include "ScanOnDemandFacts.h"
#include "ScanRecoveryJournal.h"

/* Pin only the fresh independent PREARM sample, before writing any intent.
 * The serialized Guard supplies the outstanding query, never the reply. */
bool ohc_on_demand_pin_baseline(ohc_recovery_journal *, const ohc_on_demand_facts *, uint64_t query);
/* Compare an independent final sample against the live Guard journal and its
 * direct child knowledge. A reopened journal is status only, even if valid. */
bool ohc_on_demand_verify_recovery(const ohc_recovery_journal *, const ohc_on_demand_facts *,
    uint64_t query, ohc_native_child direct_child, ohc_on_demand_checkpoint);
#endif
