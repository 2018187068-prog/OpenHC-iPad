#ifndef OHC_SCAN_ON_DEMAND_JOURNAL_H
#define OHC_SCAN_ON_DEMAND_JOURNAL_H
#include "ScanOnDemandFacts.h"
#include "ScanRecoveryJournal.h"
#include "ScanPrivateStackSessionCreate.h"

/* Pin only the fresh independent PREARM sample, before writing any intent.
 * The serialized Guard supplies the outstanding query, never the reply. */
bool ohc_on_demand_apple_baseline_matches(const ohc_recovery_record *,const ohc_native_sample *);
bool ohc_on_demand_pin_baseline(ohc_recovery_journal *, const ohc_on_demand_facts *, uint64_t query);
/* Private BTdaemon custody is a second direct child. Pin its session directory
 * inode and SPAWN_INTENT before posix_spawn; mark RUNNING only after spawn and
 * EXITED only after this Guard's successful waitpid. */
bool ohc_on_demand_pin_stack_session(ohc_recovery_journal *,const ohc_private_stack_session *);
/* Pin a fresh independently authenticated listener before owner admission or
 * cancellation cleanup. A replacement listener never inherits this pin. */
bool ohc_on_demand_pin_stack_endpoint(ohc_recovery_journal *,const ohc_on_demand_facts *);
bool ohc_on_demand_pin_stack_session_blocked(ohc_recovery_journal *,const ohc_private_stack_session *);
bool ohc_on_demand_stack_grant_transport(ohc_recovery_journal *);
bool ohc_on_demand_stack_spawned(ohc_recovery_journal *);
bool ohc_on_demand_stack_reaped(ohc_recovery_journal *);
/* Compare an independent final sample against the live Guard journal and its
 * direct child knowledge. A reopened journal is status only, even if valid. */
bool ohc_on_demand_verify_recovery(const ohc_recovery_journal *, const ohc_on_demand_facts *,
    uint64_t query, ohc_native_child direct_child, ohc_on_demand_checkpoint);
#endif
