#ifndef OHC_SCAN_RECOVERY_PREPARATION_H
#define OHC_SCAN_RECOVERY_PREPARATION_H
#include "ScanRecoveryObserverChannel.h"

/* Standalone only. Borrow a fresh, exclusively reserved recovery directory
 * and a dedicated, verified Observer channel pinned by sealed custody. Run
 * with the Observer's preparation-only serve operation, never the Start
 * loop. The caller closes both sides on completion or failure (including
 * when no query was sent); a failed IPC may already have closed the channel.
 * The directory remains fenced once a record is created, even on failure.
 * Success means a durable NEW baseline was read back and independently
 * corroborated for this session; it is not ARM, readiness, or cleanup. */
bool ohc_recovery_prepare_current(int directory,const ohc_native_binding *,
    const uint8_t guard[16],ohc_observer_channel *);
#endif
