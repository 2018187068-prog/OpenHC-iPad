#ifndef OHC_SCAN_TARGET_RECOVERY_FACTS_H
#define OHC_SCAN_TARGET_RECOVERY_FACTS_H
#include "ScanRecoveryObserverChannel.h"

/* Supplied locally by the authenticated transaction owner, NOT by the request
 * wire frame, launchctl, BTdaemon, an Owner ACK, or this collector. The caller
 * must keep the metadata valid for this one serialized serve call. */
typedef struct {
    ohc_observer_phase phase;
    ohc_native_child original;
    ohc_native_fence fence;
    int64_t cleanup_at;
} ohc_target_recovery_transaction;

/* Independent observer entry. An exclusive already-adopted and pinned channel
 * is required. Does not provision the channel, authorize an effect, or install
 * anything. Run only in the dedicated observer (sole reaper of its subprocess,
 * default SIGCHLD disposition, standard descriptors 0..2 open). Darwin
 * needs root, complete libproc/launchctl visibility, and peer audit-token
 * attribution to the exact independently observed live BTdaemon. A socket
 * activated by launchd (including the recorded ch.ringwald.BTstack Listeners
 * configuration) is intentionally not connected: OFF stays UNKNOWN. */
bool ohc_target_recovery_serve(ohc_observer_channel *, int64_t idle_limit,
    const ohc_target_recovery_transaction *);
#endif
