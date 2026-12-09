#ifndef OHC_DEMO_LOCAL_LIFECYCLE_H
#define OHC_DEMO_LOCAL_LIFECYCLE_H

#include <stdbool.h>

typedef enum {
    OHC_DEMO_IDLE, OHC_DEMO_WAITING_FOR_SCAN, OHC_DEMO_RECOVERY_REQUIRED
} ohc_demo_phase;

typedef enum {
    OHC_DEMO_OK, OHC_DEMO_BUSY, OHC_DEMO_BASELINE_UNCONFIRMED,
    OHC_DEMO_RECORD_FAILED, OHC_DEMO_BLUETOOTH_HANDOFF_FAILED,
    OHC_DEMO_RECEIVER_FAILED, OHC_DEMO_RESTORE_FAILED
} ohc_demo_result;

/* Call from one serialized local supervisor. The backend owns the exclusive
 * OS lease, durable current-session record and actual Bluetooth observations. */
typedef struct {
    void *context;
    bool (*take_exclusive)(void *);
    void (*release_exclusive)(void *);
    /* Confirm independent Apple baseline AND no unresolved deployment record. */
    bool (*ready)(void *);
    /* Durably mark recovery pending before touching system Bluetooth.
     * On failure it may leave a record; ready() must not ignore it. */
    bool (*record_intent)(void *);
    bool (*handoff_bluetooth)(void *);
    bool (*start_receiver)(void *);
    /* Idempotent; stop children and restore Apple even after partial handoff.
     * True requires independent confirmation and durable session completion. */
    bool (*restore)(void *);
} ohc_demo_backend;

typedef struct { ohc_demo_phase phase; bool owns_lease; } ohc_demo_lifecycle;

ohc_demo_result ohc_demo_start(ohc_demo_lifecycle *, const ohc_demo_backend *);
ohc_demo_result ohc_demo_stop(ohc_demo_lifecycle *, const ohc_demo_backend *);

#endif
