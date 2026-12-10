#ifndef OHC_DEMO_HOTSPOT_RECOVERY_H
#define OHC_DEMO_HOTSPOT_RECOVERY_H
#include "../scan-owner/ScanHotspotLifecycle.h"

/* The integer values are persisted in the Demo Guard's pending v2 record. */
typedef enum {
    DEMO_HOTSPOT_NONE, DEMO_HOTSPOT_ARMED, DEMO_HOTSPOT_OFF_ATTEMPTED
} demo_hotspot_intent;

#define DEMO_HOTSPOT_QUIET_MS 1000

typedef struct {
    ohc_hotspot_platform platform;
    /* Succeeds only after durable atomic commit; returns an errno otherwise. */
    int (*record)(void *,demo_hotspot_intent);
    void (*pause)(void *,int64_t deadline);
    void *context;
} demo_hotspot_recovery;

/* Guard calls only for the current authenticated Owner's private ARM request.
 * A successful baseline and durable record assign recovery responsibility. */
int demo_hotspot_arm(demo_hotspot_intent,int64_t deadline,const demo_hotspot_recovery *);
/* After Owner exit or with both exclusion locks on --recover. At most one
 * OFF per attempt, based on live facts and the record of our OFF baseline. */
int demo_hotspot_recover(demo_hotspot_intent,uint64_t generation,int64_t deadline,
    const demo_hotspot_recovery *);
#endif
