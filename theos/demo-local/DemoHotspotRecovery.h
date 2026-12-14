#ifndef OHC_DEMO_HOTSPOT_RECOVERY_H
#define OHC_DEMO_HOTSPOT_RECOVERY_H
#include "../scan-owner/ScanHotspotLifecycle.h"

/* The integer values are persisted in the Demo Guard's pending v3 record. */
typedef enum {
    DEMO_HOTSPOT_NONE, DEMO_HOTSPOT_PREPARED, DEMO_HOTSPOT_ARMED,
    DEMO_HOTSPOT_OFF_ATTEMPTED, DEMO_HOTSPOT_ON_ABORTED
} demo_hotspot_intent;

#define DEMO_HOTSPOT_ON_INTENT_BYTE 0x49
#define DEMO_HOTSPOT_RESULT_BYTE 0x52

#define DEMO_HOTSPOT_QUIET_MS 1000

typedef struct {
    ohc_hotspot_platform platform;
    /* Succeeds only after durable atomic commit; returns an errno otherwise. */
    int (*record)(void *,demo_hotspot_intent);
    void (*pause)(void *,int64_t deadline);
    void *context;
} demo_hotspot_recovery;

/* Guard calls after the Start journal and before Bluetooth handoff.
 * OFF/down is durably PREPARED; Observer must obtain durable ON intent before ON. */
int demo_hotspot_arm(demo_hotspot_intent,int64_t deadline,const demo_hotspot_recovery *,bool *borrowed);

/* Authenticated Owner adopts the prepared lifecycle without another ON.
 * Borrowed resources still require independent live readiness confirmation. */
static inline bool demo_hotspot_adopt(ohc_hotspot_lifecycle *life,int64_t generation,int64_t deadline,
    const ohc_hotspot_platform *platform) {
    if(generation<=0)return false;
    *life=(ohc_hotspot_lifecycle){.generation=generation,.deadline=deadline,.phase=OHC_HOTSPOT_READY};
    return ohc_hotspot_ready(life,platform);
}

/* After Owner exit or with both exclusion locks on --recover. At most one
 * OFF per attempt, based on live facts and the record of our OFF baseline. */
int demo_hotspot_recover(demo_hotspot_intent,uint64_t generation,int64_t deadline,
    const demo_hotspot_recovery *);
#endif
