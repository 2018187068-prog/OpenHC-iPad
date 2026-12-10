#ifndef OHC_DEMO_HOTSPOT_RECOVERY_H
#define OHC_DEMO_HOTSPOT_RECOVERY_H
#include "../scan-owner/ScanHotspotLifecycle.h"

/* The integer values are persisted in the Demo Guard's pending v2 record. */
typedef enum {
    DEMO_HOTSPOT_NONE, DEMO_HOTSPOT_ARMED, DEMO_HOTSPOT_OFF_ATTEMPTED
} demo_hotspot_intent;

typedef struct {
    ohc_hotspot_platform platform;
    /* Succeeds only after durable atomic commit; returns an errno otherwise. */
    int (*record)(void *,demo_hotspot_intent);
    void (*pause)(void *,int64_t deadline);
    void *context;
} demo_hotspot_recovery;

/* Shipping fence: MIS proves neither AP ownership nor drain of delayed ON. */
bool demo_hotspot_effect_custody(void);

/* Caller authenticates the original private Owner and checks generation.
 * effect_custody requires device evidence of ownership and a way to exclude
 * late effects on recovery, not simply the OFF sample. */
int demo_hotspot_arm(demo_hotspot_intent,int64_t deadline,bool effect_custody,const demo_hotspot_recovery *);
/* Called after Owner exits, even in a new Guard. Never repeat a possibly
 * delivered OFF. Without effect custody neither intent can clear pending;
 * OFF_ATTEMPTED may still observe, but cannot issue OFF. */
int demo_hotspot_recover(demo_hotspot_intent,uint64_t generation,int64_t deadline,bool effect_custody,
    const demo_hotspot_recovery *);
#endif
