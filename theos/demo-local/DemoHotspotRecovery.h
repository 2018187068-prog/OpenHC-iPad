#ifndef OHC_DEMO_HOTSPOT_RECOVERY_H
#define OHC_DEMO_HOTSPOT_RECOVERY_H
#include "DemoLocal.h"
#include "../scan-owner/ScanHotspotRadio.h"
#include "../scan-owner/ScanHotspotLifecycle.h"

/* Persisted intent values shared by regular and hotspot-test recovery. */
typedef enum {
    DEMO_HOTSPOT_NONE, DEMO_HOTSPOT_PREPARED, DEMO_HOTSPOT_ARMED,
    DEMO_HOTSPOT_OFF_ATTEMPTED, DEMO_HOTSPOT_ON_ABORTED
} demo_hotspot_intent;

#define DEMO_HOTSPOT_ON_INTENT_BYTE 0x49
#define DEMO_HOTSPOT_RESULT_BYTE 0x52

#define DEMO_HOTSPOT_QUIET_MS 1000

#define DEMO_TEST_RADIO_STAGE_UNSAMPLED UINT8_MAX
typedef struct {
    uint8_t state, bridge, radio_stage;
} demo_hotspot_test_status;

static inline bool demo_hotspot_test_status_valid(demo_hotspot_test_status status) {
    return status.state<=OHC_HOTSPOT_ON && status.bridge<=DEMO_TEST_BRIDGE_READY &&
        (status.radio_stage==DEMO_TEST_RADIO_STAGE_UNSAMPLED || status.radio_stage<=OHC_HOTSPOT_RADIO_CLOSE_FAILED);
}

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

/* Adopting a successful ON request does not imply readiness. Borrowed
 * resources still require immediate, independent live confirmation. */
static inline bool demo_hotspot_adopt(ohc_hotspot_lifecycle *life,int64_t generation,int64_t deadline,
    const ohc_hotspot_platform *platform,bool borrowed) {
    if(!life || generation<=0 || !platform || !platform->now || !platform->sample || !platform->request)return false;
    const int64_t now=platform->now(platform->context);
    if(now<0 || now>=deadline)return false;
    *life=(ohc_hotspot_lifecycle){.generation=generation,.deadline=deadline,.last_now=now,
        .phase=borrowed?OHC_HOTSPOT_READY:OHC_HOTSPOT_START_REQUESTED};
    return !borrowed || ohc_hotspot_ready(life,platform);
}

/* After Owner exit or with both exclusion locks on --recover. At most one
 * OFF per attempt, based on live facts and the record of our OFF baseline. */
int demo_hotspot_recover(demo_hotspot_intent,uint64_t generation,int64_t deadline,
    const demo_hotspot_recovery *);
#endif
