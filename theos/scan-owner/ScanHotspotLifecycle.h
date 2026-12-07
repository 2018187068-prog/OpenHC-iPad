#pragma once
#include <stdbool.h>
#include <stdint.h>

typedef enum { OHC_HOTSPOT_UNKNOWN, OHC_HOTSPOT_OFF, OHC_HOTSPOT_ON } ohc_hotspot_state;
typedef enum { OHC_HOTSPOT_BRIDGE_UNKNOWN, OHC_HOTSPOT_BRIDGE_DOWN, OHC_HOTSPOT_BRIDGE_UP } ohc_hotspot_bridge;
typedef struct {
    ohc_hotspot_state state;
    ohc_hotspot_bridge bridge;
} ohc_hotspot_facts;

typedef struct {
    int64_t (*now)(void *);
    ohc_hotspot_facts (*sample)(void *);
    /* true only means the request returned, never that it took effect. */
    bool (*request)(void *,ohc_hotspot_state);
    void *context;
} ohc_hotspot_platform;

typedef enum {
    OHC_HOTSPOT_FRESH, OHC_HOTSPOT_START_REQUESTED, OHC_HOTSPOT_READY,
    OHC_HOTSPOT_STOP_REQUESTED, OHC_HOTSPOT_CLOSED
} ohc_hotspot_phase;
typedef struct {
    int64_t generation, deadline, cleanup_deadline, last_now;
    ohc_hotspot_phase phase;
    bool stop_issued, failed;
} ohc_hotspot_lifecycle;

/* Call only from the original serialized Owner after effect authorization.
 * Start is one-shot and requires live OFF + bridge down. No work is renewed. */
bool ohc_hotspot_start(ohc_hotspot_lifecycle *,int64_t,int64_t,const ohc_hotspot_platform *);
bool ohc_hotspot_ready(ohc_hotspot_lifecycle *,const ohc_hotspot_platform *);
/* Stop is a separate bounded cleanup window supplied by original custody.
 * A possibly delivered ON always needs a compensating OFF request. Subsequent
 * calls only observe; never reissue against an unowned or replaced AP. */
bool ohc_hotspot_stop(ohc_hotspot_lifecycle *,int64_t cleanup_deadline,const ohc_hotspot_platform *);
