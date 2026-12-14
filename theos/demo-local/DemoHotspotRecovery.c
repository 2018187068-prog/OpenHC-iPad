#include "DemoHotspotRecovery.h"
#include <errno.h>

static bool usable(const demo_hotspot_recovery *r) {
    return r && r->record && r->pause && r->platform.now && r->platform.sample && r->platform.request;
}
static bool current(const ohc_hotspot_platform *p,int64_t deadline) {
    int64_t now=p->now(p->context);
    return now>=0 && now<deadline;
}

int demo_hotspot_arm(demo_hotspot_intent intent,int64_t deadline,const demo_hotspot_recovery *r,bool *borrowed) {
    *borrowed=false;
    if(intent!=DEMO_HOTSPOT_NONE)return EALREADY;
    if(!usable(r))return ENOTSUP;
    const ohc_hotspot_platform *p=&r->platform;
    if(!current(p,deadline))return ETIMEDOUT;
    const ohc_hotspot_facts f=p->sample(p->context);
    if(!current(p,deadline))return ETIMEDOUT;
    if(f.state==OHC_HOTSPOT_ON && f.bridge==OHC_HOTSPOT_BRIDGE_UP) {*borrowed=true;return 0;}
    if(f.state==OHC_HOTSPOT_ON || f.bridge==OHC_HOTSPOT_BRIDGE_UP)return EBUSY;
    if(f.state!=OHC_HOTSPOT_OFF || f.bridge!=OHC_HOTSPOT_BRIDGE_DOWN)return EAGAIN;
    int error=r->record(r->context,DEMO_HOTSPOT_PREPARED);
    if(error)return error;
    return current(p,deadline)?0:ETIMEDOUT;
}

int demo_hotspot_recover(demo_hotspot_intent intent,uint64_t generation,int64_t deadline,
    const demo_hotspot_recovery *r) {
    if(intent==DEMO_HOTSPOT_NONE)return 0; /* legacy Bluetooth only */
    if(!generation || generation>INT64_MAX || !usable(r) ||
        (intent!=DEMO_HOTSPOT_PREPARED && intent!=DEMO_HOTSPOT_ARMED &&
         intent!=DEMO_HOTSPOT_OFF_ATTEMPTED && intent!=DEMO_HOTSPOT_ON_ABORTED))return EINVAL;
    const ohc_hotspot_platform *p=&r->platform;
    bool requested=false;
    int64_t quiet=-1;
    while(current(p,deadline)) {
        const ohc_hotspot_facts f=p->sample(p->context);
        int64_t now=p->now(p->context);
        if(now<0 || now>=deadline)break;
        if(intent==DEMO_HOTSPOT_PREPARED || intent==DEMO_HOTSPOT_ON_ABORTED) {
            if(f.state!=OHC_HOTSPOT_OFF || f.bridge!=OHC_HOTSPOT_BRIDGE_DOWN)return EOWNERDEAD;
            if(quiet<0)quiet=now;
            if(now-quiet>=DEMO_HOTSPOT_QUIET_MS)return 0;
            if(current(p,deadline))r->pause(r->context,deadline);
            continue;
        }
        if(f.state==OHC_HOTSPOT_OFF && f.bridge==OHC_HOTSPOT_BRIDGE_DOWN) {
            /* Sample across a quiet interval, including lost ACK/Owner cases.
             * This bounds the usual delayed transition, not a system drain. */
            if(quiet<0)quiet=now;
            if(now-quiet>=DEMO_HOTSPOT_QUIET_MS)return 0;
        } else {
            quiet=-1;
            if(!requested && f.state!=OHC_HOTSPOT_UNKNOWN && f.bridge!=OHC_HOTSPOT_BRIDGE_UNKNOWN) {
                if(intent==DEMO_HOTSPOT_ARMED) {
                    int error=r->record(r->context,DEMO_HOTSPOT_OFF_ATTEMPTED);
                    if(error)return error;
                }
                if(!current(p,deadline))break;
                /* The marker precedes the call, so a new Guard may retry if
                 * still active. Within this attempt observe even on failure. */
                requested=true;
                (void)p->request(p->context,OHC_HOTSPOT_OFF);
            }
        }
        if(current(p,deadline))r->pause(r->context,deadline);
    }
    return ETIMEDOUT;
}
