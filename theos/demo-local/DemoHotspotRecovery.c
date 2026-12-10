#include "DemoHotspotRecovery.h"
#include <errno.h>

bool demo_hotspot_effect_custody(void) {
    /* OFF/down is a baseline, not exclusive ownership. MIS does not attest
     * that a live AP is ours (especially after crash, reboot, or user action),
     * or that a previously accepted ON cannot still arrive after Owner exit. */
    return false;
}

static bool usable(const demo_hotspot_recovery *r) {
    return r && r->record && r->pause && r->platform.now && r->platform.sample && r->platform.request;
}
static bool current(const ohc_hotspot_platform *p,int64_t deadline) {
    int64_t now=p->now(p->context);
    return now>=0 && now<deadline;
}

int demo_hotspot_arm(demo_hotspot_intent intent,int64_t deadline,bool effect_custody,const demo_hotspot_recovery *r) {
    if(intent!=DEMO_HOTSPOT_NONE)return EALREADY;
    if(!usable(r) || !effect_custody)return ENOTSUP;
    const ohc_hotspot_platform *p=&r->platform;
    if(!current(p,deadline))return ETIMEDOUT;
    const ohc_hotspot_facts f=p->sample(p->context);
    if(!current(p,deadline))return ETIMEDOUT;
    if(f.state==OHC_HOTSPOT_ON || f.bridge==OHC_HOTSPOT_BRIDGE_UP)return EBUSY;
    if(f.state!=OHC_HOTSPOT_OFF || f.bridge!=OHC_HOTSPOT_BRIDGE_DOWN)return EAGAIN;
    int error=r->record(r->context,DEMO_HOTSPOT_ARMED);
    if(error)return error;
    return current(p,deadline)?0:ETIMEDOUT;
}

int demo_hotspot_recover(demo_hotspot_intent intent,uint64_t generation,int64_t deadline,bool effect_custody,
    const demo_hotspot_recovery *r) {
    if(intent==DEMO_HOTSPOT_NONE)return 0; /* legacy Bluetooth only; don't even look at the AP */
    if(!generation || generation>INT64_MAX || !usable(r) ||
        (intent!=DEMO_HOTSPOT_ARMED && intent!=DEMO_HOTSPOT_OFF_ATTEMPTED))return EINVAL;
    const ohc_hotspot_platform *p=&r->platform;
    if(!current(p,deadline))return ETIMEDOUT;
    ohc_hotspot_lifecycle lifecycle={.generation=(int64_t)generation,.deadline=deadline,
        .phase=OHC_HOTSPOT_STOP_REQUESTED,.stop_issued=true};
    if(intent==DEMO_HOTSPOT_ARMED) {
        if(!effect_custody)return ENOTSUP;
        const ohc_hotspot_facts f=p->sample(p->context);
        if(!current(p,deadline))return ETIMEDOUT;
        /* Losing the ACK or exiting the Owner does not prove that ON was
         * never submitted or has drained. Leave ARMED intact: do not spend
         * the one OFF on an AP we have not even seen become active. */
        if(f.state==OHC_HOTSPOT_OFF && f.bridge==OHC_HOTSPOT_BRIDGE_DOWN)return EAGAIN;
        if(f.state==OHC_HOTSPOT_UNKNOWN || f.bridge==OHC_HOTSPOT_BRIDGE_UNKNOWN)return EAGAIN;
        int error=r->record(r->context,DEMO_HOTSPOT_OFF_ATTEMPTED);
        if(error)return error;
        /* Record before OFF: a crash either side of the request makes a fresh
         * Guard observe only. It must not turn off a subsequently opened AP. */
        lifecycle.phase=OHC_HOTSPOT_START_REQUESTED;
    }
    do {
        if(ohc_hotspot_stop(&lifecycle,deadline,p))return effect_custody?0:ENOTSUP;
        if(lifecycle.phase==OHC_HOTSPOT_STOP_REQUESTED) {
            /* OFF return status does not tell us whether the effect arrived.
             * Allow further observations, but no second OFF in this or a new process. */
            lifecycle.stop_issued=true;
        }
        if(!current(p,deadline))break;
        r->pause(r->context,deadline);
    }while(current(p,deadline));
    return ETIMEDOUT;
}
