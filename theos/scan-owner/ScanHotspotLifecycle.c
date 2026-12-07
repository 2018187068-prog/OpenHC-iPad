#include "ScanHotspotLifecycle.h"

static bool current(ohc_hotspot_lifecycle *s,const ohc_hotspot_platform *p,int64_t limit) {
    if(!s || !p || !p->now || !p->sample || !p->request)return false;
    const int64_t now=p->now(p->context);
    if(now<0 || now<s->last_now || now>=limit)return false;
    s->last_now=now;
    return true;
}
static bool off(ohc_hotspot_facts f) {
    return f.state==OHC_HOTSPOT_OFF && f.bridge==OHC_HOTSPOT_BRIDGE_DOWN;
}

bool ohc_hotspot_start(ohc_hotspot_lifecycle *s,int64_t generation,int64_t deadline,const ohc_hotspot_platform *p) {
    if(!s || s->phase!=OHC_HOTSPOT_FRESH || generation<=0 ||
       !current(s,p,deadline) || !off(p->sample(p->context)) || !current(s,p,deadline))return false;
    s->generation=generation;s->deadline=deadline;
    /* Record before the OS call: false/exception cannot prove ON was unsent. */
    s->phase=OHC_HOTSPOT_START_REQUESTED;
    if(!p->request(p->context,OHC_HOTSPOT_ON) || !current(s,p,deadline)) {
        s->failed=true;return false;
    }
    return true;
}

bool ohc_hotspot_ready(ohc_hotspot_lifecycle *s,const ohc_hotspot_platform *p) {
    if(!s || s->failed || (s->phase!=OHC_HOTSPOT_START_REQUESTED && s->phase!=OHC_HOTSPOT_READY) ||
       !current(s,p,s->deadline))return false;
    const ohc_hotspot_facts f=p->sample(p->context);
    if(!current(s,p,s->deadline) || f.state!=OHC_HOTSPOT_ON || f.bridge!=OHC_HOTSPOT_BRIDGE_UP) {
        if(s->phase==OHC_HOTSPOT_READY)s->failed=true;
        return false;
    }
    s->phase=OHC_HOTSPOT_READY;
    return true;
}

bool ohc_hotspot_stop(ohc_hotspot_lifecycle *s,int64_t cleanup_deadline,const ohc_hotspot_platform *p) {
    if(!s)return false;
    if(s->phase==OHC_HOTSPOT_CLOSED)return true;
    if(s->phase==OHC_HOTSPOT_FRESH) {s->phase=OHC_HOTSPOT_CLOSED;return true;}
    /* Cleanup may continue beyond the work deadline but never extend an
     * already selected cutoff or wait arbitrarily long. */
    if(cleanup_deadline<=0 || (cleanup_deadline>s->deadline && cleanup_deadline-s->deadline>60000) ||
       (s->cleanup_deadline && s->cleanup_deadline!=cleanup_deadline) || !current(s,p,cleanup_deadline))return false;
    s->cleanup_deadline=cleanup_deadline;
    if(s->phase!=OHC_HOTSPOT_STOP_REQUESTED) {
        s->phase=OHC_HOTSPOT_STOP_REQUESTED;
        s->stop_issued=p->request(p->context,OHC_HOTSPOT_OFF);
    }
    if(!s->stop_issued || !current(s,p,cleanup_deadline) || !off(p->sample(p->context)) ||
       !current(s,p,cleanup_deadline))return false;
    s->phase=OHC_HOTSPOT_CLOSED;
    return true;
}
