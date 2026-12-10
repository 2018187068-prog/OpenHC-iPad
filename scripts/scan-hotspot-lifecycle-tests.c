#include "../theos/scan-owner/ScanHotspotLifecycle.h"
#include <assert.h>
#include <stdio.h>

typedef struct {
    int64_t now, sample_cost, effect_cost;
    unsigned on, off;
    bool request_ok;
    ohc_hotspot_facts facts;
} fixture;
static int64_t now(void *context) {return ((fixture *)context)->now;}
static ohc_hotspot_facts sample(void *context) {
    fixture *f=context;f->now+=f->sample_cost;return f->facts;
}
static bool request(void *context,ohc_hotspot_state state) {
    fixture *f=context;
    if(state==OHC_HOTSPOT_ON)f->on++;
    else if(state==OHC_HOTSPOT_OFF)f->off++;
    else assert(false);
    f->now+=f->effect_cost;
    return f->request_ok;
}
int main(void) {
    fixture f={.now=100,.request_ok=true};
    ohc_hotspot_platform platform={now,sample,request,&f};
    ohc_hotspot_lifecycle original={0};
    const ohc_hotspot_facts idle={OHC_HOTSPOT_OFF,OHC_HOTSPOT_BRIDGE_DOWN};
    const ohc_hotspot_facts active={OHC_HOTSPOT_ON,OHC_HOTSPOT_BRIDGE_UP};
    assert(!ohc_hotspot_start(&original,11,200,&platform) && !f.on);
    f.facts=active;
    ohc_hotspot_lifecycle preexisting={0};
    assert(!ohc_hotspot_start(&preexisting,11,200,&platform) && !f.on);
    assert(ohc_hotspot_stop(&preexisting,210,&platform) && !f.off);
    assert(f.facts.state==OHC_HOTSPOT_ON && f.facts.bridge==OHC_HOTSPOT_BRIDGE_UP);
    f.facts=idle;f.sample_cost=100;
    assert(!ohc_hotspot_start(&original,11,200,&platform) && !f.on);
    f.sample_cost=0;
    assert(ohc_hotspot_start(&original,11,300,&platform) && f.on==1);
    assert(!ohc_hotspot_start(&original,11,300,&platform) && f.on==1);
    assert(!ohc_hotspot_ready(&original,&platform));
    f.facts=(ohc_hotspot_facts){OHC_HOTSPOT_ON,OHC_HOTSPOT_BRIDGE_UNKNOWN};
    assert(!ohc_hotspot_ready(&original,&platform));
    f.facts=active;
    assert(ohc_hotspot_ready(&original,&platform));
    f.facts=idle;
    assert(!ohc_hotspot_ready(&original,&platform));
    f.facts=active;
    assert(!ohc_hotspot_ready(&original,&platform));
    f.now=300;
    assert(!ohc_hotspot_stop(&original,61000,&platform) && !f.off);
    assert(!ohc_hotspot_stop(&original,320,&platform) && f.off==1);
    f.facts=idle;
    assert(!ohc_hotspot_stop(&original,321,&platform) && f.off==1);
    f.now=299;
    assert(!ohc_hotspot_stop(&original,320,&platform) && f.off==1);
    f.now=301;
    assert(ohc_hotspot_stop(&original,320,&platform) && f.off==1);
    assert(ohc_hotspot_stop(&original,320,&platform) && f.off==1);
    assert(!ohc_hotspot_ready(&original,&platform));

    ohc_hotspot_lifecycle ambiguous={0};
    f.request_ok=false;
    assert(!ohc_hotspot_start(&ambiguous,12,400,&platform) && f.on==2);
    assert(!ohc_hotspot_ready(&ambiguous,&platform));
    f.request_ok=true;
    assert(ohc_hotspot_stop(&ambiguous,410,&platform) && f.off==2);

    ohc_hotspot_lifecycle expired={0};
    f.effect_cost=100;
    assert(!ohc_hotspot_start(&expired,13,400,&platform) && f.on==3);
    f.effect_cost=0;f.sample_cost=10;
    assert(!ohc_hotspot_stop(&expired,411,&platform) && f.off==3);
    assert(!ohc_hotspot_stop(&expired,411,&platform) && f.off==3);
    puts("HOTSPOT_OWNED_START_STOP_AND_DEADLINE_OK;SYNTHETIC_MIS");
    return 0;
}
