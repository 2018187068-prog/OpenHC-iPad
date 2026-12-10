#include "DemoHotspotRecovery.h"
#include <assert.h>
#include <errno.h>
#include <stdio.h>

static const ohc_hotspot_facts idle={OHC_HOTSPOT_OFF,OHC_HOTSPOT_BRIDGE_DOWN};
static const ohc_hotspot_facts active={OHC_HOTSPOT_ON,OHC_HOTSPOT_BRIDGE_UP};

typedef struct {
    int64_t now;
    demo_hotspot_intent persisted;
    int write_error;
    unsigned observations, on, off, waits;
    bool complete_off;
    ohc_hotspot_facts facts;
} fixture;

static int64_t now(void *context) {return ((fixture *)context)->now;}
static ohc_hotspot_facts sample(void *context) {
    fixture *f=context;
    f->observations++;
    return f->facts;
}
static bool request(void *context,ohc_hotspot_state wanted) {
    fixture *f=context;
    if(wanted==OHC_HOTSPOT_ON) {
        assert(f->persisted==DEMO_HOTSPOT_ARMED);
        f->on++;
        f->facts=active;
    } else {
        assert(wanted==OHC_HOTSPOT_OFF && f->persisted==DEMO_HOTSPOT_OFF_ATTEMPTED);
        f->off++;
    }
    return wanted==OHC_HOTSPOT_ON; /* deliberately ambiguous if OFF took effect */
}
static int record(void *context,demo_hotspot_intent intent) {
    fixture *f=context;
    if(f->write_error)return f->write_error;
    assert((f->persisted==DEMO_HOTSPOT_NONE && intent==DEMO_HOTSPOT_ARMED) ||
        (f->persisted==DEMO_HOTSPOT_ARMED && intent==DEMO_HOTSPOT_OFF_ATTEMPTED));
    f->persisted=intent;
    return 0;
}
static void yield(void *context,int64_t deadline) {
    fixture *f=context;
    assert(f->now<deadline);
    f->now++;
    f->waits++;
    if(f->complete_off && f->off)f->facts=idle;
}

int main(void) {
    fixture f={.now=10,.facts=active};
    demo_hotspot_recovery r={.platform={now,sample,request,&f},.record=record,.pause=yield,.context=&f};
    assert(!demo_hotspot_effect_custody());
    assert(!demo_hotspot_recover(DEMO_HOTSPOT_NONE,0,0,false,NULL));
    assert(demo_hotspot_arm(f.persisted,20,false,&r)==ENOTSUP && !f.observations);
    assert(demo_hotspot_arm(f.persisted,20,true,&r)==EBUSY);
    assert(!demo_hotspot_recover(f.persisted,7,20,true,&r) && !f.on && !f.off && f.observations==1);
    f.facts=(ohc_hotspot_facts){0};
    assert(demo_hotspot_arm(f.persisted,20,true,&r)==EAGAIN && !f.persisted);
    f.facts=idle;
    f.write_error=EIO;
    assert(demo_hotspot_arm(f.persisted,20,true,&r)==EIO && !f.persisted && !f.on);
    f.write_error=0;
    assert(!demo_hotspot_arm(f.persisted,20,true,&r) && f.persisted==DEMO_HOTSPOT_ARMED && !f.on);
    assert(demo_hotspot_arm(f.persisted,20,true,&r)==EALREADY);
    // ACK/Owner loss plus OFF/down does not prove that delayed ON is drained.
    assert(demo_hotspot_recover(f.persisted,7,20,true,&r)==EAGAIN && !f.off);
    assert(f.persisted==DEMO_HOTSPOT_ARMED);
    ohc_hotspot_lifecycle owner={0};
    assert(ohc_hotspot_start(&owner,7,20,&r.platform) && f.on==1);
    assert(demo_hotspot_recover(f.persisted,7,20,false,&r)==ENOTSUP && !f.off);
    f.write_error=EIO;
    assert(demo_hotspot_recover(f.persisted,7,20,true,&r)==EIO && !f.off);
    f.write_error=0;
    f.complete_off=true;
    assert(!demo_hotspot_recover(f.persisted,7,20,true,&r) && f.off==1 && f.waits==1);
    assert(f.persisted==DEMO_HOTSPOT_OFF_ATTEMPTED);

    /* A fresh recovery process may only observe after a possible OFF, even
     * if the current AP is back ON or the bridge never went down. */
    f.facts=active;
    f.complete_off=false;
    assert(demo_hotspot_recover(f.persisted,7,20,true,&r)==ETIMEDOUT && f.off==1);
    f.facts=(ohc_hotspot_facts){OHC_HOTSPOT_OFF,OHC_HOTSPOT_BRIDGE_UNKNOWN};
    assert(demo_hotspot_recover(f.persisted,7,30,true,&r)==ETIMEDOUT && f.off==1);
    f.facts=idle;
    assert(demo_hotspot_recover(f.persisted,7,40,false,&r)==ENOTSUP && f.off==1);
    assert(!demo_hotspot_recover(f.persisted,7,40,true,&r) && f.off==1);
    puts("Demo hotspot recovery: durable ARM/OFF fences, pre-existing AP, bounded confirmation and fresh retry passed");
}
