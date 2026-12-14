#include "DemoHotspotRecovery.h"
#include "DemoHotspotNetwork.h"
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
    int64_t late_on;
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
    f->now+=100;
    f->waits++;
    if(f->late_on && f->now>=f->late_on) {f->facts=active;f->late_on=0;}
    if(f->complete_off && f->off)f->facts=idle;
}

static void test_first_discovery(void) {
    fixture f={.now=10,.persisted=DEMO_HOTSPOT_ARMED,.facts=idle};
    const ohc_hotspot_platform platform={now,sample,request,&f};
    ohc_hotspot_lifecycle owner={0};
    assert(ohc_hotspot_start(&owner,7,2000,&platform) && f.on==1 && f.observations==1);
    const int64_t scheduled=f.now+800;
    bool sample_early=true;
    assert(!demo_hotspot_discovery_due(true,scheduled,scheduled,&sample_early,&platform));
    assert(f.observations==1);
    assert(demo_hotspot_discovery_due(false,scheduled-1,scheduled,&sample_early,&platform) &&
        f.observations==2 && f.on==1 && !f.off);
    assert(!demo_hotspot_discovery_due(false,scheduled,scheduled+4999,&sample_early,&platform));
    assert(f.observations==2);

    sample_early=true;
    f.facts=(ohc_hotspot_facts){OHC_HOTSPOT_ON,OHC_HOTSPOT_BRIDGE_DOWN};
    assert(!demo_hotspot_discovery_due(false,scheduled-500,scheduled,&sample_early,&platform));
    assert(f.observations==3);
    f.facts=active;
    assert(!demo_hotspot_discovery_due(false,scheduled-1,scheduled,&sample_early,&platform));
    assert(demo_hotspot_discovery_due(false,scheduled,scheduled,&sample_early,&platform));
    assert(f.observations==3 && f.on==1 && !f.off && owner.deadline==2000);

    sample_early=true;
    assert(demo_hotspot_discovery_due(false,scheduled,scheduled,&sample_early,&platform));
    assert(!demo_hotspot_discovery_due(false,scheduled+1,scheduled+5000,&sample_early,&platform));
    assert(f.observations==3);
}

int main(void) {
    test_first_discovery();
    fixture f={.now=10,.facts=active};
    demo_hotspot_recovery r={.platform={now,sample,request,&f},.record=record,.pause=yield,.context=&f};
    bool borrowed=false;
    assert(!demo_hotspot_recover(DEMO_HOTSPOT_NONE,0,0,NULL));
    assert(demo_hotspot_arm(f.persisted,20,NULL,&borrowed)==ENOTSUP && !borrowed && !f.observations);
    assert(!demo_hotspot_arm(f.persisted,20,&r,&borrowed) && borrowed && !f.persisted);
    ohc_hotspot_lifecycle reused={0};
    assert(demo_hotspot_borrow(&reused,7,20,&r.platform) && reused.phase==OHC_HOTSPOT_READY);
    assert(!demo_hotspot_recover(f.persisted,7,20,&r) && !f.on && !f.off && f.observations==2);
    f.facts=idle; /* Dropped after Guard's ACK: Owner may not fall back to ON. */
    assert(!demo_hotspot_borrow(&reused,7,20,&r.platform) && !f.on && !f.off);
    f.facts=active;
    assert(!demo_hotspot_borrow(&reused,7,10,&r.platform) && !f.on && !f.off);
    f.facts=(ohc_hotspot_facts){OHC_HOTSPOT_ON,OHC_HOTSPOT_BRIDGE_DOWN};
    assert(demo_hotspot_arm(f.persisted,20,&r,&borrowed)==EBUSY && !borrowed && !f.persisted);
    f.facts=(ohc_hotspot_facts){OHC_HOTSPOT_OFF,OHC_HOTSPOT_BRIDGE_UP};
    assert(demo_hotspot_arm(f.persisted,20,&r,&borrowed)==EBUSY && !borrowed && !f.persisted);
    f.facts=(ohc_hotspot_facts){0};
    assert(demo_hotspot_arm(f.persisted,20,&r,&borrowed)==EAGAIN && !borrowed && !f.persisted);
    f.facts=idle;
    f.write_error=EIO;
    assert(demo_hotspot_arm(f.persisted,20,&r,&borrowed)==EIO && !borrowed && !f.persisted && !f.on);
    f.write_error=0;
    assert(!demo_hotspot_arm(f.persisted,20,&r,&borrowed) && !borrowed && f.persisted==DEMO_HOTSPOT_ARMED && !f.on);
    assert(demo_hotspot_arm(f.persisted,20,&r,&borrowed)==EALREADY && !borrowed);
    assert(demo_hotspot_recover(f.persisted,0,20,&r)==EINVAL && !f.off);

    /* Losing the ACK does not provoke OFF when nothing comes up. */
    assert(demo_hotspot_recover(f.persisted,7,20,&r)==ETIMEDOUT && !f.off);
    int64_t before=f.now;
    assert(!demo_hotspot_recover(f.persisted,7,before+2000,&r) && !f.off);
    assert(f.now-before>=DEMO_HOTSPOT_QUIET_MS && f.persisted==DEMO_HOTSPOT_ARMED);

    ohc_hotspot_lifecycle owner={0};
    assert(ohc_hotspot_start(&owner,7,f.now+1000,&r.platform) && f.on==1);
    f.write_error=EIO;
    assert(demo_hotspot_recover(f.persisted,7,f.now+2000,&r)==EIO && !f.off);
    f.write_error=0;
    assert(demo_hotspot_recover(f.persisted,7,f.now+2000,&r)==ETIMEDOUT && f.off==1);
    assert(f.persisted==DEMO_HOTSPOT_OFF_ATTEMPTED);

    /* A crash after the marker and before OFF is indistinguishable from
     * failed/ambiguous OFF: a fresh attempt may retry if still active. */
    f.complete_off=true;
    assert(!demo_hotspot_recover(f.persisted,7,f.now+2000,&r) && f.off==2);
    f.complete_off=false;
    f.facts=(ohc_hotspot_facts){OHC_HOTSPOT_OFF,OHC_HOTSPOT_BRIDGE_UNKNOWN};
    assert(demo_hotspot_recover(f.persisted,7,f.now+2000,&r)==ETIMEDOUT && f.off==2);
    f.facts=idle;
    assert(!demo_hotspot_recover(f.persisted,7,f.now+2000,&r) && f.off==2);

    /* A delayed ON that lands inside the quiet interval still gets OFF. */
    f=(fixture){.now=10,.persisted=DEMO_HOTSPOT_ARMED,.facts=idle,.late_on=610,.complete_off=true};
    assert(!demo_hotspot_recover(f.persisted,8,3000,&r) && f.off==1 && f.now>=1610);
    puts("Demo hotspot recovery: read-only borrowing, ARM/OFF fences, quiet confirmation and fresh OFF retry passed");
}
