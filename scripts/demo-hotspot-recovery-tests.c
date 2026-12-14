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
    assert((f->persisted==DEMO_HOTSPOT_NONE && intent==DEMO_HOTSPOT_PREPARED) ||
        (f->persisted==DEMO_HOTSPOT_PREPARED && intent==DEMO_HOTSPOT_ARMED) ||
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
    assert(ohc_hotspot_start(&owner,7,7000,&platform) && f.on==1 && f.observations==1);
    const int64_t initial=f.now+800;
    int64_t scheduled=initial;
    bool first=true;
    /* The phone can close FE35 before another poll or the 800 ms slot. */
    f.facts=(ohc_hotspot_facts){OHC_HOTSPOT_ON,OHC_HOTSPOT_BRIDGE_DOWN};
    assert(demo_hotspot_discovery_due(false,initial-1,owner.deadline,&scheduled,&first));
    assert(!first && scheduled==initial && f.observations==1);
    assert(!demo_hotspot_discovery_due(false,initial-1,owner.deadline,&scheduled,&first));
    assert(demo_hotspot_discovery_due(false,initial,owner.deadline,&scheduled,&first));
    assert(scheduled==initial+5000);
    assert(!demo_hotspot_discovery_due(false,initial+1,owner.deadline,&scheduled,&first));
    assert(!demo_hotspot_discovery_due(false,initial+4999,owner.deadline,&scheduled,&first));
    assert(demo_hotspot_discovery_due(false,initial+5000,owner.deadline,&scheduled,&first));

    first=true;scheduled=initial;
    assert(!demo_hotspot_discovery_due(true,initial-1,owner.deadline,&scheduled,&first));
    assert(!demo_hotspot_discovery_due(true,initial+1,owner.deadline,&scheduled,&first));
    assert(!demo_hotspot_discovery_due(false,owner.deadline,owner.deadline,&scheduled,&first));
    assert(!demo_hotspot_discovery_due(false,-1,owner.deadline,&scheduled,&first));
    assert(first && scheduled==initial);
    assert(demo_hotspot_discovery_due(false,initial+1,owner.deadline,&scheduled,&first));
    assert(!first && scheduled==initial+5001);
    assert(!demo_hotspot_discovery_due(false,initial+1,owner.deadline,&scheduled,&first));
    assert(f.observations==1 && f.on==1 && !f.off && owner.deadline==7000);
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
    assert(demo_hotspot_adopt(&reused,7,20,&r.platform,true) && reused.phase==OHC_HOTSPOT_READY);
    assert(!demo_hotspot_recover(f.persisted,7,20,&r) && !f.on && !f.off && f.observations==2);
    f.facts=idle; /* Dropped after Guard's ACK: Owner may not fall back to ON. */
    assert(!demo_hotspot_adopt(&reused,7,20,&r.platform,true) && !f.on && !f.off);
    f.facts=active;
    assert(!demo_hotspot_adopt(&reused,7,10,&r.platform,true) && !f.on && !f.off);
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
    assert(!demo_hotspot_arm(f.persisted,20,&r,&borrowed) && !borrowed && f.persisted==DEMO_HOTSPOT_PREPARED && !f.on);
    assert(demo_hotspot_arm(f.persisted,20,&r,&borrowed)==EALREADY && !borrowed);
    assert(demo_hotspot_recover(f.persisted,0,20,&r)==EINVAL && !f.off);

    /* A crash before durable ON intent can clear only a still OFF/DOWN baseline. */
    f=(fixture){.now=10,.persisted=DEMO_HOTSPOT_PREPARED,.facts=idle};
    assert(!demo_hotspot_recover(f.persisted,7,1200,&r) && !f.off && f.now>=DEMO_HOTSPOT_QUIET_MS);
    f=(fixture){.now=10,.persisted=DEMO_HOTSPOT_PREPARED,.facts=active};
    assert(demo_hotspot_recover(f.persisted,7,1200,&r)==EOWNERDEAD && !f.off && !f.waits);
    f=(fixture){.now=10,.persisted=DEMO_HOTSPOT_PREPARED,.facts={OHC_HOTSPOT_OFF,OHC_HOTSPOT_BRIDGE_UP}};
    assert(demo_hotspot_recover(f.persisted,7,1200,&r)==EOWNERDEAD && !f.off);
    f=(fixture){.now=10,.persisted=DEMO_HOTSPOT_PREPARED,.facts={0}};
    assert(demo_hotspot_recover(f.persisted,7,1200,&r)==EOWNERDEAD && !f.off);

    /* Guard commits this second state before it grants the Observer's ON call. */
    f=(fixture){.now=10,.persisted=DEMO_HOTSPOT_PREPARED,.facts=idle};
    assert(!record(&f,DEMO_HOTSPOT_ARMED));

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

    /* Guard verified the Observer's no-call reply and exit after granting ON. */
    f=(fixture){.now=10,.persisted=DEMO_HOTSPOT_ON_ABORTED,.facts=active};
    assert(demo_hotspot_recover(f.persisted,7,1200,&r)==EOWNERDEAD && !f.off);
    f.facts=idle;
    assert(!demo_hotspot_recover(f.persisted,7,1200,&r) && !f.off);

    /* A delayed ON that lands inside the quiet interval still gets OFF. */
    f=(fixture){.now=10,.persisted=DEMO_HOTSPOT_ARMED,.facts=idle,.late_on=610,.complete_off=true};
    assert(!demo_hotspot_recover(f.persisted,8,3000,&r) && f.off==1 && f.now>=1610);
    f=(fixture){.now=10,.facts=idle,.complete_off=true};
    assert(!demo_hotspot_arm(f.persisted,2000,&r,&borrowed) && !borrowed);
    assert(!record(&f,DEMO_HOTSPOT_ARMED));
    assert(request(&f,OHC_HOTSPOT_ON)); /* Observer receives ON after durable ARM. */
    assert(f.persisted==DEMO_HOTSPOT_ARMED && f.on==1);
    ohc_hotspot_lifecycle prepared={0};
    f.facts=(ohc_hotspot_facts){OHC_HOTSPOT_ON,OHC_HOTSPOT_BRIDGE_DOWN};
    assert(!demo_hotspot_adopt(&prepared,9,10,&r.platform,false));
    unsigned observations=f.observations;
    assert(demo_hotspot_adopt(&prepared,9,2000,&r.platform,false));
    assert(prepared.phase==OHC_HOTSPOT_START_REQUESTED && f.observations==observations && f.on==1 && !f.off);
    /* Owner's existing publish gate remains false while the AP is not ready. */
    assert(!ohc_hotspot_ready(&prepared,&r.platform));
    f.now+=100;
    assert(!ohc_hotspot_ready(&prepared,&r.platform));
    assert(prepared.phase==OHC_HOTSPOT_START_REQUESTED && !prepared.failed);
    f.now+=100;
    f.facts=active;
    assert(ohc_hotspot_ready(&prepared,&r.platform) && prepared.phase==OHC_HOTSPOT_READY && f.on==1 && !f.off);
    assert(!demo_hotspot_recover(f.persisted,9,2000,&r) && f.off==1);
    puts("Demo hotspot recovery: pre-handoff preparation, authenticated adoption, borrowing and crash recovery passed");
}
