#include "DemoLifecycle.h"
#include "DemoDarwin.h"
#include <assert.h>
#include <stdio.h>

struct fake {
    bool locked, pending, baseline, handoff, receiver, restored, persist;
    unsigned intent_attempts, handoff_attempts, receiver_attempts, restore_attempts;
};
static bool take(void *p) { struct fake *f=p; if (f->locked) return false; return f->locked=true; }
static void release(void *p) { struct fake *f=p; assert(f->locked); f->locked=false; }
static bool ready(void *p) { struct fake *f=p; return f->locked && f->baseline && !f->pending; }
static bool intent(void *p) { struct fake *f=p; assert(f->locked); ++f->intent_attempts; f->pending=true; return f->persist; }
static bool handoff(void *p) { struct fake *f=p; assert(f->locked && f->pending); ++f->handoff_attempts; return f->handoff; }
static bool receiver(void *p) { struct fake *f=p; assert(f->locked && f->pending); ++f->receiver_attempts; return f->receiver; }
static bool restore(void *p) {
    struct fake *f=p; assert(f->locked && f->pending); ++f->restore_attempts;
    if (!f->restored) return false;
    f->pending=false;
    return true;
}

int main(void) {
    struct fake f={.baseline=true,.handoff=true,.receiver=true,.restored=true,.persist=true};
    const ohc_demo_backend b={&f,take,release,ready,intent,handoff,receiver,restore};
    ohc_demo_lifecycle s={0}, other={0};
    /* The production Guard uses this shared check before lifecycle entry. */
    assert(demo_command_allowed(true,OHC_DEMO_START_BYTE,OHC_DEMO_START_BYTE));
    assert(!demo_command_allowed(false,OHC_DEMO_START_BYTE,OHC_DEMO_START_BYTE));
    assert(!demo_command_allowed(true,OHC_DEMO_START_BYTE,'?'));
    assert(demo_command_allowed(true,OHC_DEMO_STOP_BYTE,OHC_DEMO_STOP_BYTE));
    assert(!demo_command_allowed(false,OHC_DEMO_STOP_BYTE,OHC_DEMO_STOP_BYTE));
    assert(!demo_command_allowed(true,OHC_DEMO_STOP_BYTE,'?'));
    assert(!f.intent_attempts && !f.handoff_attempts && !f.receiver_attempts);
    assert(ohc_demo_start(&s,&b)==OHC_DEMO_OK && s.phase==OHC_DEMO_WAITING_FOR_SCAN);
    assert(ohc_demo_start(&other,&b)==OHC_DEMO_BUSY);
    assert(ohc_demo_start(&s,&b)==OHC_DEMO_BUSY);
    assert(ohc_demo_stop(&s,&b)==OHC_DEMO_OK && !f.pending && !f.locked);
    assert(ohc_demo_stop(&s,&b)==OHC_DEMO_OK && f.restore_attempts==1);

    f.handoff=false;
    assert(ohc_demo_start(&s,&b)==OHC_DEMO_BLUETOOTH_HANDOFF_FAILED);
    assert(f.receiver_attempts==1 && f.restore_attempts==2 && !f.pending && !f.locked);
    f.handoff=true; f.receiver=false; f.restored=false;
    assert(ohc_demo_start(&s,&b)==OHC_DEMO_RESTORE_FAILED && f.pending && f.locked);
    assert(ohc_demo_start(&s,&b)==OHC_DEMO_RESTORE_FAILED);
    assert(ohc_demo_start(&other,&b)==OHC_DEMO_BUSY);
    f.restored=true;
    assert(ohc_demo_stop(&s,&b)==OHC_DEMO_OK && !f.pending && !f.locked);
    assert(ohc_demo_start(&s,&b)==OHC_DEMO_RECEIVER_FAILED && !f.pending && !f.locked);

    f.baseline=false;
    assert(ohc_demo_start(&s,&b)==OHC_DEMO_BASELINE_UNCONFIRMED && !f.pending && !f.locked);
    f.baseline=true; f.persist=false;
    assert(ohc_demo_start(&s,&b)==OHC_DEMO_RECORD_FAILED && f.pending && !f.locked);
    assert(f.handoff_attempts==4);
    assert(ohc_demo_start(&other,&b)==OHC_DEMO_BASELINE_UNCONFIRMED && !f.locked);
    /* A new supervisor after a crash does not inherit an in-memory success
     * or the old lease. The durable fence still blocks all new effects. */
    f=(struct fake){.pending=true,.baseline=true,.handoff=true,.receiver=true,.restored=true,.persist=true};
    s=(ohc_demo_lifecycle){0};
    assert(ohc_demo_start(&s,&b)==OHC_DEMO_BASELINE_UNCONFIRMED);
    assert(!f.handoff_attempts && !f.receiver_attempts && !f.restore_attempts && !f.intent_attempts);
    /* Model the independent recovery actor completing before the next Start. */
    f.pending=false;
    assert(ohc_demo_start(&s,&b)==OHC_DEMO_OK);
    assert(ohc_demo_stop(&s,&b)==OHC_DEMO_OK && !f.pending && !f.locked);
    puts("Demo lifecycle fixtures passed");
    return 0;
}
