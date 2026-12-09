#include "DemoLifecycle.h"

static bool valid(const ohc_demo_backend *b) {
    return b && b->take_exclusive && b->release_exclusive && b->ready &&
        b->record_intent && b->handoff_bluetooth && b->start_receiver && b->restore;
}

static void release(ohc_demo_lifecycle *s, const ohc_demo_backend *b) {
    b->release_exclusive(b->context);
    s->owns_lease = false;
}

static ohc_demo_result finish(ohc_demo_lifecycle *s, const ohc_demo_backend *b,
    ohc_demo_result original) {
    if (!b->restore(b->context)) {
        s->phase = OHC_DEMO_RECOVERY_REQUIRED;
        return OHC_DEMO_RESTORE_FAILED;
    }
    s->phase = OHC_DEMO_IDLE;
    release(s, b);
    return original;
}

ohc_demo_result ohc_demo_start(ohc_demo_lifecycle *s, const ohc_demo_backend *b) {
    if (!s || !valid(b)) return OHC_DEMO_BASELINE_UNCONFIRMED;
    if (s->phase == OHC_DEMO_RECOVERY_REQUIRED) return OHC_DEMO_RESTORE_FAILED;
    if (s->phase != OHC_DEMO_IDLE || s->owns_lease || !b->take_exclusive(b->context))
        return OHC_DEMO_BUSY;
    s->owns_lease = true;
    if (!b->ready(b->context)) {
        release(s, b);
        return OHC_DEMO_BASELINE_UNCONFIRMED;
    }
    if (!b->record_intent(b->context)) {
        release(s, b);
        return OHC_DEMO_RECORD_FAILED;
    }
    s->phase = OHC_DEMO_RECOVERY_REQUIRED;
    if (!b->handoff_bluetooth(b->context)) return finish(s, b, OHC_DEMO_BLUETOOTH_HANDOFF_FAILED);
    if (!b->start_receiver(b->context)) return finish(s, b, OHC_DEMO_RECEIVER_FAILED);
    s->phase = OHC_DEMO_WAITING_FOR_SCAN;
    return OHC_DEMO_OK;
}

ohc_demo_result ohc_demo_stop(ohc_demo_lifecycle *s, const ohc_demo_backend *b) {
    if (!s || !valid(b)) return OHC_DEMO_BASELINE_UNCONFIRMED;
    if (s->phase == OHC_DEMO_IDLE && !s->owns_lease) return OHC_DEMO_OK;
    if (!s->owns_lease) return OHC_DEMO_RESTORE_FAILED;
    return finish(s, b, OHC_DEMO_OK);
}
