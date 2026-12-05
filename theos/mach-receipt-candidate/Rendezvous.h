#pragma once
#include <mach/mach.h>
#include <stdbool.h>

#ifdef OPENHC_MACH_ISSUER_DIAGNOSTIC
#define OHC_RENDEZVOUS_LABEL "com.gcbond.openhc.mach-issuer-test"
#else
#define OHC_RENDEZVOUS_LABEL "com.gcbond.openhc.mach-receipt-preflight"
#endif

/* Apple launchd ABI. The iPhoneOS SDK exports both functions without
 * installing servers/bootstrap.h. Link the fixed symbols via libSystem. */
extern kern_return_t bootstrap_check_in(mach_port_t bp, const char *name, mach_port_t *port);
extern kern_return_t bootstrap_look_up(mach_port_t bp, const char *name, mach_port_t *port);

static inline bool ohc_rendezvous_has_right(mach_port_t port, mach_port_type_t right) {
    mach_port_type_t actual = 0;
    return MACH_PORT_VALID(port) && mach_port_type(mach_task_self(), port, &actual) == KERN_SUCCESS &&
        (actual & right) != 0;
}
