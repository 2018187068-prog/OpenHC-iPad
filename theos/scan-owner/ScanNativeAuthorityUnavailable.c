#include "ScanStartRoleIssuer.h"
#include "ScanGuardForegroundHandoff.h"
#include <string.h>
/* Unconditional deployment link. No compile-time test flag, preferences, UID,
 * inherited fd, path, PID, caller token or verified boolean can issue a grant.
 * Missing: pinned launch/caller capability, durable independent recovery actor,
 * native Apple/BTstack OFF observers and target descriptor/exec lifetime proof. */
ohc_native_authority *ohc_native_authority_acquire(void) {return NULL;}
#if !defined(OHC_START_LAUNCHER_ROLES) && !defined(OHC_START_GUARD_ROLES) && !defined(OHC_OWNER_EXEC_IMPORT)
bool ohc_native_authority_binding(ohc_native_authority *a,ohc_native_binding *b) {
    (void)a;if(b)memset(b,0,sizeof(*b));return false;
}
#endif
bool ohc_native_authority_sample(ohc_native_authority *a,uint64_t q,ohc_native_sample *s) {
    (void)a;(void)q;if(s)memset(s,0,sizeof(*s));return false;
}
#if !defined(OHC_GUARD_EXEC_CUSTODY) || !defined(OHC_START_GUARD_ROLES)
bool ohc_native_authority_effect(ohc_native_authority *a,ohc_native_effect e) {(void)a;(void)e;return false;}
#endif
bool ohc_native_authority_owner_descriptors(ohc_native_authority *a,int64_t n,int *c,int *m) {
    (void)a;(void)n;if(c)*c=-1;if(m)*m=-1;return false;
}
#if !defined(OHC_START_LAUNCHER_ROLES) && !defined(OHC_START_GUARD_ROLES)
bool ohc_native_authority_recovery(ohc_native_authority *a,int *d,uint8_t i[16]) {
    (void)a;if(d)*d=-1;if(i)memset(i,0,16);return false;
}
#endif
int ohc_native_authority_lease_descriptor(ohc_native_authority *a,bool o,int64_t n) {(void)a;(void)o;(void)n;return -1;}
#ifndef OHC_START_LAUNCHER_ROLES
ohc_start_role_issuer *ohc_native_authority_start_roles(ohc_native_authority *a,ohc_start_role_pin *pin) {
    (void)a;if(pin)memset(pin,0,sizeof(*pin));return NULL;
}
#endif
ohc_native_authority *ohc_native_authority_provision_guard(const ohc_guard_provision_pins *pins,
    int lease,int observer) {
    (void)pins;(void)lease;(void)observer;return NULL;
}

#ifndef OHC_START_GUARD_ROLES
bool ohc_native_authority_verify_guard_owner(ohc_native_authority *a,
    const ohc_guard_provision_pins *pins,int control,int media,int lease) {
    (void)a;(void)pins;(void)control;(void)media;(void)lease;return false;
}
#endif

bool ohc_native_authority_verify_guard_foreground(ohc_native_authority *a,
    const ohc_guard_provision_pins *pins,int publisher,ohc_guard_foreground_pin *out) {
    (void)a;(void)pins;(void)publisher;if(out)memset(out,0,sizeof(*out));return false;
}

#ifndef OHC_OWNER_EXEC_IMPORT
bool ohc_native_authority_owner_btstack_descriptor(ohc_native_authority *a,
        const ohc_native_binding *b,int64_t now,int *fd) {
    (void)a;(void)b;(void)now;if(fd)*fd=-1;return false;
}
#endif
