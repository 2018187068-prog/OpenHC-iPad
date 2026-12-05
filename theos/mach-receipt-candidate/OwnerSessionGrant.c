#if defined(__linux__) && !defined(_POSIX_C_SOURCE)
#define _POSIX_C_SOURCE 200809L
#endif
#include "OwnerSessionGrant.h"
#include <string.h>
#include <time.h>

#define NS_PER_MS UINT64_C(1000000)
#define NS_PER_S UINT64_C(1000000000)

/* Compare against the saved ns value directly; never reconstruct it from the
 * native time. Only the adapter's clock interface uses rounded-down ms. */
static bool before_deadline(uint64_t deadline, int64_t *ms) {
    struct timespec t;
    if (clock_gettime(CLOCK_MONOTONIC, &t) || t.tv_sec < 0) return false;
    uint64_t seconds = deadline / NS_PER_S;
    if ((uint64_t)t.tv_sec > seconds || ((uint64_t)t.tv_sec == seconds &&
            (uint64_t)t.tv_nsec >= deadline % NS_PER_S)) return false;
    if (ms) *ms = (int64_t)((uint64_t)t.tv_sec * 1000 + (uint64_t)t.tv_nsec / NS_PER_MS);
    return true;
}

static bool valid_sender(const audit_token_t *s) {
    return s && s->val[5] && s->val[5] <= INT32_MAX && s->val[7];
}

bool ohc_owner_grant_init(ohc_owner_grant_context *c, ohc_native_authority *authority,
    ohc_start_role_issuer *issuer, const ohc_start_role_pin *pin,
    const ohc_recovery_observer *observer, const ohc_receipt_identity *identity,
    const audit_token_t *sender, uint64_t deadline) {
    if (!c || c->sealed || !authority || !issuer || !pin || !pin->attempt ||
        !observer || !identity || !identity->configured || !valid_sender(sender) ||
        !ohc_guard_incarnation_valid(pin->guard) || pin->binding.launch.deadline <= 0 ||
        (uint64_t)pin->binding.launch.deadline != deadline / NS_PER_MS ||
        !before_deadline(deadline, NULL) ||
        !ohc_start_role_issuer_pinned(issuer, authority, pin)) return false;
    ohc_receipt_identity verified = *identity;
    if (!ohc_identity_check(sender, &verified) || !ohc_start_role_issuer_retain(issuer)) return false;
    *c = (ohc_owner_grant_context){.authority = authority, .issuer = issuer, .observer = observer,
        .pin = *pin, .foreground_identity = verified, .foreground_sender = *sender,
        .original_deadline_ns = deadline, .sealed = true};
    return true;
}

static bool transaction_matches(const ohc_owner_grant_context *c, const audit_token_t *sender,
    uint64_t attempt, uint64_t deadline) {
    return c && c->issuer && !c->spent && valid_sender(sender) &&
        !memcmp(sender->val, c->foreground_sender.val, sizeof(sender->val)) &&
        attempt == c->pin.attempt && deadline == c->original_deadline_ns && before_deadline(deadline, NULL);
}

bool ohc_owner_grant_foreground(const audit_token_t *sender, uint64_t attempt, uint64_t deadline,
    ohc_owner_session *out, void *context) {
    ohc_owner_grant_context *c = context;
    int64_t now;
    if (!out || out->control != -1 || out->media != -1 ||
        !transaction_matches(c, sender, attempt, deadline) ||
        !ohc_identity_check(sender, &c->foreground_identity) ||
        !ohc_start_role_issuer_refresh(c->issuer) ||
        !before_deadline(deadline, &now) ||
        !ohc_recovery_observer_admits(c->observer, &c->pin.binding, c->pin.guard, now)) return false;

    /* The one-shot take rechecks the exact issuer's authority, pin, Guard,
     * and original native cutoff. Floor-ms makes it no later than ns. */
    ohc_start_foreground_roles roles = ohc_start_role_take_foreground(c->issuer, c->authority, &c->pin);
    if (roles.control < 0) return false;
    c->spent = true;
    out->control = roles.control;
    out->media = roles.media;
    memcpy(out->guard, c->pin.guard, sizeof(out->guard));
    return before_deadline(deadline, NULL);
}

void ohc_owner_grant_cancel(ohc_owner_grant_context *c) {
    if (!c) return;
    ohc_start_role_issuer *issuer = c->issuer;
    *c = (ohc_owner_grant_context){.sealed = true, .spent = true};
    ohc_start_role_issuer_revoke(issuer);
    ohc_start_role_issuer_release(issuer);
}

#ifdef OPENHC_MACH_ISSUER_DIAGNOSTIC
static bool owner_gate(const audit_token_t *sender, mach_port_t reply, uint64_t attempt,
    uint64_t deadline, void *context) {
    ohc_owner_grant_context *c = context;
    mach_port_type_t type = 0;
    return transaction_matches(c, sender, attempt, deadline) &&
        !mach_port_type(mach_task_self(), reply, &type) && (type & MACH_PORT_TYPE_SEND_ONCE) &&
        ohc_identity_check(sender, &c->foreground_identity);
}

static bool reject_diagnostic(const audit_token_t *sender, mach_port_t reply, uint64_t attempt,
    uint64_t deadline, void *context) {
    (void)sender; (void)reply; (void)attempt; (void)deadline; (void)context;
    return false;
}

void ohc_owner_grant_receive(mach_port_t service, ohc_owner_grant_context *c) {
    (void)ohc_receipt_receive_with_owner(service, reject_diagnostic, owner_gate,
        ohc_owner_grant_foreground, c);
}
#endif
