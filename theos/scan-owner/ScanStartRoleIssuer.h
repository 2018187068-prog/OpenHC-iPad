#ifndef OHC_SCAN_START_ROLE_ISSUER_H
#define OHC_SCAN_START_ROLE_ISSUER_H
#include "ScanNativeGuardProvision.h"
#include "ScanLeaseChannel.h"

/* Private to the fixed launcher's serial executor. This is FD custody, not
 * an issuer of native authority. Never construct these pins from UIKit or
 * IPC, or expose the issuer, authority, or owner take to either. */
typedef struct ohc_start_role_issuer ohc_start_role_issuer;
typedef struct {
    ohc_native_binding binding;
    uint8_t guard[16];
    uint64_t attempt;
} ohc_start_role_pin;
typedef struct { int control, media, lease; } ohc_start_owner_roles;
typedef struct { int control, media; } ohc_start_foreground_roles;
typedef struct {
    int observer, lease, pins_fd;
    ohc_guard_provision_pins pins;
} ohc_start_guard_roles;

/* Consumes observer and guard_lease, plus the original owner lease, on every
 * outcome. Trusted provisioning supplies the exclusive original lease peer
 * and the channel to a separate collector, pre-pinned at that actor. */
ohc_start_role_issuer *ohc_start_role_issuer_create_with_guard(ohc_native_authority *,
    const ohc_start_role_pin *,ohc_lease_channel *original_owner_lease,int guard_lease,int observer);
/* Returns a borrowed issuer for the original attempt. The serial launcher
 * retains that exact instance before invoking any other authority hook. */
ohc_start_role_issuer *ohc_native_authority_start_roles(ohc_native_authority *,ohc_start_role_pin *);
/* All three sources are CLOEXEC, above fd 8, and transferred at most once. */
ohc_start_guard_roles ohc_start_role_take_guard(ohc_start_role_issuer *,
    ohc_native_authority *,const ohc_start_role_pin *);
void ohc_start_guard_roles_close(ohc_start_guard_roles *);

/* Consumes original_owner_lease on every outcome (if supplied). Only the
 * launcher may pass the exclusive, not-yet-used owner end of this Guard's
 * original lease; the opposite end stays with Guard. A socket or its metadata
 * does not prove provenance. Creates only the two control/media pairs. The
 * launcher must keep authority live and must not recreate a spent attempt. */
ohc_start_role_issuer *ohc_start_role_issuer_create(ohc_native_authority *,
    const ohc_start_role_pin *,ohc_lease_channel *original_owner_lease);
/* Guard-local import after the sealed provider has authenticated the original
 * issuer and matched the one-shot offer to this transaction. Consumes the
 * three cited roles on every outcome; never creates sockets, a lease, or
 * foreground custody. This function does not authenticate the transport. */
ohc_start_role_issuer *ohc_start_role_issuer_import_owner(ohc_native_authority *,
    const ohc_start_role_pin *,ohc_start_owner_roles *);
/* Strict direct-exec Guard path. The borrowed local issuer must already
 * have imported the independently verified original Owner bundle. Never
 * consult the legacy provider lookup on this path. */
bool ohc_native_fixed_pin_guard_with_owner(ohc_native_authority *,
    const ohc_guard_provision_pins *,ohc_start_role_issuer *);
/* Each bundle transfers atomically and at most once, in either order. All
 * fields are -1 on denial. Owner sources are suitable for the fixed 3/4/5
 * file actions; foreground gets only the opposite control/media ends. The
 * recipient must close all its transferred sources on any later failure. */
ohc_start_owner_roles ohc_start_role_take_owner(ohc_start_role_issuer *,
    ohc_native_authority *,const ohc_start_role_pin *);
ohc_start_foreground_roles ohc_start_role_take_foreground(ohc_start_role_issuer *,
    ohc_native_authority *,const ohc_start_role_pin *);
/* Launcher calls refresh at its original monotonic deadline (also checked
 * on a take). No timer, retry, renewal or recovery effect is created here.
 * Revoke immediately closes all untaken FDs, never acts on transferred FDs;
 * launcher/Guard remain responsible for stopping work already handed off. */
bool ohc_start_role_issuer_refresh(ohc_start_role_issuer *);
/* Compare the exact retained pin without invoking authority or taking a role.
 * A revoked issuer is never pinned; safe to check after provider teardown. */
bool ohc_start_role_issuer_pinned(const ohc_start_role_issuer *,
    const ohc_native_authority *,const ohc_start_role_pin *);
void ohc_start_role_issuer_revoke(ohc_start_role_issuer *);
/* A retained pin prevents dangling storage, not revocation. Provider
 * destruction revokes and drops its reference; a launcher with a retained
 * pin then observes denial without looking up a replacement. Serial only. */
bool ohc_start_role_issuer_retain(ohc_start_role_issuer *);
void ohc_start_role_issuer_release(ohc_start_role_issuer *);
void ohc_start_role_issuer_destroy(ohc_start_role_issuer *);
#endif
