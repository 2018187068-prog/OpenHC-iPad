#ifndef OHC_SCAN_START_ROLE_ISSUER_H
#define OHC_SCAN_START_ROLE_ISSUER_H
#include "ScanNativeRecoveryCandidate.h"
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

/* Consumes original_owner_lease on every outcome (if supplied). Only the
 * launcher may pass the exclusive, not-yet-used owner end of this Guard's
 * original lease; the opposite end stays with Guard. A socket or its metadata
 * does not prove provenance. Creates only the two control/media pairs. The
 * launcher must keep authority live and must not recreate a spent attempt. */
ohc_start_role_issuer *ohc_start_role_issuer_create(ohc_native_authority *,
    const ohc_start_role_pin *,ohc_lease_channel *original_owner_lease);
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
void ohc_start_role_issuer_revoke(ohc_start_role_issuer *);
void ohc_start_role_issuer_destroy(ohc_start_role_issuer *);
#endif
