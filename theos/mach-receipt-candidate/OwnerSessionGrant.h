#pragma once

#include "OwnerSessionReply.h"
#include "ReceiptIdentity.h"
#include "../scan-owner/ScanRecoveryObserverAdapter.h"
#include "../scan-owner/ScanStartRoleIssuer.h"
#ifdef OHC_OWNER_GRANT_GUARD_HANDOFF_FIXTURE
#include "../scan-owner/ScanGuardForegroundHandoff.h"
#endif

/* Private, zero-initialized state for ONE Start on the fixed launcher/issuer's
 * serial executor. Never copy, reuse, or initialize from an Owner request.
 * The transaction owner first pins the actual foreground audit sender using
 * independently configured image identity and captures the original deadline
 * in ns BEFORE mapping it to the native (floor-ms) deadline. The issuer/pin
 * are the ones that executor already retained for this Start, not a lookup.
 *
 * Init takes an additional issuer reference, not a lease or role. The owner
 * must keep authority, observer and its source alive while this is installed;
 * cancel before tearing any down. Provider destruction must revoke the role
 * issuer before freeing authority, as required by the role issuer contract.
 * All calls (including observer/source operations) serialize without reentry.
 */
typedef struct {
    ohc_native_authority *authority;
    ohc_start_role_issuer *issuer;
    const ohc_recovery_observer *observer;
#ifdef OHC_OWNER_GRANT_GUARD_HANDOFF_FIXTURE
    const ohc_guard_foreground_receiver *guard_handoff;
#endif
    ohc_start_role_pin pin;
    ohc_receipt_identity foreground_identity;
    audit_token_t foreground_sender;
    uint64_t original_deadline_ns;
    bool sealed, spent;
} ohc_owner_grant_context;

bool ohc_owner_grant_init(ohc_owner_grant_context *, ohc_native_authority *,
    ohc_start_role_issuer *, const ohc_start_role_pin *, const ohc_recovery_observer *,
    const ohc_receipt_identity *, const audit_token_t *, uint64_t original_deadline_ns);

#ifdef OHC_OWNER_GRANT_GUARD_HANDOFF_FIXTURE
/* Inert launcher only. The receiver is borrowed and must be kept live on
 * the same serialized executor, with its original exclusive descriptor. */
bool ohc_owner_grant_init_guard_handoff(ohc_owner_grant_context *, ohc_native_authority *,
    ohc_start_role_issuer *, const ohc_start_role_pin *, const ohc_guard_foreground_receiver *,
    const ohc_receipt_identity *, const audit_token_t *, uint64_t original_deadline_ns);
#endif

/* Compatible with ohc_owner_grant. Encoder owns out's transferred FDs on
 * every result. Any subsequent attempt to take this bundle is denied. */
bool ohc_owner_grant_foreground(const audit_token_t *, uint64_t, uint64_t,
    ohc_owner_session *, void *);

/* Terminal. Revoke and close untaken roles, clear all borrowed pointers, and
 * release the bridge's reference. Cannot revoke FDs already sent; the client
 * must cancel/close and the launcher/Guard still own native Stop/recovery. */
void ohc_owner_grant_cancel(ohc_owner_grant_context *);

#ifdef OPENHC_MACH_ISSUER_DIAGNOSTIC
/* Separate owner-only responder seam; never accepts diagnostic requests.
 * Handles at most one message. The existing authenticated receive gate and
 * encoder own the borrowed service receive / per-request send-once handling. */
void ohc_owner_grant_receive(mach_port_t service, ohc_owner_grant_context *);
#endif
