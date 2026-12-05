#pragma once

/* Isolated candidate link only. The installed unavailable provider has no
 * local admission source or foreground port and cannot enable this path.
 * The diagnostic transport macro below is for the transport/adapter link,
 * not for changing the native launcher or Guard main entry points. */
#ifdef OHC_FIXED_OWNER_GRANT
#if !defined(__APPLE__) || !defined(OPENHC_MACH_OWNER_SESSION) || !defined(OPENHC_MACH_ISSUER_DIAGNOSTIC)
#error Fixed Owner grants require the Darwin owner-session transport.
#endif
#include "../mach-receipt-candidate/OwnerSessionGrant.h"

/* Internal, same executor/address-space only; never a wire or environment
 * input. The trusted provisioner captured the app's actual audit token against
 * configured identity and the original ns deadline BEFORE native projection.
 * `observer` is that executor's live authenticated observer (and source), not
 * Guard-ready or an observer address obtained from the exec child. The caller
 * owes its lifetime, and the authority's, until fixed revoke/quiesce/exit.
 * On success custody of a dedicated Mach receive right moves to the executor
 * and input->receive is cleared; on denial all input ownership stays put.
 * No pin or role issuer can be supplied here. */
typedef struct {
    const ohc_recovery_observer *observer;
    ohc_receipt_identity identity;
    audit_token_t sender;
    uint64_t original_deadline_ns;
    mach_port_t receive;
} ohc_fixed_foreground_input;

bool ohc_native_fixed_provision_foreground(ohc_native_authority *, ohc_fixed_foreground_input *);
#endif
