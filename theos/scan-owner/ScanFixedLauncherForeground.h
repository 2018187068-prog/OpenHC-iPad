#pragma once
#include "../mach-receipt-candidate/OwnerSessionGrant.h"

/* Local custody obtained through the sealed provider, not an IPC format.
 * On success the provider moves BOTH exclusive endpoints to the caller;
 * on failure it transfers nothing. The pin is a comparison key only. */
typedef struct {
    ohc_guard_foreground_receiver proof;
    ohc_receipt_identity identity;
    audit_token_t sender;
    mach_port_t receive;
} ohc_fixed_launcher_foreground_input;
#define OHC_FIXED_LAUNCHER_INPUT_EMPTY { .proof = { .fd = -1 }, .receive = MACH_PORT_NULL }
bool ohc_native_authority_take_launcher_foreground(ohc_native_authority *,
    const ohc_start_role_pin *,ohc_fixed_launcher_foreground_input *);
void ohc_fixed_launcher_input_close(ohc_fixed_launcher_foreground_input *);

typedef struct {
    ohc_fixed_launcher_foreground_input input;
    ohc_owner_grant_context grant;
    ohc_native_authority *authority;
    ohc_start_role_issuer *issuer;
    ohc_start_role_pin pin;
} ohc_fixed_launcher_foreground;
/* Serial executor, one original transaction. Adopt moves the input only on
 * success. Pump false is terminal; caller must close, leaving recovery to Guard.
 * A consumed grant is not evidence that the peer received it or restored. */
bool ohc_fixed_launcher_foreground_adopt(ohc_fixed_launcher_foreground *,
    ohc_native_authority *,ohc_start_role_issuer *,const ohc_start_role_pin *,
    ohc_fixed_launcher_foreground_input *);
bool ohc_fixed_launcher_foreground_pump(ohc_fixed_launcher_foreground *);
void ohc_fixed_launcher_foreground_close(ohc_fixed_launcher_foreground *);
