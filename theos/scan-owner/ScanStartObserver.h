#pragma once
#include "ScanDevicePrivateStackRoot.h"
#include "ScanNativeGuardProvision.h"
#include "../mach-receipt-candidate/StartTrustPolicy.h"

#include "ScanPrivateStackPeerIdentity.h"
#include <sys/types.h>
/* Sent only by the original Guard after authenticated descriptor transfer;
 * never a replacement for checking the pinned Darwin peer identity. */
#define OHC_START_OBSERVER_TURN "H"
typedef struct {
    pid_t child;
    int control;
    ohc_private_stack_peer_identity identity;
    ohc_private_stack_session private_session;
} ohc_start_observer;
typedef struct {
    ohc_guard_provision_pins pins;
    uint64_t directory_device, directory_inode;
    ohc_private_stack_session_pin private_session;
} ohc_start_observer_binding;
bool ohc_start_observer_bind_guard(ohc_start_observer *, const ohc_guard_provision_pins *, int recovery_directory,ohc_device_stack_namespace space);
/* Close the original Observer. True means no private session was held, or
 * its pinned empty directory was removed after a clean direct reap. */
bool ohc_start_observer_close(ohc_start_observer *,bool clear_reserved_session);
/* Read-only baseline before handing custody to the Guard. */
ohc_native_presence ohc_start_observer_baseline(const ohc_start_trust_policy *, int64_t deadline, ohc_start_observer *);
