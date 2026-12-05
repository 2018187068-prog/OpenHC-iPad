#pragma once

#include <TargetConditionals.h>
#if !defined(OPENHC_MACH_RECEIPT_DEVICE_DIAGNOSTIC) || !defined(OPENHC_LOCAL_SESSION_DEVICE_CANDIDATE) || \
    !TARGET_OS_IOS || TARGET_OS_SIMULATOR || TARGET_OS_MACCATALYST || !defined(__arm64__) || \
    defined(OPENHC_LOCAL_SESSION_CANDIDATE) || defined(OPENHC_RECEIVER_OWNER_SIM_FIXTURE) || \
    defined(OPENHC_SCAN_UI_TEST) || defined(OPENHC_LOCAL_SESSION_APP)
#error Mach receipt UIKit binding requires its isolated arm64 iOS diagnostic build.
#endif

#if defined(OPENHC_MACH_RENDEZVOUS_IDENTITY) && \
    (defined(OPENHC_MACH_RENDEZVOUS_PREFLIGHT) || defined(OPENHC_MACH_RECEIPT_PLATFORM_BINDING))
#error The identity candidate cannot combine with other receipt modes.
#endif

#if defined(OPENHC_MACH_RENDEZVOUS_PREFLIGHT) && defined(OPENHC_MACH_RECEIPT_PLATFORM_BINDING)
#error Port lookup diagnostics cannot link a receipt policy provider.
#endif

#import "../scan-ui/ReceiverController.h"
#include "MachReceipt.h"

typedef BOOL (^OHCReceiptResponderPolicy)(const audit_token_t *sender);

@interface OHCReceiverController (MachReceiptDiagnostic)
// Main thread. Accepts one endpoint, retaining a send reference and copying the policy.
- (BOOL)bindReceiptEndpoint:(mach_port_t)endpoint responderPolicy:(OHCReceiptResponderPolicy)policy;
// Main thread. Permanent for this controller. Call before retiring the policy.
- (void)revokeReceiptEndpoint;
@end

#ifdef OPENHC_MACH_RECEIPT_PLATFORM_BINDING
// Supplied by a future reviewed platform translation unit. Called on main at
// controller creation, before the app becomes active. May leave it unbound.
extern void OHCConfigureReceiptEndpoint(OHCReceiverController *controller);
#endif
