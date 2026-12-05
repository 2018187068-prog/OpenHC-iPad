#pragma once

#include "MachReceipt.h"

typedef struct {
    mach_port_t receive_right;
    ohc_receipt_peer_policy sender_policy;
    bool (*endpoint_is_live)(void *context);
    void (*release_context)(void *context);
    void *context;
} ohc_receipt_responder_endpoint;

#ifdef OPENHC_MACH_RECEIPT_RESPONDER_PLATFORM
/* On success transfer one dedicated, unguarded receive right and the policy
 * context to main. On failure release any partial acquisition before returning.
 * All callbacks are synchronous and bounded. Only main disposes of the right.
 * endpoint_is_live reports platform withdrawal and stays false after withdrawal. */
extern bool OHCProvideReceiptResponderEndpoint(ohc_receipt_responder_endpoint *endpoint);
#endif
