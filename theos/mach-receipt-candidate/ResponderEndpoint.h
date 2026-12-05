#pragma once

#include "MachReceipt.h"

typedef struct {
    mach_port_t receive_right;
    ohc_receipt_peer_policy sender_policy;
    bool (*endpoint_is_live)(void *context);
    void (*release_context)(void *context);
    void *context;
} ohc_receipt_responder_endpoint;

#if defined(OPENHC_MACH_RENDEZVOUS_RESPONDER)
/* Candidate-only exit statuses, readable from launchd without a log path. */
enum {
    OHC_RENDEZVOUS_SIGNAL_SETUP_FAILED = 40,
    OHC_RENDEZVOUS_WRONG_UID = 41,
    OHC_RENDEZVOUS_CLOCK_FAILED = 42,
    OHC_RENDEZVOUS_CHECK_IN_FAILED = 43,
    OHC_RENDEZVOUS_NO_RECEIVE_RIGHT = 44,
    OHC_RENDEZVOUS_CHECK_IN_AND_CLEANUP = 45,
    OHC_RENDEZVOUS_POST_CHECK_IN_FAILED = 46,
    OHC_RENDEZVOUS_PIN_REJECTED = 47,
    OHC_RENDEZVOUS_SPI_DENIED = 48,
    OHC_RENDEZVOUS_IDENTITY_MISMATCH = 49,
    OHC_RENDEZVOUS_RECEIPT_SENT = 50,
    OHC_RENDEZVOUS_RECEIPT_NOT_SENT = 51,
    OHC_RENDEZVOUS_DELAY_SEND_SKIPPED = 52,
    OHC_RENDEZVOUS_DELAY_REPLY_DEST_GONE = 53,
    OHC_RENDEZVOUS_DELAY_SEND_FAILED = 54,
    OHC_RENDEZVOUS_DELAY_SEND_SUCCEEDED = 55,
};
/* Returns zero and transfers the right on success, otherwise an exit status. */
extern int OHCCheckInRendezvousResponder(ohc_receipt_responder_endpoint *endpoint);
#ifdef OPENHC_MACH_RENDEZVOUS_IDENTITY
extern int OHCRendezvousIdentityExitStatus(bool replied);
#endif
#elif defined(OPENHC_MACH_RECEIPT_RESPONDER_PLATFORM)
/* On success transfer one dedicated, unguarded receive right and the policy
 * context to main. On failure release any partial acquisition before returning.
 * All callbacks are synchronous and bounded. Only main disposes of the right.
 * endpoint_is_live reports platform withdrawal and stays false after withdrawal. */
extern bool OHCProvideReceiptResponderEndpoint(ohc_receipt_responder_endpoint *endpoint);
#endif
