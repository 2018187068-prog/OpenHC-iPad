#pragma once

#include <mach/mach.h>
#include <stdbool.h>
#include <stdint.h>

/* The deployment boundary supplies both policies. Each checks the kernel's
 * token against the approved peer image/incarnation. Context stays borrowed
 * during the call. Policies must be bounded and must not reenter this API. */
typedef bool (*ohc_receipt_peer_policy)(const audit_token_t *sender, void *context);

/* Zero initialize. One instance per controller. Serialize begin, poll and
 * cancel with UIKit lifecycle on main. Do not copy a live instance. */
typedef struct {
    mach_port_t reply_receive;
    uint64_t attempt;
    uint64_t deadline_ns;
    ohc_receipt_peer_policy responder_policy;
    void *policy_context;
} ohc_receipt_attempt;

typedef enum {
    OHC_RECEIPT_REJECTED,
    OHC_RECEIPT_PENDING,
    OHC_RECEIPT_OBSERVED
} ohc_receipt_result;

/* service_send is borrowed and must remain live for this call. The original
 * deadline is an absolute CLOCK_MONOTONIC nanosecond value. A successful
 * begin queues a request. The result confirms observation only. */
bool ohc_receipt_begin(ohc_receipt_attempt *state, mach_port_t service_send,
    uint64_t attempt, uint64_t deadline_ns, bool foreground,
    ohc_receipt_peer_policy responder_policy,
    void *context);
ohc_receipt_result ohc_receipt_poll(ohc_receipt_attempt *state, uint64_t current_attempt,
    bool foreground);
void ohc_receipt_cancel(ohc_receipt_attempt *state);

/* Handles at most one message without waiting. service_receive is borrowed
 * and exclusively drained by this serial caller. True means a receipt was sent. */
bool ohc_receipt_receive(mach_port_t service_receive, ohc_receipt_peer_policy sender_policy,
    void *context);
