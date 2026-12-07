#include "MachReceipt.h"
#ifdef OPENHC_MACH_OWNER_SESSION
#include "OwnerSessionReply.h"
#endif

#include <TargetConditionals.h>
#include <stddef.h>
#include <time.h>
#ifdef OPENHC_MACH_OWNER_FIXTURE
#include <inttypes.h>
#include <stdio.h>
#include <string.h>
#endif

#if !defined(OPENHC_MACH_OWNER_FIXTURE) && (!TARGET_OS_IOS || TARGET_OS_SIMULATOR || TARGET_OS_MACCATALYST || !defined(__arm64__))
#error Mach receipt candidate is for an arm64 iOS device compile only.
#endif

enum { request_id = 0x4f484301, receipt_id = 0x4f484302 };

typedef struct {
    mach_msg_header_t header;
    uint64_t attempt;
    uint64_t deadline_ns;
} receipt_message;

typedef struct {
    receipt_message message;
    mach_msg_audit_trailer_t trailer;
} received_message;

_Static_assert(sizeof(mach_msg_header_t) == 24, "unexpected Mach header");
_Static_assert(sizeof(receipt_message) == 40, "unexpected inline frame size");
_Static_assert(offsetof(received_message, trailer) == sizeof(receipt_message),
    "trailer must follow the aligned inline frame");

static bool unexpired(uint64_t deadline_ns) {
    struct timespec now;
    if (clock_gettime(CLOCK_MONOTONIC, &now) != 0 || now.tv_sec < 0) return false;
    uint64_t seconds = deadline_ns / UINT64_C(1000000000);
    uint64_t nanos = deadline_ns % UINT64_C(1000000000);
    return (uint64_t)now.tv_sec < seconds ||
        ((uint64_t)now.tv_sec == seconds && (uint64_t)now.tv_nsec < nanos);
}

static bool holds_right(mach_port_t port, mach_port_type_t required) {
    mach_port_type_t actual = 0;
    return MACH_PORT_VALID(port) && mach_port_type(mach_task_self(), port, &actual) == KERN_SUCCESS &&
        (actual & required) != 0;
}

static mach_msg_return_t receive_one(mach_port_t port, received_message *buffer) {
    /* Omitting MACH_RCV_LARGE makes the kernel discard oversized messages and
     * their carried resources. BODY_ERROR can still copy out partial resources. */
    mach_msg_return_t result = mach_msg(&buffer->message.header,
        MACH_RCV_MSG | MACH_RCV_TIMEOUT | MACH_RCV_TRAILER_TYPE(MACH_MSG_TRAILER_FORMAT_0) |
            MACH_RCV_TRAILER_ELEMENTS(MACH_RCV_TRAILER_AUDIT),
        0, sizeof(*buffer), port, 0, MACH_PORT_NULL);
    if ((result & ~MACH_MSG_MASK) == MACH_RCV_BODY_ERROR) {
        mach_msg_destroy(&buffer->message.header);
    }
    return result;
}

static bool matches(const received_message *buffer, mach_port_t port, mach_msg_id_t id,
    mach_msg_type_name_t remote, mach_msg_type_name_t local) {
    const mach_msg_header_t *header = &buffer->message.header;
    return header->msgh_size == sizeof(receipt_message) && header->msgh_id == id &&
        header->msgh_bits == MACH_MSGH_BITS(remote, local) && header->msgh_local_port == port &&
        header->msgh_voucher_port == MACH_PORT_NULL &&
        buffer->trailer.msgh_trailer_type == MACH_MSG_TRAILER_FORMAT_0 &&
        buffer->trailer.msgh_trailer_size == sizeof(buffer->trailer);
}

#if !defined(OPENHC_MACH_RENDEZVOUS_IDENTITY) || !defined(OPENHC_MACH_RENDEZVOUS_RESPONDER)
void ohc_receipt_cancel(ohc_receipt_attempt *state) {
    if (!state) return;
    mach_port_t port = state->reply_receive;
    *state = (ohc_receipt_attempt){0};
    if (MACH_PORT_VALID(port)) {
        mach_port_mod_refs(mach_task_self(), port, MACH_PORT_RIGHT_RECEIVE, -1);
    }
}

#ifndef OPENHC_MACH_OWNER_SESSION
static
#endif
bool ohc_receipt_begin_typed(ohc_receipt_attempt *state, mach_port_t service_send,
    uint64_t attempt, uint64_t deadline_ns, bool foreground,
    ohc_receipt_peer_policy responder_policy,
    void *context, mach_msg_id_t id) {
    if (!state || state->reply_receive || !foreground || !attempt || !responder_policy ||
        !unexpired(deadline_ns) ||
        !holds_right(service_send, MACH_PORT_TYPE_SEND)) return false;

    mach_port_t reply = MACH_PORT_NULL;
    if (mach_port_allocate(mach_task_self(), MACH_PORT_RIGHT_RECEIVE, &reply) != KERN_SUCCESS) return false;
    *state = (ohc_receipt_attempt){reply, attempt, deadline_ns, responder_policy, context};
    if (!unexpired(deadline_ns)) {
        ohc_receipt_cancel(state);
        return false;
    }

    receipt_message request = {
        .header = {
            .msgh_bits = MACH_MSGH_BITS(MACH_MSG_TYPE_COPY_SEND, MACH_MSG_TYPE_MAKE_SEND_ONCE),
            .msgh_size = sizeof(request),
            .msgh_remote_port = service_send,
            .msgh_local_port = reply,
            .msgh_id = id,
        },
        .attempt = attempt,
        .deadline_ns = deadline_ns,
    };
    mach_msg_return_t result = mach_msg(&request.header, MACH_SEND_MSG | MACH_SEND_TIMEOUT,
        sizeof(request), 0, MACH_PORT_NULL, 0, MACH_PORT_NULL);
#ifdef OPENHC_MACH_OWNER_FIXTURE
    fprintf(stderr, "Mach send result=%#x id=%#x bits=%#x size=%u remote=%u local=%u voucher=%u attempt=%" PRIu64 " deadline=%" PRIu64 "\n",
        (unsigned)result, (unsigned)id, request.header.msgh_bits, request.header.msgh_size,
        request.header.msgh_remote_port, request.header.msgh_local_port, request.header.msgh_voucher_port,
        attempt, deadline_ns);
#endif
    if (result == MACH_MSG_SUCCESS) return true;

    /* A pseudo-receive can return both rights. Drop the extra destination
     * reference and the manufactured reply right. The initial dispositions
     * differ from the returned dispositions, so a pre-copyin failure leaves
     * the original caller-owned references alone. */
    if (MACH_MSGH_BITS_REMOTE(request.header.msgh_bits) == MACH_MSG_TYPE_PORT_SEND &&
        MACH_PORT_VALID(request.header.msgh_remote_port)) {
        mach_port_deallocate(mach_task_self(), request.header.msgh_remote_port);
    }
    if (MACH_MSGH_BITS_LOCAL(request.header.msgh_bits) == MACH_MSG_TYPE_PORT_SEND_ONCE &&
        MACH_PORT_VALID(request.header.msgh_local_port)) {
        mach_port_deallocate(mach_task_self(), request.header.msgh_local_port);
    }
    ohc_receipt_cancel(state);
    return false;
}

bool ohc_receipt_begin(ohc_receipt_attempt *state, mach_port_t service_send,
    uint64_t attempt, uint64_t deadline_ns, bool foreground,
    ohc_receipt_peer_policy responder_policy, void *context) {
    return ohc_receipt_begin_typed(state, service_send, attempt, deadline_ns,
        foreground, responder_policy, context, request_id);
}

ohc_receipt_result ohc_receipt_poll(ohc_receipt_attempt *state, uint64_t current_attempt,
    bool foreground) {
    if (!state || !state->reply_receive) return OHC_RECEIPT_REJECTED;
    if (!foreground || current_attempt != state->attempt || !unexpired(state->deadline_ns)) {
        ohc_receipt_cancel(state);
        return OHC_RECEIPT_REJECTED;
    }

    received_message buffer = {0};
    mach_msg_return_t result = receive_one(state->reply_receive, &buffer);
    if (result == MACH_RCV_TIMED_OUT && unexpired(state->deadline_ns)) return OHC_RECEIPT_PENDING;
    bool observed = false;
    if (result == MACH_MSG_SUCCESS) {
        observed = matches(&buffer, state->reply_receive, receipt_id, 0, MACH_MSG_TYPE_PORT_SEND_ONCE) &&
            buffer.message.header.msgh_remote_port == MACH_PORT_NULL &&
            buffer.message.attempt == state->attempt && buffer.message.deadline_ns == state->deadline_ns &&
            state->responder_policy && state->responder_policy(&buffer.trailer.msgh_audit, state->policy_context) &&
            unexpired(state->deadline_ns);
        mach_msg_destroy(&buffer.message.header);
    }
    ohc_receipt_cancel(state);
    return observed ? OHC_RECEIPT_OBSERVED : OHC_RECEIPT_REJECTED;
}

#endif

#if !defined(OPENHC_MACH_RENDEZVOUS_IDENTITY) || defined(OPENHC_MACH_RENDEZVOUS_RESPONDER)
#ifdef OPENHC_MACH_RECEIPT_CANCEL_DIAGNOSTIC
bool ohc_receipt_cancel_diagnostic_delay(void) {
    const struct timespec delay = {.tv_sec = 5};
    return nanosleep(&delay, NULL) == 0;
}
#endif

#ifdef OPENHC_MACH_OWNER_SESSION
static void handle_owner_request(received_message *buffer, mach_port_t service,
    ohc_receipt_gate gate, ohc_owner_grant grant, void *context) {
    receipt_message *request = &buffer->message;
    mach_port_t reply = request->header.msgh_remote_port;
    if (!gate || !matches(buffer, service, OHC_OWNER_REQUEST_ID,
            MACH_MSG_TYPE_PORT_SEND_ONCE, MACH_MSG_TYPE_PORT_SEND) || !MACH_PORT_VALID(reply) ||
        !request->attempt || !unexpired(request->deadline_ns) ||
        !gate(&buffer->trailer.msgh_audit, reply, request->attempt, request->deadline_ns, context)) {
        mach_msg_destroy(&request->header);
        return;
    }
    (void)ohc_owner_reply(reply, request->attempt, request->deadline_ns,
        &buffer->trailer.msgh_audit, grant, context);
}

void ohc_receipt_receive_owner(mach_port_t service, ohc_receipt_gate gate,
    ohc_owner_grant grant, void *context) {
    if (!gate || !grant || !holds_right(service, MACH_PORT_TYPE_RECEIVE)) return;
    received_message buffer = {0};
    if (receive_one(service, &buffer) != MACH_MSG_SUCCESS) return;
    handle_owner_request(&buffer, service, gate, grant, context);
}
#endif

#ifndef OHC_FIXED_LAUNCHER_FOREGROUND
#if defined(OPENHC_MACH_ISSUER_DIAGNOSTIC)
static bool receive_gated(mach_port_t service_receive, ohc_receipt_gate gate,
#ifdef OPENHC_MACH_OWNER_SESSION
    ohc_receipt_gate owner_gate, ohc_owner_grant grant,
#endif
    void *context) {
    if (!gate || !holds_right(service_receive, MACH_PORT_TYPE_RECEIVE)) {
#ifdef OPENHC_MACH_OWNER_FIXTURE
        fprintf(stderr, "Mach receive entry rejected service=%u gate=%d\n", service_receive, gate != NULL);
#endif
        return false;
    }
#else
bool ohc_receipt_receive(mach_port_t service_receive, ohc_receipt_peer_policy sender_policy,
    void *context
#ifdef OPENHC_MACH_RECEIPT_CANCEL_DIAGNOSTIC
    , ohc_cancel_evidence *evidence
#endif
) {
    if (!sender_policy || !holds_right(service_receive, MACH_PORT_TYPE_RECEIVE)) return false;
#endif

    received_message buffer = {0};
    mach_msg_return_t received = receive_one(service_receive, &buffer);
    if (received != MACH_MSG_SUCCESS) {
#ifdef OPENHC_MACH_OWNER_FIXTURE
        fprintf(stderr, "Mach request receive service=%u result=%#x\n", service_receive, (unsigned)received);
#endif
        return false;
    }
    receipt_message *request = &buffer.message;
#ifdef OPENHC_MACH_OWNER_FIXTURE
    /* Locate the actual trailer even for a short, malformed request. */
    size_t size = round_msg(request->header.msgh_size);
    mach_msg_audit_trailer_t audit = {0};
    if (size <= sizeof(buffer) - sizeof(audit))
        memcpy(&audit, (const unsigned char *)&buffer + size, sizeof(audit));
    const unsigned int *v = audit.msgh_audit.val;
    fprintf(stderr, "Mach request id=%#x bits=%#x size=%u remote=%u local=%u service=%u voucher=%u audit=%u/%u seq=%u security=%u,%u token=%u,%u,%u,%u,%u,%u,%u,%u\n",
        (unsigned)request->header.msgh_id, request->header.msgh_bits, request->header.msgh_size,
        request->header.msgh_remote_port, request->header.msgh_local_port, service_receive,
        request->header.msgh_voucher_port, audit.msgh_trailer_type, audit.msgh_trailer_size,
        audit.msgh_seqno, audit.msgh_sender.val[0], audit.msgh_sender.val[1],
        v[0], v[1], v[2], v[3], v[4], v[5], v[6], v[7]);
#endif
#if defined(OPENHC_MACH_OWNER_SESSION) && defined(OPENHC_MACH_ISSUER_DIAGNOSTIC)
    if (request->header.msgh_id == OHC_OWNER_REQUEST_ID) {
        handle_owner_request(&buffer, service_receive, owner_gate, grant, context);
        return false; /* No diagnostic receipt was sent. */
    }
#endif
    if (!matches(&buffer, service_receive, request_id, MACH_MSG_TYPE_PORT_SEND_ONCE, MACH_MSG_TYPE_PORT_SEND) ||
        !MACH_PORT_VALID(request->header.msgh_remote_port) || !request->attempt ||
        !unexpired(request->deadline_ns) ||
#ifdef OPENHC_MACH_ISSUER_DIAGNOSTIC
        !gate(&buffer.trailer.msgh_audit, request->header.msgh_remote_port,
            request->attempt, request->deadline_ns, context) ||
#else
        !sender_policy(&buffer.trailer.msgh_audit, context) ||
#endif
        !unexpired(request->deadline_ns)) {
        mach_msg_destroy(&request->header);
        return false;
    }

#ifdef OPENHC_MACH_RECEIPT_CANCEL_DIAGNOSTIC
    /* Pin policy and the original deadline have passed. An interrupted delay
     * ends this request, including on responder termination. Keep the first
     * authenticated request's evidence for the one-click field case. */
    *evidence = OHC_CANCEL_SEND_SKIPPED;
    if (!ohc_receipt_cancel_diagnostic_delay() || !unexpired(request->deadline_ns) ||
        !sender_policy(&buffer.trailer.msgh_audit, context) || !unexpired(request->deadline_ns)) {
        mach_msg_destroy(&request->header);
        return false;
    }
#endif

    receipt_message receipt = {
        .header = {
            .msgh_bits = MACH_MSGH_BITS(MACH_MSG_TYPE_MOVE_SEND_ONCE, 0),
            .msgh_size = sizeof(receipt),
            .msgh_remote_port = request->header.msgh_remote_port,
            .msgh_id = receipt_id,
        },
        .attempt = request->attempt,
        .deadline_ns = request->deadline_ns,
    };
    /* The validated inline request carries precisely the reply send-once right.
     * MOVE consumes it on success. Destroy the returned right on recoverable
     * send errors, where Mach leaves it in the message (possibly renamed). */
    mach_msg_return_t result = mach_msg(&receipt.header, MACH_SEND_MSG | MACH_SEND_TIMEOUT,
        sizeof(receipt), 0, MACH_PORT_NULL, 0, MACH_PORT_NULL);
#ifdef OPENHC_MACH_RECEIPT_CANCEL_DIAGNOSTIC
    if (result == MACH_MSG_SUCCESS) *evidence = OHC_CANCEL_SEND_SUCCEEDED;
    else if ((result & ~MACH_MSG_MASK) == MACH_SEND_INVALID_DEST) *evidence = OHC_CANCEL_SEND_INVALID_DEST;
    else *evidence = OHC_CANCEL_SEND_FAILED;
#endif
    switch (result & ~MACH_MSG_MASK) {
    case MACH_SEND_INVALID_DEST:
    case MACH_SEND_TIMED_OUT:
    case MACH_SEND_INTERRUPTED:
        mach_msg_destroy(&receipt.header);
        break;
    default:
        break;
    }
    return result == MACH_MSG_SUCCESS;
}
#ifdef OPENHC_MACH_ISSUER_DIAGNOSTIC
bool ohc_receipt_receive_gated(mach_port_t service, ohc_receipt_gate gate, void *context) {
    return receive_gated(service, gate,
#ifdef OPENHC_MACH_OWNER_SESSION
        NULL, NULL,
#endif
        context);
}
#ifdef OPENHC_MACH_OWNER_SESSION
bool ohc_receipt_receive_with_owner(mach_port_t service, ohc_receipt_gate gate,
    ohc_receipt_gate owner_gate, ohc_owner_grant grant, void *context) {
    return receive_gated(service, gate, owner_gate, grant, context);
}
#endif
#endif
#endif /* diagnostic receipt responder */
#endif
