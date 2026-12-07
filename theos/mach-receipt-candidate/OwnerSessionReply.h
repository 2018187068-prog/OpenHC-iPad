#pragma once
#include "MachReceipt.h"
#include "../scan-owner/ScanVideoChannel.h"

/* Compile MachReceipt.c and the issuer with OPENHC_MACH_OWNER_SESSION and link
 * this module to opt in. Without that flag the diagnostic build is unchanged.
 * Distinct Start request/reply protocol, not a receipt. All deadlines are the
 * exact original CLOCK_MONOTONIC nanoseconds. Guard incarnation is pinned by
 * the sealed issuer, never supplied by the app. */
enum { OHC_OWNER_REQUEST_ID = 0x4f484303, OHC_OWNER_DENIED_ID = 0x4f484304,
    OHC_OWNER_SESSION_ID = 0x4f484306 };
typedef struct {
    int control, media;
    uint8_t guard[16];
    ohc_video_binding video;
} ohc_owner_session;
#define OHC_OWNER_SESSION_EMPTY { .control = -1, .media = -1 }

/* Mandatory independently trusted admission checks. The issuer policy checks
 * the actual kernel audit token; admission binds the returned Guard to the
 * original attempt/deadline and media profile, not to a self-asserted
 * identity or FD shape. The video binding is borrowed for this call only. */
typedef bool (*ohc_owner_admission)(const audit_token_t *, uint64_t, uint64_t,
    const uint8_t guard[16], const ohc_video_binding *, void *);
typedef struct {
    ohc_receipt_attempt request;
    ohc_owner_admission admits;
} ohc_owner_attempt;
typedef enum { OHC_OWNER_REJECTED, OHC_OWNER_PENDING, OHC_OWNER_DENIED, OHC_OWNER_GRANTED } ohc_owner_result;

/* Zero-init state; serialize all operations; no copies of live state. out
 * must be OHC_OWNER_SESSION_EMPTY, and receives ownership only on GRANTED.
 * Both policies run synchronously and must be bounded and not reenter.
 * Cancel destroys the pending receive right and any queued roles; after
 * GRANTED the caller owns both ends and must close them on Stop/background. */
bool ohc_owner_begin(ohc_owner_attempt *, mach_port_t service, uint64_t attempt,
    uint64_t deadline_ns, bool foreground, ohc_receipt_peer_policy issuer,
    ohc_owner_admission admits, void *context);
ohc_owner_result ohc_owner_poll(ohc_owner_attempt *, uint64_t current_attempt,
    bool foreground, ohc_owner_session *out);
void ohc_owner_cancel(ohc_owner_attempt *);
void ohc_owner_session_close(ohc_owner_session *);

/* Server only. The existing authenticated receive gate validates the request
 * before invoking this callback. A true grant MUST consume the original
 * one-shot authority and independently establish the live Guard admission.
 * A grant must also reject a replay on a new reply port, not merely rely on
 * the Mach reply right being send-once. Output roles are consumed on EVERY
 * result, including false and send error.
 * The gate and grant run on the same exclusive serial issuer executor. */
typedef bool (*ohc_owner_grant)(const audit_token_t *, uint64_t, uint64_t,
    ohc_owner_session *, void *);
/* Internal transport hooks shared with MachReceipt.c. */
bool ohc_receipt_begin_typed(ohc_receipt_attempt *, mach_port_t, uint64_t,
    uint64_t, bool, ohc_receipt_peer_policy, void *, mach_msg_id_t);
/* Consumes the validated request's send-once right. */
bool ohc_owner_reply(mach_port_t reply, uint64_t attempt, uint64_t deadline_ns,
    const audit_token_t *, ohc_owner_grant, void *);
/* Drain at most one request from a dedicated Start receive right. Every other
 * message type is discarded with its resources, without a diagnostic receipt. */
void ohc_receipt_receive_owner(mach_port_t, ohc_receipt_gate, ohc_owner_grant, void *);
#ifdef OPENHC_MACH_ISSUER_DIAGNOSTIC
bool ohc_receipt_receive_with_owner(mach_port_t, ohc_receipt_gate diagnostic_gate,
    ohc_receipt_gate owner_gate, ohc_owner_grant, void *);
#endif
