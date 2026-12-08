#pragma once
#include <mach/mach.h>
#include "StartTrustPolicy.h"
#include "../scan-owner/ScanStartError.h"
#include "../scan-owner/ScanVideoChannel.h"

/* Start-only Mach transaction. UI contributes no attempt, deadline, config,
 * role, or token. The kernel stamps its audit trailer; a send right grants
 * transport only. This label is reserved for an explicit device package. */
#define OHC_START_SERVICE "org.openhc.scan-start"

typedef struct {mach_port_t reply; audit_token_t ui;} ohc_start_request;
typedef struct {mach_port_t reply; int64_t not_after;} ohc_start_pending;
typedef struct {
    mach_port_t grant,cancel;
    audit_token_t launcher; /* filled by the receiver, NEVER encoded */
    uint64_t attempt,deadline_ns;
    uint8_t guard[16];
    ohc_video_binding video;
    uint32_t width,height;
} ohc_start_offer;

typedef enum {OHC_START_WAIT,OHC_START_REJECTED,OHC_START_ACCEPTED,OHC_START_REFUSED} ohc_start_result;
bool ohc_start_mach_begin(mach_port_t,ohc_start_pending *);
void ohc_start_mach_abandon(ohc_start_pending *);
/* Arrival of a message (valid or not) spends the pending receive right.
 * Only REFUSED delivers a specific remote error. Polling a spent request
 * leaves its last error untouched; start a fresh result for a fresh request. */
ohc_start_result ohc_start_mach_poll(ohc_start_pending *,const ohc_start_trust_policy *,ohc_start_offer *,ohc_start_error *);
void ohc_start_offer_close(ohc_start_offer *);

/* `receive` and the policy are independently held by the sealed launcher.
 * Nonblocking. Empty queue and denied input transfer no rights. */
typedef struct { const char *reason; int status; } ohc_start_mach_diagnostic;
bool ohc_start_mach_take_checked(mach_port_t receive,const ohc_start_trust_policy *,ohc_start_request *,
    ohc_start_mach_diagnostic *);
bool ohc_start_mach_take(mach_port_t receive,const ohc_start_trust_policy *,ohc_start_request *);
void ohc_start_request_close(ohc_start_request *);
/* The caller may abandon its receive right before Guard custody is sent. */
bool ohc_start_request_can_reply(const ohc_start_request *);
/* Recheck the original audit token and signed App image. */
bool ohc_start_app_live(const audit_token_t *,const ohc_start_trust_policy *);
/* Borrows offer send rights. Consumes this original request on every outcome.
 * Call only after independently pinning the Guardian's accepted custody. */
bool ohc_start_mach_reply(ohc_start_request *,const ohc_start_trust_policy *,const ohc_start_offer *);
/* Terminal pre-offer denial to the exact audited App request. Only the two
 * bounded refusal codes are valid; this grants no native authority and may
 * wait up to one second for App to dispose of the transport witness. */
bool ohc_start_mach_refuse(ohc_start_request *,const ohc_start_trust_policy *,ohc_start_error);
/* Cancellation never issues an offer. It is an authenticated hint for this
 * exact live request and never an acknowledgement of resource restoration. */
bool ohc_start_mach_cancel(const ohc_start_offer *);
bool ohc_start_mach_cancelled(mach_port_t,const ohc_start_trust_policy *,const audit_token_t *,uint64_t,uint64_t);
