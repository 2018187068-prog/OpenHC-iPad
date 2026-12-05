#include "ResponderEndpoint.h"
#include "Rendezvous.h"
#include <time.h>
#include <unistd.h>
#ifdef OPENHC_MACH_RENDEZVOUS_IDENTITY
#include "ReceiptIdentity.h"
#endif

static struct timespec deadline;

#ifdef OPENHC_MACH_RENDEZVOUS_IDENTITY
static ohc_receipt_identity app_identity;

static bool sender_policy(const audit_token_t *token, void *context) {
    (void)context;
    return ohc_identity_check(token, &app_identity);
}

int OHCRendezvousIdentityExitStatus(bool replied) {
    if (replied) return OHC_RENDEZVOUS_RECEIPT_SENT;
    switch (app_identity.last) {
    case OHC_IDENTITY_SPI_DENIED: return OHC_RENDEZVOUS_SPI_DENIED;
    case OHC_IDENTITY_MISMATCH: return OHC_RENDEZVOUS_IDENTITY_MISMATCH;
    case OHC_IDENTITY_MATCH: return OHC_RENDEZVOUS_RECEIPT_NOT_SENT;
    default: return OHC_RENDEZVOUS_CHECK_IN_AND_CLEANUP;
    }
}
#else
static bool sender_policy(const audit_token_t *token, void *context) {
    (void)token;
    (void)context;
    return false;
}
#endif

static bool window_live(void *context) {
    (void)context;
    struct timespec now;
    return clock_gettime(CLOCK_MONOTONIC, &now) == 0 &&
        (now.tv_sec < deadline.tv_sec ||
         (now.tv_sec == deadline.tv_sec && now.tv_nsec < deadline.tv_nsec));
}

int OHCCheckInRendezvousResponder(ohc_receipt_responder_endpoint *endpoint) {
    if (getuid() != 501 || geteuid() != 501) return OHC_RENDEZVOUS_WRONG_UID;
    if (clock_gettime(CLOCK_MONOTONIC, &deadline) != 0) return OHC_RENDEZVOUS_CLOCK_FAILED;
    deadline.tv_sec += 60;
#ifdef OPENHC_MACH_RENDEZVOUS_IDENTITY
    if (!ohc_identity_load(&app_identity, false)) return OHC_RENDEZVOUS_PIN_REJECTED;
#endif

    mach_port_t receive = MACH_PORT_NULL;
    kern_return_t result = bootstrap_check_in(bootstrap_port, OHC_RENDEZVOUS_LABEL, &receive);
    if (result != KERN_SUCCESS) return OHC_RENDEZVOUS_CHECK_IN_FAILED;
    if (!ohc_rendezvous_has_right(receive, MACH_PORT_TYPE_RECEIVE)) {
        if (MACH_PORT_VALID(receive)) mach_port_deallocate(mach_task_self(), receive);
        return OHC_RENDEZVOUS_NO_RECEIVE_RIGHT;
    }
    *endpoint = (ohc_receipt_responder_endpoint){
        .receive_right = receive,
        .sender_policy = sender_policy,
        .endpoint_is_live = window_live,
    };
    return 0;
}
