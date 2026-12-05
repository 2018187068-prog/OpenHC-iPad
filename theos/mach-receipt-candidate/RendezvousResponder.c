#include "ResponderEndpoint.h"
#include "Rendezvous.h"
#include <time.h>
#include <unistd.h>

static struct timespec deadline;

static bool reject_sender(const audit_token_t *token, void *context) {
    (void)token;
    (void)context;
    return false;
}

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

    mach_port_t receive = MACH_PORT_NULL;
    kern_return_t result = bootstrap_check_in(bootstrap_port, OHC_RENDEZVOUS_LABEL, &receive);
    if (result != KERN_SUCCESS) return OHC_RENDEZVOUS_CHECK_IN_FAILED;
    if (!ohc_rendezvous_has_right(receive, MACH_PORT_TYPE_RECEIVE)) {
        if (MACH_PORT_VALID(receive)) mach_port_deallocate(mach_task_self(), receive);
        return OHC_RENDEZVOUS_NO_RECEIVE_RIGHT;
    }
    *endpoint = (ohc_receipt_responder_endpoint){
        .receive_right = receive,
        .sender_policy = reject_sender,
        .endpoint_is_live = window_live,
    };
    return 0;
}
