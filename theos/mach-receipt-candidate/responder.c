#include "ResponderEndpoint.h"

#include <TargetConditionals.h>
#include <errno.h>
#include <signal.h>
#include <stdio.h>
#include <sysexits.h>
#include <time.h>

#if !TARGET_OS_IOS || TARGET_OS_SIMULATOR || TARGET_OS_MACCATALYST || !defined(__arm64__)
#error Mach receipt responder is for arm64 iOS device builds.
#endif

static volatile sig_atomic_t stopping;

static void request_stop(int signal_number) {
    (void)signal_number;
    stopping = 1;
}

static bool endpoint_is_live(const ohc_receipt_responder_endpoint *endpoint) {
    return !stopping && endpoint->endpoint_is_live(endpoint->context) && !stopping;
}

static bool authorize_sender(const audit_token_t *sender, void *context) {
    const ohc_receipt_responder_endpoint *endpoint = context;
    return endpoint_is_live(endpoint) && endpoint->sender_policy(sender, endpoint->context) &&
        endpoint_is_live(endpoint);
}

static bool has_receive_right(mach_port_t port) {
    mach_port_type_t type = 0;
    return MACH_PORT_VALID(port) && mach_port_type(mach_task_self(), port, &type) == KERN_SUCCESS &&
        (type & MACH_PORT_TYPE_RECEIVE) != 0;
}

int main(void) {
    struct sigaction stop = {0};
    stop.sa_handler = request_stop;
    if (sigemptyset(&stop.sa_mask) != 0 || sigaction(SIGTERM, &stop, NULL) != 0 ||
        sigaction(SIGINT, &stop, NULL) != 0) {
#ifdef OPENHC_MACH_RENDEZVOUS_RESPONDER
        return OHC_RENDEZVOUS_SIGNAL_SETUP_FAILED;
#else
        perror("Mach receipt responder signal setup");
        return EX_OSERR;
#endif
    }

    ohc_receipt_responder_endpoint endpoint = {0};
#if defined(OPENHC_MACH_RENDEZVOUS_RESPONDER)
    int check_in = OHCCheckInRendezvousResponder(&endpoint);
    if (check_in != 0) return check_in;
#elif defined(OPENHC_MACH_RECEIPT_RESPONDER_PLATFORM)
    if (!OHCProvideReceiptResponderEndpoint(&endpoint)) {
        fputs("Mach receipt responder endpoint unavailable\n", stderr);
        return EX_UNAVAILABLE;
    }
#endif

    bool owns_receive = has_receive_right(endpoint.receive_right);
    int status = EX_OK;
#ifdef OPENHC_MACH_RENDEZVOUS_IDENTITY
    bool replied = false;
#endif
    if (!owns_receive || !endpoint.sender_policy || !endpoint.endpoint_is_live ||
        (endpoint.context && !endpoint.release_context)) {
        fputs("Mach receipt responder requires a receive right and live sender policy\n", stderr);
        status = EX_CONFIG;
    } else {
        const struct timespec poll_interval = {.tv_nsec = 50 * 1000 * 1000};
        while (endpoint_is_live(&endpoint)) {
            if (!has_receive_right(endpoint.receive_right)) {
                fputs("Mach receipt responder lost its receive right\n", stderr);
                status = EX_OSERR;
                break;
            }
            bool sent = ohc_receipt_receive(endpoint.receive_right, authorize_sender, &endpoint);
#ifdef OPENHC_MACH_RENDEZVOUS_IDENTITY
            replied |= sent;
#else
            (void)sent;
#endif
            if (nanosleep(&poll_interval, NULL) != 0 && errno != EINTR) {
                perror("Mach receipt responder wait");
                status = EX_OSERR;
                break;
            }
        }
    }

    if (owns_receive && mach_port_mod_refs(mach_task_self(), endpoint.receive_right,
            MACH_PORT_RIGHT_RECEIVE, -1) != KERN_SUCCESS) {
        fputs("Mach receipt responder could not release receive right\n", stderr);
        status = EX_OSERR;
    }
    if (endpoint.release_context) endpoint.release_context(endpoint.context);
#ifdef OPENHC_MACH_RENDEZVOUS_RESPONDER
    if (status != EX_OK) return OHC_RENDEZVOUS_POST_CHECK_IN_FAILED;
#ifdef OPENHC_MACH_RENDEZVOUS_IDENTITY
    return OHCRendezvousIdentityExitStatus(replied);
#else
    return OHC_RENDEZVOUS_CHECK_IN_AND_CLEANUP;
#endif
#else
    return status;
#endif
}
