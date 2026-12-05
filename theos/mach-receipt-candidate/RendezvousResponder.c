#include "ResponderEndpoint.h"
#include "Rendezvous.h"
#include <stdio.h>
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

static void report_shutdown(void *context) {
    (void)context;
    fprintf(stderr, "epoch=%lld responder shutdown pid=%ld\n", (long long)time(NULL), (long)getpid());
}

bool OHCProvideReceiptResponderEndpoint(ohc_receipt_responder_endpoint *endpoint) {
    fprintf(stderr, "epoch=%lld responder entered pid=%ld uid=%u\n",
            (long long)time(NULL), (long)getpid(), (unsigned)getuid());
    if (getuid() != 501 || geteuid() != 501 || clock_gettime(CLOCK_MONOTONIC, &deadline) != 0) {
        fputs("wrong uid or unavailable clock\n", stderr);
        return false;
    }
    deadline.tv_sec += 60;
    mach_port_t receive = MACH_PORT_NULL;
    kern_return_t result = bootstrap_check_in(bootstrap_port, OHC_RENDEZVOUS_LABEL, &receive);
    bool received = result == KERN_SUCCESS && ohc_rendezvous_has_right(receive, MACH_PORT_TYPE_RECEIVE);
    fprintf(stderr, "epoch=%lld check-in kr=%d receive=%d uid=501 pid=%ld\n",
            (long long)time(NULL), result, received, (long)getpid());
    if (!received) {
        if (MACH_PORT_VALID(receive)) mach_port_deallocate(mach_task_self(), receive);
        return false;
    }
    *endpoint = (ohc_receipt_responder_endpoint){
        .receive_right = receive,
        .sender_policy = reject_sender,
        .endpoint_is_live = window_live,
        .release_context = report_shutdown,
    };
    return true;
}
