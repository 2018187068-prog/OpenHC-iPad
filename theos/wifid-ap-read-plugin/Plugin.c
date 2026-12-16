#define _DARWIN_C_SOURCE 1
#include "Local.h"
#include "Probe.h"
#include <dispatch/dispatch.h>
#include <errno.h>
#include <syslog.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

static int listener;
static struct stat endpoint;
static dispatch_source_t source;

static void accept_one(void *context) {
    (void)context;
    int fd = accept(listener, NULL, NULL);
    if (fd < 0) return;
    char request[sizeof(AP_REQUEST) - 1];
    const char *failure = "endpoint";
    int send_error = 0;
    if (geteuid() != 0 || !ap_nonblocking(fd) || !ap_same_endpoint(&endpoint)) goto done;
    failure = "reader_identity_before_request";
    if (!ap_peer(fd, AP_READER)) goto done;
    failure = "request_frame";
    if (!ap_receive(fd, request, sizeof(request)) || memcmp(request, AP_REQUEST, sizeof(request))) goto done;
    failure = "reader_identity_after_request";
    if (!ap_peer(fd, AP_READER)) goto done;
    ap_report report;
    ap_probe(&report);
    failure = "endpoint_after_probe";
    if (!ap_same_endpoint(&endpoint)) goto done;
    failure = "reader_identity_after_probe";
    if (!ap_peer(fd, AP_READER)) goto done;
    failure = "send_response";
    ssize_t sent = send(fd, &report, sizeof(report), 0);
    if (sent == (ssize_t)sizeof(report)) failure = NULL;
    else if (sent < 0) send_error = errno;
done:
    if (failure) {
        /* Fixed stage names only: never log peer data, frames, or radio values. */
        static bool reported;
        if (!reported) {
            reported = true;
            syslog(LOG_NOTICE, "OpenHCAPRead IPC failure=%s errno=%d", failure, send_error);
        }
    }
    close(fd);
}

static void start(void *context) {
    (void)context;
    if (geteuid() != 0 || !ap_directory()) return;
    listener = socket(AF_UNIX, SOCK_STREAM, 0);
    if (listener < 0) return;
    /* No unlink, mkdir, chown, umask change, or replacement of an existing node. */
    if (!ap_nonblocking(listener) || bind(listener, (const struct sockaddr *)&ap_address,
        sizeof(ap_address)) || chmod(AP_SOCKET, 0600) || !ap_endpoint(&endpoint) ||
        listen(listener, 1)) { close(listener); return; }
    dispatch_queue_t queue = dispatch_queue_create("org.openhc.ap-read", DISPATCH_QUEUE_SERIAL);
    if (!queue) { close(listener); return; }
    source = dispatch_source_create(DISPATCH_SOURCE_TYPE_READ, (uintptr_t)listener, 0, queue);
    dispatch_release(queue);
    if (!source) { close(listener); return; }
    dispatch_source_set_event_handler_f(source, accept_one);
    dispatch_resume(source);
}

__attribute__((constructor)) static void load_probe(void) {
    const char *name = getprogname();
    if (name && !strcmp(name, "wifid"))
        dispatch_async_f(dispatch_get_global_queue(DISPATCH_QUEUE_PRIORITY_LOW, 0), NULL, start);
}
