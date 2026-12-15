#define _DARWIN_C_SOURCE 1
#include "Local.h"
#include "Probe.h"
#include <stdio.h>
#include <unistd.h>

static const char *field(ap_field f) {
    static const char *names[] = {"skipped", "valid", "ioctl_error", "bad_length", "bad_version", "bad_value"};
    return (unsigned)f.result < sizeof(names) / sizeof(*names) ? names[f.result] : "invalid";
}

static int fail(const char *stage) {
    fprintf(stderr, "AP_READ_ERROR=%s\n", stage);
    return 1;
}

int main(int argc, char **argv) {
    (void)argv;
    struct stat endpoint;
    if (argc != 1 || geteuid()) return fail("root_or_arguments");
    if (!ap_endpoint(&endpoint)) return fail("endpoint");
    int fd = socket(AF_UNIX, SOCK_STREAM, 0);
    if (fd < 0 || !ap_nonblocking(fd) ||
        connect(fd, (const struct sockaddr *)&ap_address, sizeof(ap_address))) return fail("connect");
    if (!ap_same_endpoint(&endpoint) || !ap_peer(fd, AP_DAEMON)) return fail("peer");
    if (send(fd, AP_REQUEST, sizeof(AP_REQUEST) - 1, 0) != sizeof(AP_REQUEST) - 1 ||
        shutdown(fd, SHUT_WR)) return fail("request");
    ap_report r;
    if (!ap_receive(fd, &r, sizeof(r)) || !ap_same_endpoint(&endpoint)) return fail("response");
    close(fd);
    static const char *statuses[] = {"complete", "open_error", "no_interface", "changed", "close_error"};
    if (r.version != AP_V1 || r.status >= sizeof(statuses) / sizeof(*statuses) ||
        r.host_mode > 1 || r.bssid_present > 1 || r.channel_present > 1 || r.channel > 177 ||
        (r.channel && (!r.host_mode || !r.channel_present))) return fail("frame");
    printf("AP_READ_V1 status=%s errno=%d\n", statuses[r.status], r.error);
    for (int i = 0; i < AP_SAMPLES; ++i) {
        ap_sample s = r.samples[i];
        printf("sample=%d mode=%s:%d:%d bssid=%s:%d:%d channel=%s:%d:%d\n", i + 1,
               field(s.mode), s.mode.rc, s.mode.error, field(s.bssid), s.bssid.rc, s.bssid.error,
               field(s.channel), s.channel.rc, s.channel.error);
    }
    printf("host_mode=%u bssid_present=%u channel_present=%u", r.host_mode, r.bssid_present, r.channel_present);
    if (r.channel) printf(" channel=%u", r.channel);
    puts("");
    return r.status == AP_COMPLETE && r.host_mode && r.bssid_present && r.channel ? 0 : 2;
}
