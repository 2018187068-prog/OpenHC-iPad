#include "DemoClient.h"
#include "DemoDarwin.h"
#include <errno.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/un.h>
#include <unistd.h>

int ohc_demo_client_start(void) {
    return ohc_demo_client_start_with_network(NULL, NULL);
}

static int start_session(const demo_network_input *input, demo_start_admission *admission, bool test) {
    if (admission && demo_start_cancelled(admission)) { errno = ECANCELED; return -1; }
    if (input && !demo_network_valid(input)) { errno = EINVAL; return -1; }
    int fd = socket(AF_UNIX, SOCK_STREAM, 0);
    if (fd < 0) return -1;
    struct sockaddr_un addr = {.sun_family = AF_UNIX, .sun_path = OHC_DEMO_SOCKET};
    const bool with_input = input && input->state != DEMO_NETWORK_UNSET;
    const char start = test ? OHC_DEMO_HOTSPOT_TEST_BYTE : with_input ? OHC_DEMO_START_NETWORK_BYTE : OHC_DEMO_START_BYTE;
    uid_t uid;
    gid_t gid;
    if (!connect(fd, (struct sockaddr *)&addr, sizeof(addr)) && !getpeereid(fd, &uid, &gid)) {
        if (uid != 0) errno = EPERM;
        else if (!demo_configure_fd(fd)) {
            const int64_t deadline = demo_now() + 1000;
            if (admission && !demo_start_claim(admission)) errno = ECANCELED;
            else if (!demo_write(fd, &start, 1, deadline) &&
                (!with_input || !demo_write(fd, input, sizeof(*input), deadline))) return fd;
        }
    }
    int error = errno;
    close(fd);
    errno = error;
    return -1;
}

int ohc_demo_client_start_with_network(const demo_network_input *input, demo_start_admission *admission) {
    return start_session(input, admission, false);
}

int ohc_demo_client_start_hotspot_test(demo_start_admission *admission) {
    return start_session(NULL, admission, true);
}

int ohc_demo_client_stop(int session) {
    const char stop = OHC_DEMO_STOP_BYTE;
    return demo_write(session, &stop, 1, demo_now() + 1000);
}

int ohc_demo_client_read(int session, ohc_demo_event *event, int fds[2], int timeout_ms) {
    if (!event || !fds || timeout_ms < 0) { errno = EINVAL; return -1; }
    int64_t now = demo_now();
    return now < 0 ? -1 : demo_read_event(session, event, fds, now + timeout_ms);
}
