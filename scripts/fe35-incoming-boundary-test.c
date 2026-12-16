/* Actual production inbound path + real sockets; bridge/owner effects injected.
 * Fault modes inject one syscall failure only, never replace cleanup logic. */
#if defined(__linux__) && !defined(_POSIX_C_SOURCE)
#define _POSIX_C_SOURCE 200809L
#endif
#define OPENHC_BTSTACK_TEST
#define OPENHC_FE35_SIMULATOR_TEST
#define OPENHC_TRANSPORT_TEST_TIMEOUTS
#define OHC_DEMO_LOCAL_OWNER
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <errno.h>
#ifdef OPENHC_WINDOWS_SOCKET_TEST
#include "fe35-windows-socket-test.h"
#else
#include <sys/socket.h>
#include <unistd.h>
#endif
static int fault_mode, cleanup_phase, fault_count, fail_busy_tail;
static ssize_t incoming_test_send(int fd, const void *data, size_t size, int flags) {
    const uint8_t *p = data;
    int ocf = size >= 9 && p[0] == 1 && p[1] == 0 && p[7] == 0xf4 ? p[6] : -1;
    if (fail_busy_tail && size == 4 && !memcmp(p, "\x82\x82\x83\x83", 4)) {
        fail_busy_tail = 0;
        errno = EIO;
        return -1;
    }
    if (!fault_count && ((fault_mode == 5 && !cleanup_phase && ocf == 0x44) ||
        (cleanup_phase && ((fault_mode == 1 && ocf == 0x31) ||
         (fault_mode == 2 && ocf == 0x43) || (fault_mode == 3 && ocf == 1))))) {
        fault_count++;
        errno = EIO;
        return -1;
    }
#ifdef OPENHC_WINDOWS_SOCKET_TEST
    return ohc_windows_send(fd, data, size, flags);
#else
    return send(fd, data, size, flags);
#endif
}
static int incoming_test_close(int fd) {
#ifdef OPENHC_WINDOWS_SOCKET_TEST
    int result = ohc_windows_close(fd);
#else
    int result = close(fd);
#endif
    if (cleanup_phase && fault_mode == 4 && !fault_count && !result) {
        fault_count++;
        errno = EIO;
        return -1; /* Real socket already closed, report injected close error. */
    }
    return result;
}
#ifdef OPENHC_WINDOWS_SOCKET_TEST
#undef send
#undef close
#endif
#include "../theos/fe35-control-bridge.h"
static fe35_bridge_batch incoming_test_feed(fe35_bridge_handle bridge, const uint8_t *data, size_t size);
#define fe35_bridge_feed incoming_test_feed
#define send incoming_test_send
#define close incoming_test_close
#define main incoming_unused_probe_main
#include "../theos/btstack-probe.c"
#undef main
#undef send
#undef close
#undef fe35_bridge_feed
static int notifications[3];
static int observe(void *context, int64_t generation, const char *kind, int channel, int64_t now) {
    (void)context; (void)generation; (void)channel; (void)now;
    if (!strcmp(kind, "FAILED")) { cleanup_phase = 1; notifications[0]++; }
    if (!strcmp(kind, "CLEANED")) notifications[1]++;
    if (!strcmp(kind, "SDP_READY")) notifications[2]++;
    return 0; /* Injected owner callback, no cancellation or timing emulation. */
}
static int run_incoming(const char *daemon, const char *run_dir, const char *fault) {
    fault_mode = atoi(fault);
    if (fault_mode < 0 || fault_mode > 5) return 2;
    fe35_bridge_input input = {.root_key_size=16, .const_a_size=16, .const_b_size=16};
    strcpy(input.device_id, "synthetic-exception");
    fe35_bridge_handle bridge = fe35_bridge_create(&input);
    if (!bridge) return 4;
    fe35_scan_transport scan = {.generation=1, .stop_fd=-1, .notify=observe};
    bool confirmed = false;
    int result = transport_inbound(-1, 0, NULL, daemon, run_dir, bridge, &scan, &confirmed, NULL, NULL);
    printf("FE35_INCOMING_C_COMPLETION=1,%d,%d\n", confirmed, result);
    printf("FE35_INCOMING_C_CALLBACKS=%d,%d,%d\n", notifications[0],notifications[1],notifications[2]);
    printf("FE35_INCOMING_C_FAULTS=%d\n", fault_count);
    return 0; /* Python independently checks protocol status and cleanup. */
}

static int run_wifi_handoff(const char *daemon, const char *mode) {
    const uint16_t control_cid = 0x2345;
    int fd = connect_daemon(daemon);
    if (fd < 0) return 6;
    auth_strict_exchange = 1;
    if (!strcmp(mode, "listener-release")) {
        int stage = 0;
        int result = close_auth_listener(fd, 17, 0x10002, &stage, control_cid, NULL);
        printf("FE35_LISTENER_RELEASE=%d,%d\n", result, stage);
    } else {
        uint16_t type, channel;
        uint8_t body[1024];
        size_t size;
        int64_t deadline = now_ms() + 4000;
        int first = receive_wifi_packet(fd, control_cid, &type, &channel, body, &size, deadline, NULL, NULL);
        int result = first;
        if (first == 1) {
            result = receive_wifi_packet(fd, control_cid, &type, &channel, body, &size, deadline, NULL, NULL);
        }
        int data_matches = result == 0 && type == 7 && channel == control_cid && size == 1 && body[0] == 1;
        printf("FE35_WIFI_RECEIVE=%d,%d,%d\n", first, result, data_matches);
    }
    return incoming_test_close(fd) ? 7 : 0;
}

/* Use the existing bridge stub until the real transport begins Wi-Fi. */
static int commit_calls, wifi_started, feed_calls, overlap_replied;
static int ready_case;

unsigned demo_owner_wifi_readiness_stage(void *context) {
    (void)context;
    return ready_case ? ohc_fe35_inbound_stage_code("WIFI_NETWORK_READY_NEGOTIATION") : 0;
}

void demo_owner_report_inbound_stage(unsigned stage, const uint8_t header[2],
                                     const uint8_t meta[OHC_FE35_PACKET_META_SIZE]) {
    (void)stage; (void)header; (void)meta;
}
static fe35_bridge_batch incoming_test_feed(fe35_bridge_handle bridge, const uint8_t *data, size_t size) {
    if (!wifi_started) return fe35_bridge_feed(bridge, data, size);
    if (ready_case) {
        feed_calls++;
        return fe35_bridge_feed(bridge, data, size);
    }
    static const uint8_t fragments[][2] = {{0x7f, 0x84}, {0x81, 0x80}};
    size_t index = (size_t)feed_calls++;
    if (index >= sizeof(fragments)/sizeof(fragments[0]) || size != sizeof(fragments[0]) ||
        memcmp(data, fragments[index], size)) return NULL;
    return index == 1 ? fe35_bridge_start(bridge, now_ms()) : fe35_bridge_tick(bridge, now_ms());
}

static int synthetic_auth(void *context, enum fe36_io_event event, int64_t incarnation,
    const uint8_t *data, size_t size, int64_t now, fe36_io_send send_auth, void *writer) {
    (void)context; (void)incarnation; (void)now;
    if (event != FE36_IO_DATA) return 0;
    if (size != 1 || data[0] != 1) return -1;
    const uint8_t success[] = {2};
    if (send_auth(writer, success, sizeof(success))) return -1;
    return 1;
}

static int synthetic_commit(void *context, int64_t incarnation, int64_t now) {
    (void)incarnation; (void)now;
    commit_calls++;
    return !strcmp(context, "auth-commit-failure");
}

static void synthetic_cancel_auth(void *context) { (void)context; }
static bool synthetic_cancel_wifi(void *context) { (void)context; return true; }

static fe35_bridge_batch synthetic_wifi(void *context, enum fe35_wifi_io event, fe35_bridge_handle bridge,
    int64_t now, int tcp, int *listener, uint32_t *peer) {
    (void)tcp; (void)listener; (void)peer;
    if (event == FE35_WIFI_BEGIN) {
        if (commit_calls != 1 || !strcmp(context, "wifi-begin-failure")) return NULL;
        wifi_started++;
    } else if (event == FE35_WIFI_NETWORK) {
        if (!strcmp(context, "wifi-network-failure")) return NULL;
        if ((!strcmp(context, "wifi-ready-fe36-overlap") ||
             !strcmp(context, "wifi-ready-fe36-active-tail") ||
             !strcmp(context, "wifi-ready-fe36-active-zero") ||
             !strcmp(context, "wifi-ready-fe36-active-oversize")) && feed_calls == 1 && !overlap_replied) {
            const uint8_t accept[] = {0x7f, 'A'};
            overlap_replied = 1;
            return fe35_bridge_feed(bridge, accept, sizeof(accept));
        }
    }
    return fe35_bridge_tick(bridge, now);
}

static int run_wifi_close_stages(void) {
    int control_listener = socket(AF_INET, SOCK_STREAM, 0);
    int tcp_listener = socket(AF_INET, SOCK_STREAM, 0);
    if (control_listener < 0 || tcp_listener < 0) {
        if (control_listener >= 0) incoming_test_close(control_listener);
        if (tcp_listener >= 0) incoming_test_close(tcp_listener);
        return 8;
    }
    struct sockaddr_in control_address = {0}, tcp_address = {0};
    control_address.sin_family = tcp_address.sin_family = AF_INET;
    control_address.sin_addr.s_addr = tcp_address.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    socklen_t control_address_size = sizeof(control_address), tcp_address_size = sizeof(tcp_address);
    if (bind(control_listener, (struct sockaddr *)&control_address, control_address_size) ||
        listen(control_listener, 1) ||
        getsockname(control_listener, (struct sockaddr *)&control_address, &control_address_size) ||
        bind(tcp_listener, (struct sockaddr *)&tcp_address, tcp_address_size) ||
        listen(tcp_listener, 1) ||
        getsockname(tcp_listener, (struct sockaddr *)&tcp_address, &tcp_address_size)) {
        incoming_test_close(control_listener);
        incoming_test_close(tcp_listener);
        return 8;
    }
    int control_peer = socket(AF_INET, SOCK_STREAM, 0);
    int tcp_peer = socket(AF_INET, SOCK_STREAM, 0);
    if (control_peer < 0 || tcp_peer < 0 ||
        connect(control_peer, (struct sockaddr *)&control_address, control_address_size) ||
        connect(tcp_peer, (struct sockaddr *)&tcp_address, tcp_address_size)) {
        if (control_peer >= 0) incoming_test_close(control_peer);
        if (tcp_peer >= 0) incoming_test_close(tcp_peer);
        incoming_test_close(control_listener);
        incoming_test_close(tcp_listener);
        return 8;
    }
    int control_fd = (int)accept(control_listener, NULL, NULL);
    static const uint8_t close_event[] = {4, 0, 0, 0, 4, 0, 0x81, 2, 0x45, 0x23};
    if (control_fd < 0 || send(control_peer, (const char *)close_event, sizeof(close_event), 0) != sizeof(close_event)) {
        if (control_fd >= 0) incoming_test_close(control_fd);
        incoming_test_close(control_peer);
        incoming_test_close(tcp_peer);
        incoming_test_close(control_listener);
        incoming_test_close(tcp_listener);
        return 8;
    }
    /* Wait for both before sampling: poll can wake for either fd alone.
     * Neither readiness check consumes the queued event or connection. */
    int64_t readiness_deadline = now_ms() + 1000;
    struct pollfd observed[2] = {{control_fd, POLLIN, 0}, {tcp_listener, POLLIN, 0}};
    int simultaneous_readiness = !ready(control_fd, POLLIN, readiness_deadline) &&
        !ready(tcp_listener, POLLIN, readiness_deadline) && poll(observed, 2, 0) == 2 &&
        (observed[0].revents & POLLIN) && (observed[1].revents & POLLIN);
    uint16_t type = 0, channel = 0;
    uint8_t body[16] = {0};
    size_t body_size = 0;
    int close_packet = simultaneous_readiness ? receive_wifi_packet(control_fd, 0x2345, &type, &channel,
        body, &body_size, now_ms() + 1000, NULL, NULL) : -1;
    int valid_close = close_packet == 0 && type == 4 && channel == 0 && body_size == 4 &&
        body[0] == 0x81 && body[1] == 2 && body[2] == 0x45 && body[3] == 0x23;
    printf("FE35_WIFI_CLOSE_STAGES=%s,%s,%s,%s\n",
        wifi_fe35_closed_stage(0, 0, 0, 0, 0),
        wifi_fe35_closed_stage(1, 1, 0, 0, 0),
        wifi_fe35_closed_stage(1, 1, 1, 0, 0),
        wifi_fe35_closed_stage(1, 1, 1, simultaneous_readiness, 0));
    printf("FE35_WIFI_CLOSE_READINESS=%s,%s,%s,%s,%s\n",
        wifi_fe35_closed_stage(0, 0, 0, 0,
            ohc_fe35_inbound_stage_code("WIFI_BRIDGE_ADDRESS_NOT_READY")),
        wifi_fe35_closed_stage(0, 0, 0, 0,
            ohc_fe35_inbound_stage_code("WIFI_RADIO_PARAMETERS_UNAVAILABLE")),
        wifi_fe35_closed_stage(0, 0, 0, 0,
            ohc_fe35_inbound_stage_code("WIFI_HOTSPOT_STATE_NOT_READY")),
        wifi_fe35_closed_stage(0, 0, 0, 0,
            ohc_fe35_inbound_stage_code("WIFI_NETWORK_READY_NEGOTIATION")),
        wifi_fe35_closed_stage(0, 0, 0, 0,
            ohc_fe35_inbound_stage_code("WIFI_NETWORK_READINESS_UNKNOWN")));
    uint8_t auth_channel = 0, auth_uuid[16] = {0};
    uint32_t auth_handle = 0;
    bool busy_written = false;
    static const uint8_t busy_input[] = {0x7f, 'B'};
    fe35_bridge_batch busy = fe35_bridge_feed(NULL, busy_input, sizeof(busy_input));
    fail_busy_tail = 1;
    int busy_result = dispatch_bridge_batch(control_fd, 0x2345, 4, NULL, busy, &auth_channel,
        &auth_handle, auth_uuid, now_ms() + 1000, NULL, &busy_written);
    fe35_bridge_release_batch(busy);
    uint8_t fragment[1024];
    int first_fragment_written = !receive_transport_packet(control_peer, 0x2345, &type, &channel,
        fragment, &body_size, now_ms() + 1000, NULL) && type == 7 && channel == 0x2345 &&
        body_size == 4 && !memcmp(fragment, "\x7f\x84\x80\x84", 4);
    printf("FE35_WIFI_PARTIAL_BUSY=%d,%d,%d,%d\n", busy_result, busy_written,
        first_fragment_written, fail_busy_tail);
    printf("FE35_WIFI_RADIO_DIAGNOSTICS=%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s\n",
        wifi_fe35_closed_stage(0, 0, 0, 0, ohc_fe35_inbound_stage_code("WIFI_RADIO_INTERFACE_MISSING")),
        wifi_fe35_closed_stage(0, 0, 0, 0, ohc_fe35_inbound_stage_code("WIFI_RADIO_OPEN_FAILED")),
        wifi_fe35_closed_stage(0, 0, 0, 0, ohc_fe35_inbound_stage_code("WIFI_RADIO_MODE_QUERY_FAILED")),
        wifi_fe35_closed_stage(0, 0, 0, 0, ohc_fe35_inbound_stage_code("WIFI_RADIO_MODE_INVALID")),
        wifi_fe35_closed_stage(0, 0, 0, 0, ohc_fe35_inbound_stage_code("WIFI_RADIO_BSSID_QUERY_FAILED")),
        wifi_fe35_closed_stage(0, 0, 0, 0, ohc_fe35_inbound_stage_code("WIFI_RADIO_BSSID_INVALID")),
        wifi_fe35_closed_stage(0, 0, 0, 0, ohc_fe35_inbound_stage_code("WIFI_RADIO_CHANNEL_QUERY_FAILED")),
        wifi_fe35_closed_stage(0, 0, 0, 0, ohc_fe35_inbound_stage_code("WIFI_RADIO_CHANNEL_INVALID")),
        wifi_fe35_closed_stage(0, 0, 0, 0, ohc_fe35_inbound_stage_code("WIFI_RADIO_BAND_UNSUPPORTED")),
        wifi_fe35_closed_stage(0, 0, 0, 0, ohc_fe35_inbound_stage_code("WIFI_RADIO_INTERFACE_CHANGED")),
        wifi_fe35_closed_stage(0, 0, 0, 0, ohc_fe35_inbound_stage_code("WIFI_RADIO_SAMPLE_INCONSISTENT")),
        wifi_fe35_closed_stage(0, 0, 0, 0, ohc_fe35_inbound_stage_code("WIFI_RADIO_CLOSE_FAILED")));
    printf("FE35_WIFI_DISCOVERY_DIAGNOSTICS=%s,%s,%s,%s\n",
        wifi_fe35_closed_stage(0, 0, 0, 0, ohc_fe35_inbound_stage_code("WIFI_DISCOVERY_INITIAL_WAIT")),
        wifi_fe35_closed_stage(0, 0, 0, 0, ohc_fe35_inbound_stage_code("WIFI_DISCOVERY_CALL_FAILED")),
        wifi_fe35_closed_stage(0, 0, 0, 0, ohc_fe35_inbound_stage_code("WIFI_NETWORK_CONFIG_FAILED")),
        wifi_fe35_closed_stage(1, 1, 0, 0, ohc_fe35_inbound_stage_code("WIFI_NETWORK_CONFIG_FAILED")));
    printf("FE35_WIFI_BRIDGE_DIAGNOSTICS=%s,%s,%s,%s,%s,%s,%s\n",
        wifi_fe35_closed_stage(0, 0, 0, 0, ohc_fe35_inbound_stage_code("WIFI_BRIDGE_INTERFACE_MISSING")),
        wifi_fe35_closed_stage(0, 0, 0, 0, ohc_fe35_inbound_stage_code("WIFI_BRIDGE_INTERFACE_DOWN")),
        wifi_fe35_closed_stage(0, 0, 0, 0, ohc_fe35_inbound_stage_code("WIFI_BRIDGE_IPV4_MISSING")),
        wifi_fe35_closed_stage(0, 0, 0, 0, ohc_fe35_inbound_stage_code("WIFI_BRIDGE_SUBNET_UNUSABLE")),
        wifi_fe35_closed_stage(0, 0, 0, 0, ohc_fe35_inbound_stage_code("WIFI_BRIDGE_IPV4_MULTIPLE")),
        wifi_fe35_closed_stage(0, 0, 0, 0, ohc_fe35_inbound_stage_code("WIFI_BRIDGE_INTERFACE_CHANGED")),
        wifi_fe35_closed_stage(1, 1, 0, 0, ohc_fe35_inbound_stage_code("WIFI_BRIDGE_INTERFACE_CHANGED")));
    unsigned recognized = ohc_fe35_inbound_stage_code("WIFI_FE35_CLOSED_BEFORE_LISTEN") &&
        ohc_fe35_inbound_stage_code("WIFI_FE35_CLOSED_LISTENING") &&
        ohc_fe35_inbound_stage_code("WIFI_FE35_CLOSED_TCP_WAIT") &&
        ohc_fe35_inbound_stage_code("WIFI_FE35_CLOSED_TCP_READY") &&
        ohc_fe35_inbound_stage_code("WIFI_BRIDGE_ADDRESS_NOT_READY") &&
        ohc_fe35_inbound_stage_code("WIFI_RADIO_PARAMETERS_UNAVAILABLE") &&
        ohc_fe35_inbound_stage_code("WIFI_HOTSPOT_STATE_NOT_READY") &&
        ohc_fe35_inbound_stage_code("WIFI_NETWORK_READY_NEGOTIATION") &&
        ohc_fe35_inbound_stage_code("WIFI_NETWORK_READINESS_UNKNOWN") &&
        ohc_fe35_inbound_stage_code("WIFI_NETWORK_READY_NO_REQUEST") &&
        ohc_fe35_inbound_stage_code("WIFI_NETWORK_READY_CONFIRMATION_MISSING") &&
        ohc_fe35_inbound_stage_code("WIFI_NETWORK_READY_PREAUTH_BUSY_NO_REQUEST") &&
        ohc_fe35_inbound_stage_code("WIFI_NETWORK_READY_NO_CONTROL_DATA") &&
        ohc_fe35_inbound_stage_code("WIFI_NETWORK_READY_CONTROL_NO_REQUEST") &&
        ohc_fe35_inbound_stage_code("WIFI_RADIO_INTERFACE_MISSING") &&
        ohc_fe35_inbound_stage_code("WIFI_RADIO_OPEN_FAILED") &&
        ohc_fe35_inbound_stage_code("WIFI_RADIO_MODE_QUERY_FAILED") &&
        ohc_fe35_inbound_stage_code("WIFI_RADIO_MODE_INVALID") &&
        ohc_fe35_inbound_stage_code("WIFI_RADIO_BSSID_QUERY_FAILED") &&
        ohc_fe35_inbound_stage_code("WIFI_RADIO_BSSID_INVALID") &&
        ohc_fe35_inbound_stage_code("WIFI_RADIO_CHANNEL_QUERY_FAILED") &&
        ohc_fe35_inbound_stage_code("WIFI_RADIO_CHANNEL_INVALID") &&
        ohc_fe35_inbound_stage_code("WIFI_RADIO_BAND_UNSUPPORTED") &&
        ohc_fe35_inbound_stage_code("WIFI_RADIO_INTERFACE_CHANGED") &&
        ohc_fe35_inbound_stage_code("WIFI_RADIO_SAMPLE_INCONSISTENT") &&
        ohc_fe35_inbound_stage_code("WIFI_RADIO_CLOSE_FAILED");
    int close_failed = 0;
    close_failed |= incoming_test_close(control_fd);
    close_failed |= incoming_test_close(control_peer);
    close_failed |= incoming_test_close(tcp_peer);
    close_failed |= incoming_test_close(control_listener);
    close_failed |= incoming_test_close(tcp_listener);
    return !simultaneous_readiness || !valid_close || !recognized || close_failed ? 8 : 0;
}

static int run_auth_handoff(const char *daemon, const char *run_dir, char *mode) {
    ready_case = !strncmp(mode, "wifi-ready-", 11);
    fe35_bridge_input input = {.root_key_size=16, .const_a_size=16, .const_b_size=16};
    strcpy(input.device_id, "synthetic-device");
    fe35_bridge_handle bridge = fe35_bridge_create(&input);
    if (!bridge) return 4;
    fe35_scan_transport scan = {.generation=1, .stop_fd=-1, .notify=observe};
    fe36_auth_transport auth = {.context=mode, .step=synthetic_auth, .commit=synthetic_commit,
                                .cancel=synthetic_cancel_auth};
    fe35_wifi_transport wifi = {.context=mode, .step=synthetic_wifi, .cancel=synthetic_cancel_wifi};
    bool confirmed = false;
    int result = transport_inbound(-1, 0, NULL, daemon, run_dir, bridge, &scan, &confirmed, &auth, &wifi);
    printf("FE35_AUTH_HANDOFF=%d,%d,%d,%d,%d\n", result, confirmed, commit_calls, wifi_started, feed_calls);
    return 0;
}

static fe35_bridge_batch observe_tcp(void *context, int fd, const uint8_t *data, size_t size, int64_t now) {
    (void)fd;
    if (data && size == 1 && data[0] == 1) *(int *)context = 1;
    return data ? NULL : fe35_bridge_tick(NULL, now);
}

static int run_tcp_control(const char *daemon, const char *tcp_daemon) {
    int fd = connect_daemon(daemon);
    if (fd < 0) return 6;
    int tcp = connect_daemon(tcp_daemon);
    if (tcp < 0) { incoming_test_close(fd); return 6; }
    int disconnected = 0, settled = 0, uncertain = 0, tcp_seen = 0;
    fe35_wifi_transport wifi = {.context=&tcp_seen, .tcp_step=observe_tcp};
    wifi_auth_data handoff = {0};
    int result = tcp_control_stream(fd, tcp, NULL, &wifi, 0x2345, &disconnected, &settled, &uncertain,
                                    &handoff);
    printf("FE35_TCP_CONTROL=%d,%d,%d,%d,%d\n", result, disconnected, settled, uncertain, tcp_seen);
    int tcp_closed = incoming_test_close(tcp);
    return incoming_test_close(fd) || tcp_closed ? 7 : 0;
}

int main(int argc, char **argv) {
    if (argc != 4 && (argc != 3 ||
        (strcmp(argv[2], "listener-release") && strcmp(argv[2], "wifi-receive") &&
         strcmp(argv[2], "wifi-close-stages")))) return 2;
#ifdef OPENHC_WINDOWS_SOCKET_TEST
    WSADATA wsa;
    if (WSAStartup(MAKEWORD(2, 2), &wsa)) return 3;
#endif
    int result;
    if (argc == 3 && !strcmp(argv[2], "wifi-close-stages")) result = run_wifi_close_stages();
    else if (argc == 4 && !strcmp(argv[2], "tcp-control")) result = run_tcp_control(argv[1], argv[3]);
    else if (argc == 4 && (!strncmp(argv[3], "wifi-ready-", 11) ||
                           !strcmp(argv[3], "auth-handoff") || !strcmp(argv[3], "auth-commit-failure") ||
                           !strcmp(argv[3], "wifi-begin-failure") || !strcmp(argv[3], "wifi-network-failure")))
        result = run_auth_handoff(argv[1], argv[2], argv[3]);
    else if (argc == 4) result = run_incoming(argv[1], argv[2], argv[3]);
    else result = run_wifi_handoff(argv[1], argv[2]);
#ifdef OPENHC_WINDOWS_SOCKET_TEST
    if (WSACleanup()) return 5;
#endif
    return result;
}
