/* Bounded BTstack daemon query/local-service probes. Wire format checked against Showcase
 * ce9d1d50758f67307deb3f00c901a8e82894930c:
 * platform/daemon/src/{socket_connection.c,daemon.c}, src/btstack_defines.h.
 * No BTstack implementation code is copied. No power/discovery commands sent.
 */
/* Strict C11 on glibc hides POSIX time declarations without this request.
 * Darwin retains its existing SDK feature visibility and socket option. */
#if defined(__linux__) && !defined(_POSIX_C_SOURCE)
#define _POSIX_C_SOURCE 200809L
#endif
#include <errno.h>
#include <fcntl.h>
#ifndef OPENHC_WINDOWS_SOCKET_TEST
#include <poll.h>
#endif
#include <stddef.h>
#include <stdint.h>
#include <limits.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#ifdef OPENHC_WINDOWS_SOCKET_TEST
/* Test-only OS adapter; the protocol/timeout/cleanup implementation below is
 * shared unchanged. Never enabled by device or Simulator production builds. */
#include "../scripts/fe35-windows-socket-test.h"
#else
#include <netinet/in.h>
#include <arpa/inet.h>
#include <sys/socket.h>
#include <sys/un.h>
#include <time.h>
#include <unistd.h>
#endif
#include "fe35-control-bridge.h"
#include "Fe35CleanupCertainty.h"
#include "Fe35InboundStage.h"
#ifdef OHC_DEMO_LOCAL_OWNER
void demo_owner_report_inbound_stage(unsigned stage, const uint8_t rejected_header[2],
                                     const uint8_t packet_meta[OHC_FE35_PACKET_META_SIZE]);
unsigned demo_owner_wifi_readiness_stage(void *context);
#endif

static int query(int fd, uint8_t ocf, uint8_t expected, uint8_t *reply, unsigned size);
static int connect_daemon(const char *path);
static int64_t now_ms(void);
static int guard_ready(const char *run_dir);
static int receive_transport_packet(int fd, uint16_t expected_cid, uint16_t *type,
                                    uint16_t *channel, uint8_t *body, size_t *size,
                                    int64_t deadline, const char *run_dir);
static int transfer_guarded(int fd, uint8_t *buf, size_t size, int sending,
                            int64_t deadline, const char *run_dir);

/* Per-thread scoped binding: cancellation/deadline also interrupt fragmented
 * registration replies. Cleared before cleanup so Stop cannot cancel teardown. */
static _Thread_local fe35_scan_transport *current_scan;
/* Zero for legacy callers. Only enforced while a scan binding is active. */
static _Thread_local int64_t current_original_deadline;
static _Thread_local int scan_ended;
static _Thread_local int auth_strict_exchange;

/* Darwin suppresses SIGPIPE per socket; Linux requires MSG_NOSIGNAL on
 * every send. Never change the process-wide SIGPIPE disposition. */
static int protect_socket_sigpipe(int fd) {
#if defined(__APPLE__)
    int one = 1;
    return setsockopt(fd, SOL_SOCKET, SO_NOSIGPIPE, &one, sizeof(one));
#elif defined(OPENHC_WINDOWS_SOCKET_TEST)
    (void)fd;
    return 0; /* Winsock has no POSIX SIGPIPE; not Darwin protection evidence. */
#elif defined(__linux__)
    (void)fd;
    return 0; /* Both send paths below use MSG_NOSIGNAL. */
#else
#error Unsupported socket SIGPIPE protection platform
#endif
}

static ssize_t send_without_sigpipe(int fd, const void *buffer, size_t size) {
#if defined(__linux__)
    return send(fd, buffer, size, MSG_NOSIGNAL);
#else
    return send(fd, buffer, size, 0);
#endif
}

static int scan_event(const char *kind, int channel) {
    if (!current_scan || scan_ended) return scan_ended ? -1 : 0;
    int result = current_scan->notify(current_scan->context, current_scan->generation,
                                       kind, channel, now_ms());
    if (result) scan_ended = 1;
    return result ? -1 : 0;
}

static int original_cutoff_reached(void) {
    if (!current_original_deadline) return 0;
    int64_t now = now_ms();
    return now < 0 || now >= current_original_deadline;
}

static int scan_poll(void) {
    if (!current_scan) return 0;
    if (scan_ended) return -1;
    if (current_scan->stop_fd >= 0) {
        struct pollfd stop = {current_scan->stop_fd, POLLIN, 0};
        int result = poll(&stop, 1, 0);
        if (result < 0 && errno != EINTR) return scan_event("FAILED", 0), -1;
        if (result > 0) return scan_event("STOP", 0), -1;
    }
    if (original_cutoff_reached() || scan_event("TICK", 0) || original_cutoff_reached()) return -1;
    return 0;
}

static int read_bounded(int fd, uint8_t *buf, size_t size, int64_t deadline) {
    while (size) {
        int64_t now = now_ms();
        if (now < 0 || now >= deadline) return -1;
        struct pollfd p = {fd, POLLIN, 0};
        int ready_count = poll(&p, 1, (int)(deadline - now));
        if (ready_count < 0 && errno == EINTR) continue;
        if (ready_count <= 0 || !(p.revents & (POLLIN | POLLHUP))) return -1;
        ssize_t n = read(fd, buf, size);
        if (n < 0 && errno == EINTR) continue;
        if (n <= 0) return -1;
        buf += n;
        size -= (size_t)n;
    }
    return 0;
}

static int require_input_eof(int fd, int64_t deadline) {
    for (;;) {
        int64_t now = now_ms();
        if (now < 0 || now >= deadline) return -1;
        struct pollfd p = {fd, POLLIN, 0};
        int ready_count = poll(&p, 1, (int)(deadline - now));
        if (ready_count < 0 && errno == EINTR) continue;
        if (ready_count <= 0 || !(p.revents & (POLLIN | POLLHUP))) return -1;
        uint8_t extra;
        ssize_t n = read(fd, &extra, 1);
        if (n < 0 && errno == EINTR) continue;
        return n == 0 ? 0 : -1;
    }
}

static int read_bridge_input(fe35_bridge_input *input) {
    uint8_t record[FE35_BRIDGE_INPUT_MAX]={0};
    size_t used=2;
    memset(input,0,sizeof(*input));
    int64_t started=now_ms();
    if(started<0)goto invalid;
    int64_t deadline=started+3000;
    if(read_bounded(STDIN_FILENO,record,2,deadline) || record[0]!=1 ||
       !record[1] || record[1]>128)goto invalid;
    used+=record[1];
    if(read_bounded(STDIN_FILENO,record+2,record[1],deadline))goto invalid;
    if(memchr(record+2,0,record[1]))goto invalid;
    for(unsigned i=0;i<3;i++) {
        if(used>=sizeof(record) || read_bounded(STDIN_FILENO,record+used,1,deadline))goto invalid;
        uint8_t length=record[used++];
        if(!length || length>64 || length>sizeof(record)-used)goto invalid;
        if(read_bounded(STDIN_FILENO,record+used,length,deadline))goto invalid;
        used+=length;
    }
    if(require_input_eof(STDIN_FILENO,deadline) || !fe35_bridge_input_decode(record,used,input))goto invalid;
    fe35_bridge_input_wipe(record,sizeof(record));return 0;
invalid:
    fe35_bridge_input_wipe(record,sizeof(record));memset(input,0,sizeof(*input));return -1;
}

static int64_t now_ms(void) {
    struct timespec t;
    if (clock_gettime(CLOCK_MONOTONIC, &t) != 0) return -1;
    return (int64_t)t.tv_sec * 1000 + t.tv_nsec / 1000000;
}

static int ready(int fd, short events, int64_t deadline) {
    for (;;) {
        if (scan_poll()) return -1;
        int64_t now = now_ms();
        if (now < 0 || now >= deadline) return -1;
        struct pollfd p = {fd, events, 0};
        int wait = (int)(deadline - now);
        if (current_scan && wait > 20) wait = 20;
        int r = poll(&p, 1, wait);
        if (r < 0 && errno == EINTR) continue;
        if (r == 0 && current_scan) continue;
        if (scan_poll()) return -1;
        return r > 0 && (p.revents & events) ? 0 : -1;
    }
}

static int transfer(int fd, uint8_t *buf, size_t size, int sending, int64_t deadline) {
    while (size) {
        if (ready(fd, sending ? POLLOUT : POLLIN, deadline) != 0) return -1;
        ssize_t n = sending ? send_without_sigpipe(fd, buf, size) : recv(fd, buf, size, 0);
        if (n < 0 && (errno == EINTR || errno == EAGAIN || errno == EWOULDBLOCK)) continue;
        if (n <= 0) return -1;
        buf += n;
        size -= (size_t)n;
    }
    return 0;
}

static unsigned le16(const uint8_t *p) { return p[0] | ((unsigned)p[1] << 8); }

static int command(int fd, uint8_t ocf, const uint8_t *params, size_t size, int64_t deadline) {
    if (size > 255) return -1;
    uint8_t request[264] = {1, 0, 0, 0, 0, 0, ocf, 0xf4, (uint8_t)size};
    request[4] = (uint8_t)(size + 3);
    request[5] = (uint8_t)((size + 3) >> 8);
    if (size) memcpy(request + 9, params, size);
    return transfer(fd, request, size + 9, 1, deadline);
}

#if defined(OPENHC_BTSTACK_TEST) || defined(OPENHC_FE35_SIMULATOR_TEST)
#include "Fe36AuthDiagnostics.h"
#define FE36_IO_FAILURE(reason, code) fe36_diag_io_failure(reason, code)
#define FE36_AUTH_CLOSE_COMMAND fe36_diag_close_command
#define FE36_AUTH_CLOSE_RECEIVE fe36_diag_close_receive
#else
#define FE36_IO_FAILURE(reason, code) -1
#define FE36_AUTH_CLOSE_COMMAND command
#define FE36_AUTH_CLOSE_RECEIVE receive_transport_packet
#endif

static int exchange(int fd, uint8_t ocf, const uint8_t *params, size_t size,
                    uint8_t expected, uint8_t *reply, unsigned expected_size) {
    /* Six-byte LE type/channel/length header, then opcode LE + parameter length.
     * OGF 0x3d -> opcode 0xf400 | OCF.
     */
    int64_t start = now_ms();
    if (start < 0) return -1;
    int64_t deadline = start + 4000;
    if (command(fd, ocf, params, size, deadline)) return -1;
    for (unsigned i = 0; i < 32; ++i) {
        uint8_t header[6], body[1024];
        if (transfer(fd, header, sizeof(header), 0, deadline)) return -1;
        unsigned size = le16(header + 4);
        if (size > sizeof(body)) return -1;
        if (transfer(fd, body, size, 0, deadline)) return -1;
        if (le16(header) != 4) { if (auth_strict_exchange) return -1; continue; }
        if (size < 2 || body[1] != size - 2) return -1;
        if (body[0] != expected) { if (auth_strict_exchange) return -1; continue; }
        if (le16(header + 2) != 0 || size != expected_size) return -1;
        memcpy(reply, body, size);
        return 0;
    }
    return -1;
}

/* Read the controller's own public address while WORKING. The daemon routes
 * ordinary HCI command-complete events to all clients; never print the result.
 */
static int local_bd_addr(const char *path, const char *run_dir, uint8_t address[6]) {
    uint8_t state[3], request[] = {1, 0, 0, 0, 3, 0, 0x09, 0x10, 0};
    int fd = -1, result = -1;
    int64_t start = now_ms();
    if (start < 0 || guard_ready(run_dir)) return -1;
    int64_t deadline = start + 4000;
#ifdef OPENHC_TRANSPORT_TEST_TIMEOUTS
    deadline = start + 150;
#endif
    fd = connect_daemon(path);
    if (fd < 0) goto done;
    if (query(fd, 1, 0x60, state, sizeof(state)) || state[2] != 2) goto done;
    if (transfer_guarded(fd, request, sizeof(request), 1, deadline, run_dir)) goto done;
    for (unsigned i = 0; i < 32; ++i) {
        uint8_t header[6];
        uint16_t type, channel, packet_size;
        uint8_t body[1024];
        if (transfer_guarded(fd, header, sizeof(header), 0, deadline, run_dir)) goto done;
        type = (uint16_t)le16(header);
        channel = (uint16_t)le16(header + 2);
        packet_size = (uint16_t)le16(header + 4);
        if (packet_size > sizeof(body) ||
            transfer_guarded(fd, body, packet_size, 0, deadline, run_dir)) goto done;
        if (type != 4 || channel != 0 || packet_size < 2 || body[0] != 0x0e) continue;
        if (packet_size != 12 || body[1] != 10 || le16(body + 3) != 0x1009 || body[5]) goto done;
        for (unsigned j = 0; j < 6; ++j) address[j] = body[11 - j];
        if (!memcmp(address, "\0\0\0\0\0\0", 6) ||
            !memcmp(address, "\xff\xff\xff\xff\xff\xff", 6)) goto done;
        result = 0;
        break;
    }
done:
    if (fd >= 0) close(fd);
    return result ? 1 : 0;
}

static int transport_local_address(const char *path, const char *run_dir) {
    uint8_t address[6] = {0};
    int result = local_bd_addr(path, run_dir, address);
    if (!result && fwrite(address, 1, sizeof(address), stdout) != sizeof(address)) result = -1;
    memset(address, 0, sizeof(address));
    return result;
}

static int guard_ready(const char *run_dir) {
    char path[FE35_GUARD_MARKER_PATH_SIZE], value[64];
    if (!run_dir || snprintf(path, sizeof(path), "%s/ready", run_dir) >= (int)sizeof(path)) return -1;
    FILE *file = fopen(path, "r");
    if (!file) return -1;
    int ok = fgets(value, sizeof(value), file) && strcmp(value, "READY\n") == 0;
    fclose(file);
    if (!ok) return -1;
    if (snprintf(path, sizeof(path), "%s/result", run_dir) >= (int)sizeof(path)) return -1;
    if (access(path, F_OK) == 0) return -1;
    if (snprintf(path, sizeof(path), "%s" FE35_GUARD_DEADLINE_SUFFIX, run_dir) >= (int)sizeof(path)) return -1;
    file = fopen(path, "r");
    if (!file) return -1;
    long long deadline = 0;
    ok = fscanf(file, "%lld", &deadline) == 1 && deadline > (long long)time(NULL) + 30;
    fclose(file);
    if (!ok) return -1;
    return 0;
}

static int transfer_guarded(int fd, uint8_t *buf, size_t size, int sending,
                            int64_t deadline, const char *run_dir) {
#if defined(OPENHC_BTSTACK_TEST) || defined(OPENHC_FE35_SIMULATOR_TEST)
    fe36_diag_progress_begin(size,sending);
#endif
    while (size) {
        if (scan_poll()) return FE36_IO_FAILURE(FE36_D_CANCEL, 0);
        int64_t now = now_ms();
        if (now < 0 || now >= deadline) return FE36_IO_FAILURE(now<0?FE36_D_OTHER:FE36_D_TIMEOUT, 0);
        int64_t slice = now + (current_scan ? 20 : 2000);
        if (slice > deadline) slice = deadline;
        struct pollfd p = {fd, sending ? POLLOUT : POLLIN, 0};
#if defined(OPENHC_BTSTACK_TEST) || defined(OPENHC_FE35_SIMULATOR_TEST)
        fe36_diag_wait(0,0);
#endif
        int r = poll(&p, 1, (int)(slice - now));
#if defined(OPENHC_BTSTACK_TEST) || defined(OPENHC_FE35_SIMULATOR_TEST)
        fe36_diag_wait(1,r);
#endif
        if (r < 0 && errno == EINTR) continue;
        if (r == 0) continue;
        if (scan_poll()) return FE36_IO_FAILURE(FE36_D_CANCEL, 0);
        if (r < 0 || !(p.revents & (sending ? POLLOUT : POLLIN))) return FE36_IO_FAILURE(FE36_D_OTHER, r<0?errno:0);
        ssize_t n = sending ? send_without_sigpipe(fd, buf, size) : recv(fd, buf, size, 0);
        if (n < 0 && (errno == EINTR || errno == EAGAIN || errno == EWOULDBLOCK)) continue;
        if (n <= 0) return FE36_IO_FAILURE(n==0?FE36_D_EOF:FE36_D_OTHER, n<0?errno:0);
#if defined(OPENHC_BTSTACK_TEST) || defined(OPENHC_FE35_SIMULATOR_TEST)
        if(fe36_diag.reading) fe36_diag.reading->bytes+=(unsigned)n;
#endif
        buf += n;
        size -= (size_t)n;
    }
    (void)run_dir; /* Only the power driver owns guard heartbeat updates. */
#if defined(OPENHC_BTSTACK_TEST) || defined(OPENHC_FE35_SIMULATOR_TEST)
    fe36_diag_progress_end(0,0);
#endif
    return 0;
}

static int send_btstack_packet(int fd, uint16_t type, uint16_t channel,
                               const uint8_t *body, size_t size, int64_t deadline,
                               const char *run_dir) {
    if (size > 1024) return -1;
    uint8_t header[6] = {(uint8_t)type, (uint8_t)(type >> 8),
                         (uint8_t)channel, (uint8_t)(channel >> 8),
                         (uint8_t)size, (uint8_t)(size >> 8)};
    if (transfer_guarded(fd, header, sizeof(header), 1, deadline, run_dir)) return -1;
    return transfer_guarded(fd, (uint8_t *)body, size, 1, deadline, run_dir);
}

/* Pinned BTstack daemon forwards controller events on channel zero. These
 * asynchronous notifications do not advance the Demo connection or handshake.
 * RFCOMM notifications instead use the envelope CID (0x87 through 0x89), or carry
 * their CID in the event (0x83). See hci.c, classic/rfcomm.c and daemon.c. */
static int controller_notification_size(uint8_t event, int demo) {
    switch (event) {
        case 0x03: return 13; /* Connection Complete */
        case 0x04: return 12; /* Connection Request */
        case 0x0f: return 6;  /* Command Status */
        case 0x61: return 3;  /* Number of connections changed */
        case 0x6e: return 2;  /* Stack send notification */
        default: break;
    }
    if (!demo) return 0;
    switch (event) {
        case 0x06: return 5;  /* Authentication Complete (controller, not OpenHC) */
        case 0x08: return 6;  /* Encryption Change */
        case 0x0b: return 13; /* Read Remote Supported Features Complete */
        case 0x12: return 10; /* Role Change */
        case 0x14: return 8;  /* Mode Change */
        case 0x1b: return 5;  /* Max Slots Change */
        case 0x1d: return 7;  /* Connection Packet Type Changed */
        case 0x23: return 15; /* Read Remote Extended Features Complete */
        case 0x38: return 6;  /* Link Supervision Timeout Changed */
        case 0xe0: return 5;  /* GAP Security Level */
        default: return 0;
    }
}

/* Returns 0 for a validated frame, -2 for a rejected frame. notification is
 * set only after consuming a valid process notification; it cannot be mistaken
 * for an application frame or stream state transition. */
static int receive_transport_packet_detail(int fd, uint16_t expected_cid, uint16_t *type,
                                           uint16_t *channel, uint8_t *body, size_t *size,
                                           int64_t deadline, const char *run_dir,
                                           const char **rejection, uint8_t rejected_header[2],
                                           uint16_t notification_cid, uint16_t other_notification_cid, int *notification,
                                           uint8_t packet_meta[OHC_FE35_PACKET_META_SIZE]) {
    uint8_t header[6];
    if (notification) *notification = 0;
#if defined(OPENHC_BTSTACK_TEST) || defined(OPENHC_FE35_SIMULATOR_TEST)
    fe36_diag.stage=1;
#endif
    if (transfer_guarded(fd, header, sizeof(header), 0, deadline, run_dir)) return -1;
    *type = (uint16_t)le16(header);
    *channel = (uint16_t)le16(header + 2);
    *size = le16(header + 4);
    if (packet_meta) {
        memcpy(packet_meta, header, 2);     /* packet type, never channel/CID */
        memcpy(packet_meta + 2, header + 4, 2); /* frame length */
        packet_meta[4] = 0;
        packet_meta[5] = 1; /* event unavailable: 256 */
    }
    if (rejection) *rejection = "INCOMING_PACKET_ENVELOPE_REJECTED";
    if (*size > 1024) return -2;
    if (*type == 7) {
        if ((expected_cid != UINT16_MAX && *channel != expected_cid) || !*channel || *size > 512) return -2;
    } else if (*type == 4 && *channel && (*channel == notification_cid || *channel == other_notification_cid) && *size >= 2 && *size <= 9) {
        /* The pinned BTstack puts these RFCOMM notifications on the channel CID. */
        if (transfer_guarded(fd, body, 2, 0, deadline, run_dir)) return -1;
        if (packet_meta) { packet_meta[4] = body[0]; packet_meta[5] = 0; }
        if (!((body[0] == 0x87 && *size == 3 && body[1] == 1) ||
              (body[0] == 0x88 && *size == 9 && body[1] == 7) ||
              (body[0] == 0x89 && *size == 4 && body[1] == 2))) return -2;
        if (transfer_guarded(fd, body + 2, *size - 2, 0, deadline, run_dir)) return -1;
        if (body[0] == 0x89 && le16(body + 2) != *channel) return -2;
        if (notification) *notification = 1;
        return 0;
    } else if (*type == 4 && *channel == 0 && *size >= 2) {
        uint8_t event_header[2];
#if defined(OPENHC_BTSTACK_TEST) || defined(OPENHC_FE35_SIMULATOR_TEST)
        fe36_diag.stage=2;
#endif
        if (transfer_guarded(fd, event_header, 2, 0, deadline, run_dir)) return -1;
        if (packet_meta) { packet_meta[4] = event_header[0]; packet_meta[5] = 0; }
        if (rejected_header) memcpy(rejected_header, event_header, sizeof(event_header));
        int note_size = (rejection || notification) ?
            controller_notification_size(event_header[0], notification != NULL) : 0;
        if (note_size || ((notification_cid || other_notification_cid) && event_header[0] == 0x83)) {
            int line_status = !note_size;
            if (line_status) note_size = 5;
            if (*size != (size_t)note_size || event_header[1] != note_size - 2) {
                if (rejection) *rejection = "INCOMING_EVENT_LENGTH_REJECTED";
                return -2;
            }
            uint8_t ignored[13];
            memcpy(body, event_header, sizeof(event_header));
            if (transfer_guarded(fd, ignored, *size - 2, 0, deadline, run_dir)) return -1;
            if (line_status) {
                uint16_t cid = (uint16_t)le16(ignored);
                if (!cid || (cid != notification_cid && cid != other_notification_cid)) return -2;
            }
            if (notification) *notification = 1;
            return 0;
        }
        if (rejection) *rejection = "INCOMING_EVENT_CODE_REJECTED";
        if (event_header[0] != 0x60 && event_header[0] != 0x80 &&
            event_header[0] != 0x81 && event_header[0] != 0x82) {
            return -2;
        }
        body[0] = event_header[0];
        body[1] = event_header[1];
        if (rejection) *rejection = "INCOMING_EVENT_LENGTH_REJECTED";
        if (event_header[1] != *size - 2 &&
            !(event_header[0] == 0x80 && *size == 17 && event_header[1] == 16)) return -2;
        if ((event_header[0] == 0x60 && *size != 3) ||
            (event_header[0] == 0x80 && *size != 16 && *size != 17) ||
            (event_header[0] == 0x82 && *size != 11) ||
            (event_header[0] == 0x81 && *size != 4)) return -2;
        /* Private peer correlation only. Neither these addresses nor data are
         * printed. Both incoming/open BTstack events use reversed BD_ADDR. */
#if defined(OPENHC_BTSTACK_TEST) || defined(OPENHC_FE35_SIMULATOR_TEST)
        fe36_diag.stage=3;
#endif
        if (transfer_guarded(fd, body + 2, *size - 2, 0, deadline, run_dir)) {
            return -1;
        }
        return 0;
    } else {
        return -2;
    }
#if defined(OPENHC_BTSTACK_TEST) || defined(OPENHC_FE35_SIMULATOR_TEST)
    fe36_diag.stage=3;
#endif
    return transfer_guarded(fd, body, *size, 0, deadline, run_dir);
}

static int receive_transport_packet(int fd, uint16_t expected_cid, uint16_t *type,
                                    uint16_t *channel, uint8_t *body, size_t *size,
                                    int64_t deadline, const char *run_dir) {
    return receive_transport_packet_detail(fd, expected_cid, type, channel, body, size,
                                           deadline, run_dir, NULL, NULL, 0, 0, NULL, NULL);
}

static int addr_from_text(const char *text, uint8_t reversed[6]) {
    unsigned values[6];
    char tail;
    if (sscanf(text, "%2x:%2x:%2x:%2x:%2x:%2x%c", &values[0], &values[1], &values[2],
               &values[3], &values[4], &values[5], &tail) != 6) return -1;
    for (unsigned i = 0; i < 6; ++i) {
        if (values[i] > 255) return -1;
        reversed[5 - i] = (uint8_t)values[i];
    }
    return 0;
}

static int transport_synthetic(const char *path, const char *address, unsigned server_channel,
                               const char *profile, const char *run_dir) {
    static const uint8_t payload[] = "OPENHC-SYNTHETIC-CONTROL-v1";
    uint8_t address_wire[6], state[3], params[7];
    uint8_t body[1024];
    uint16_t packet_type, channel, cid = 0;
    size_t size;
    int fd = -1, result = 1, opened = 0, disconnected = 0;
    const char *stage = "GUARD";
    if (guard_ready(run_dir) || addr_from_text(address, address_wire) ||
        server_channel < 1 || server_channel > 30 ||
        (strcmp(profile, "auto") && strcmp(profile, "strict") && strcmp(profile, "reference"))) goto done;
    fd = connect_daemon(path);
    if (fd < 0) { stage = "CONNECT"; goto done; }
    stage = "STATE";
    if (query(fd, 1, 0x60, state, sizeof(state)) || state[2] != 2) goto done;
    memcpy(params, address_wire, 6);
    params[6] = (uint8_t)server_channel;
    stage = "CREATE";
    if (command(fd, 0x40, params, sizeof(params), now_ms() + 4000)) goto done;
    stage = "OPEN_EVENT";
    {
        int64_t deadline = now_ms() + 25000;
#ifdef OPENHC_TRANSPORT_TEST_TIMEOUTS
        deadline = now_ms() + 150;
#endif
        for (unsigned n = 0; n < 256; ++n) {
            int received = receive_transport_packet(fd, 0, &packet_type, &channel, body, &size, deadline, run_dir);
            if (received) {
                stage = received == -1 ? "OPEN_EVENT_TIMEOUT_OR_IO" : "OPEN_EVENT_REJECTED";
                goto done;
            }
            if (packet_type != 4 || body[0] != 0x80) continue;
            if (size >= 14 && body[2] == 0) cid = (uint16_t)le16(body + 12);
            int strict = size == 17 && body[1] == 15;
            int reference = size == 17 && body[1] == 16;
            int failed = size == 16 && body[1] == 14 && body[2] != 0;
            if (failed) { stage = "CREATE_FAILED"; goto done; }
            if (!cid || body[2] || body[11] != server_channel || (!strict && !reference) ||
                (!strcmp(profile, "strict") && !strict) ||
                (!strcmp(profile, "reference") && !reference)) { stage = "OPEN_PROFILE"; goto done; }
            opened = 1;
            printf("BTSTACK_OPENED_PROFILE=%s\n", strict ? "strict-17" : "reference-17-len16");
            break;
        }
        if (!opened) { stage = "OPEN_TIMEOUT"; goto done; }
    }
    stage = "SYNTHETIC_SEND";
    if (send_btstack_packet(fd, 7, cid, payload, sizeof(payload) - 1, now_ms() + 4000, run_dir)) goto done;
    stage = "SYNTHETIC_ECHO";
    {
        int64_t deadline = now_ms() + 10000;
#ifdef OPENHC_TRANSPORT_TEST_TIMEOUTS
        deadline = now_ms() + 150;
#endif
#ifdef OPENHC_TRANSPORT_TEST_HEARTBEAT
        deadline = now_ms() + 4000;
#endif
        int echoed = 0;
        for (unsigned n = 0; n < 256; ++n) {
            int received = receive_transport_packet(fd, cid, &packet_type, &channel, body, &size, deadline, run_dir);
            if (received) {
                stage = received == -1 ? "ECHO_TIMEOUT_OR_IO" : "ECHO_EVENT_REJECTED";
                goto done;
            }
            if (packet_type == 4) {
                if (body[0] == 0x81 && le16(body + 2) == cid) { stage = "CLOSED_EARLY"; goto done; }
                continue;
            }
            if (size != sizeof(payload) - 1 || memcmp(body, payload, size)) { stage = "ECHO_MISMATCH"; goto done; }
            echoed = 1;
            break;
        }
        if (!echoed) { stage = "ECHO_TIMEOUT"; goto done; }
    }
    puts("BTSTACK_SYNTHETIC_CONTROL_ECHO_OK");
    result = 0;
    stage = "CLOSE";
done:
    if (fd >= 0 && cid) {
        uint8_t disconnect[] = {(uint8_t)cid, (uint8_t)(cid >> 8), 0};
        if (command(fd, 0x41, disconnect, sizeof(disconnect), now_ms() + 3000) == 0) {
            int64_t deadline = now_ms() + 5000;
#ifdef OPENHC_TRANSPORT_TEST_TIMEOUTS
            deadline = now_ms() + 150;
#endif
            for (unsigned n = 0; n < 128; ++n) {
                if (receive_transport_packet(fd, cid, &packet_type, &channel, body, &size, deadline, run_dir)) break;
                if (packet_type == 4 && body[0] == 0x81 && le16(body + 2) == cid) {
                    disconnected = 1;
                    break;
                }
            }
        }
        if (!disconnected) { result = 1; stage = "CLOSE_UNCONFIRMED"; }
    }
    if (fd >= 0) close(fd); /* Daemon client teardown is the fallback owner cleanup. */
    if (result) printf("BTSTACK_SYNTHETIC_CONTROL_FAILED=%s\n", stage);
    else if (disconnected) puts("BTSTACK_RFCOMM_CLOSE_CONFIRMED");
    return result;
}

static int query(int fd, uint8_t ocf, uint8_t expected, uint8_t *reply, unsigned size) {
    return exchange(fd, ocf, NULL, 0, expected, reply, size);
}

static int connect_daemon(const char *path) {
    int fd = -1;
#ifdef OPENHC_FE35_SIMULATOR_TEST
    if (strncmp(path, "tcp:", 4) == 0) {
        char *end = NULL;
        long port = strtol(path + 4, &end, 10);
        if (!end || *end || port < 1 || port > 65535) return -1;
        struct sockaddr_in tcp_addr;
        memset(&tcp_addr, 0, sizeof(tcp_addr));
        tcp_addr.sin_family = AF_INET;
        tcp_addr.sin_port = htons((uint16_t)port);
        tcp_addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
        fd = socket(AF_INET, SOCK_STREAM, 0);
        if (fd < 0) return -1;
        if (protect_socket_sigpipe(fd)) goto tcp_failed;
        if (fcntl(fd, F_SETFL, O_NONBLOCK) < 0) goto tcp_failed;
        if (connect(fd, (struct sockaddr *)&tcp_addr, sizeof(tcp_addr)) != 0) {
            if (errno != EINPROGRESS) goto tcp_failed;
            struct pollfd p = {fd, POLLOUT, 0};
            if (poll(&p, 1, 2000) <= 0 || !(p.revents & POLLOUT)) goto tcp_failed;
            int error = 0;
            socklen_t error_size = sizeof(error);
            if (getsockopt(fd, SOL_SOCKET, SO_ERROR, &error, &error_size) || error) goto tcp_failed;
        }
        return fd;
tcp_failed:
        close(fd);
        return -1;
    }
#endif
    struct sockaddr_un addr;
    memset(&addr, 0, sizeof(addr));
    addr.sun_family = AF_UNIX;
    if (strlen(path) >= sizeof(addr.sun_path)) return -1;
    memcpy(addr.sun_path, path, strlen(path) + 1);
    fd = socket(AF_UNIX, SOCK_STREAM, 0);
    if (fd < 0) return -1;
    if (protect_socket_sigpipe(fd)) goto failed;
    if (fcntl(fd, F_SETFL, O_NONBLOCK) < 0) goto failed;
    if (connect(fd, (struct sockaddr *)&addr, sizeof(addr)) != 0) {
        if (errno != EINPROGRESS && errno != EAGAIN) goto failed;
        int64_t start = now_ms();
        if (start < 0 || ready(fd, POLLOUT, start + 4000)) goto failed;
        int error = 0;
        socklen_t length = sizeof(error);
        if (getsockopt(fd, SOL_SOCKET, SO_ERROR, &error, &length) || error) goto failed;
    }
    return fd;
failed:
    close(fd);
    return -1;
}

/* Path injection exists only in the separately compiled CI test executable. */
#ifdef OPENHC_BTSTACK_TEST
static int probe(const char *path) {
#else
int openhc_btstack_probe(void) {
    const char *path = "/tmp/BTstack";
#endif
    int fd = -1, result = 1;
    const char *stage = "CONNECT";
    uint8_t version[6], state[3];
    fd = connect_daemon(path);
    if (fd < 0) goto done;
    stage = "VERSION";
    if (query(fd, 4, 0x63, version, sizeof(version))) goto done;
    stage = "STATE";
    if (query(fd, 1, 0x60, state, sizeof(state))) goto done;
    printf("BTSTACK_VERSION=%u.%u\n", version[2], version[3]);
    printf("BTSTACK_REVISION=%u\n", le16(version + 4));
    printf("BTSTACK_STATE=%u\n", state[2]);
    result = 0;
done:
    if (fd >= 0) close(fd);
    if (result) printf("BTSTACK_QUERY_FAILED=%s\n", stage);
    else puts("BTSTACK_QUERY_OK");
    return result;
}

/* Daemon-side registration only. No HCI power lease, discovery or peer traffic.
 * Two transient channels are selected from 16..23; UUIDs are never treated as
 * channel numbers. Do not mutate the persistent channel database.
 */
static uint32_t le32(const uint8_t *p) { return le16(p) | ((uint32_t)le16(p + 2) << 16); }

static size_t service_record(uint8_t *out, uint16_t uuid, uint8_t channel) {
    /* SDP sequence: ServiceClassIDList, ProtocolDescriptorList (L2CAP/RFCOMM),
     * BrowseGroupList. UUID16 is Bluetooth-base UUID compression; not an SPP
     * profile assertion. Daemon adds its own record handle. Ascending attr IDs.
     */
    const uint8_t record[] = {
        0x35, 33,
        0x09, 0, 1, 0x35, 3, 0x19, (uint8_t)(uuid >> 8), (uint8_t)uuid,
        0x09, 0, 4, 0x35, 12,
        0x35, 3, 0x19, 1, 0, 0x35, 5, 0x19, 0, 3, 0x08, channel,
        0x09, 0, 5, 0x35, 3, 0x19, 0x10, 2
    };
    memcpy(out, record, sizeof(record));
    return sizeof(record);
}

static size_t service_record_uuid128(uint8_t *out, const uint8_t uuid[16], uint8_t channel) {
    uint8_t record[] = {
        0x35, 47,
        0x09, 0, 1, 0x35, 17, 0x1c,
        0, 0, 0, 0, 0, 0, 0x10, 0, 0x80, 0, 0, 0x80, 0x5f, 0x9b, 0x34, 0xfb,
        0x09, 0, 4, 0x35, 12,
        0x35, 3, 0x19, 1, 0, 0x35, 5, 0x19, 0, 3, 0x08, channel,
        0x09, 0, 5, 0x35, 3, 0x19, 0x10, 2
    };
    memcpy(record + 8, uuid, 16);
    memcpy(out, record, sizeof(record));
    return sizeof(record);
}

static int open_auth_listener(int fd, const uint8_t uuid[16], uint8_t *channel_out,
                              uint32_t *handle_out) {
    uint8_t reply[7];
    for (uint8_t channel = 16; channel <= 23; ++channel) {
        uint8_t params[] = {channel, 0, 2};
        if (exchange(fd, 0x42, params, sizeof(params), 0x85, reply, 4) || reply[3] != channel) return -1;
        if (reply[2] == 0) {
            *channel_out = channel;
            break;
        }
        if (reply[2] != 0x71) return -1;
    }
    if (!*channel_out) return -1;
    uint8_t record[64];
    size_t record_size = service_record_uuid128(record, uuid, *channel_out);
    if (exchange(fd, 0x30, record, record_size, 0x90, reply, 7) || reply[2]) return -1;
    *handle_out = le32(reply + 3);
    return *handle_out >= 0x10000 ? 0 : -1;
}

#ifdef OHC_DEMO_LOCAL_OWNER
#define OHC_FE35_META_PARAM ,uint8_t packet_meta[OHC_FE35_PACKET_META_SIZE]
#define OHC_FE35_META_ARG(value) ,value
#else
#define OHC_FE35_META_PARAM
#define OHC_FE35_META_ARG(value)
#endif

/* Only FE35 carries data during Wi-Fi. The Demo may still be waiting for
 * the authenticated FE36 CID to close; its caller handles that event. */
static int receive_wifi_packet(int fd,uint16_t cid,uint16_t *type,uint16_t *channel,
    uint8_t *body,size_t *size,int64_t deadline,const char *dir OHC_FE35_META_PARAM) {
#if defined(OHC_DEMO_LOCAL_OWNER) || defined(OPENHC_BTSTACK_TEST) || defined(OPENHC_FE35_SIMULATOR_TEST)
    /* A notification returns to the poll loop immediately so a ready TCP
     * connection never waits for a second Bluetooth packet. */
    int note=0;
    int rc=receive_transport_packet_detail(fd,UINT16_MAX,type,channel,body,size,
        deadline,dir,NULL,NULL,cid,0,&note,
#ifdef OHC_DEMO_LOCAL_OWNER
        packet_meta
#else
        NULL
#endif
        );
    return rc ? rc : note;
#else
    (void)cid;
    return receive_transport_packet(fd,UINT16_MAX,type,channel,body,size,deadline,dir);
#endif
}

/* Each wait already limits the packet count; retain the original RFCOMM fragments. */
enum {
    WIFI_AUTH_BARRIER_PACKETS = 32,
#ifdef OHC_DEMO_LOCAL_OWNER
    WIFI_AUTH_QUEUED_PACKETS = WIFI_AUTH_BARRIER_PACKETS
#else
    WIFI_AUTH_CLOSE_PACKETS = 64,
    WIFI_AUTH_QUEUED_PACKETS = WIFI_AUTH_CLOSE_PACKETS + WIFI_AUTH_BARRIER_PACKETS
#endif
};
typedef struct {
    size_t size;
    uint8_t bytes[512];
} wifi_auth_fragment;
typedef struct {
    uint16_t mtu;
    size_t count;
    wifi_auth_fragment fragments[WIFI_AUTH_QUEUED_PACKETS];
#ifdef OHC_DEMO_LOCAL_OWNER
    uint16_t auth_cid;
    uint16_t auth_mtu;
    int *auth_disconnected;
#endif
} wifi_auth_data;

#ifdef OHC_DEMO_LOCAL_OWNER
static bool take_wifi_auth_closed(wifi_auth_data *handoff,uint16_t type,uint16_t channel,
                                  const uint8_t *body,size_t size) {
    if(!handoff || !handoff->auth_cid || *handoff->auth_disconnected ||
        type!=4 || channel || size!=4 || body[0]!=0x81 || le16(body+2)!=handoff->auth_cid) return false;
    *handoff->auth_disconnected=1;
    return true;
}

/* At final teardown either owned CID may close first. Repeated receipts for
 * those same CIDs leave the state unchanged; nothing else is a receipt. */
static bool record_wifi_cleanup_closed(uint16_t type,uint16_t channel,const uint8_t *body,
                                       size_t size,uint16_t cid,int *closed,
                                       uint16_t auth_cid,int *auth_closed) {
    if(type!=4 || channel || size!=4 || body[0]!=0x81) return false;
    uint16_t reported=(uint16_t)le16(body+2);
    if(reported && reported==cid) *closed=1;
    else if(reported && reported==auth_cid) *auth_closed=1;
    else return false;
    return true;
}
#endif

#if defined(OHC_DEMO_LOCAL_OWNER) || defined(OPENHC_BTSTACK_TEST) || defined(OPENHC_FE35_SIMULATOR_TEST)
static int hold_wifi_auth_fragment(wifi_auth_data *early, const uint8_t *body, size_t size) {
    if(!size || size>early->mtu || early->count>=sizeof(early->fragments)/sizeof(early->fragments[0])) return -1;
    wifi_auth_fragment *fragment=&early->fragments[early->count++];
    fragment->size=size;
    memcpy(fragment->bytes,body,size);
    return 0;
}

#ifndef OHC_DEMO_LOCAL_OWNER
static int wait_wifi_auth_close(int fd,const char *dir,uint16_t auth_cid,uint16_t control_cid,
    uint8_t *packet_meta,wifi_auth_data *early) {
    int64_t deadline=now_ms()+4000;
    for(unsigned i=0;i<WIFI_AUTH_CLOSE_PACKETS;i++) {
        uint8_t body[1024];uint16_t type,channel;size_t size;
        int notification=0;
        int rc=receive_transport_packet_detail(fd,control_cid,&type,&channel,body,&size,
            deadline,dir,NULL,NULL,auth_cid,control_cid,&notification,packet_meta);
        if(rc) return rc;
        if(notification) continue;
        if(type==4 && body[0]==0x81 && le16(body+2)==auth_cid) return 0;
        if(type==7 && channel==control_cid && !hold_wifi_auth_fragment(early,body,size)) continue;
        return -2;
    }
    return -1;
}
#endif
#endif

static int listener_barrier(int fd,uint16_t control_cid,wifi_auth_data *early) {
#if defined(OHC_DEMO_LOCAL_OWNER) || defined(OPENHC_BTSTACK_TEST) || defined(OPENHC_FE35_SIMULATOR_TEST)
    if(control_cid) {
        int64_t deadline=now_ms()+4000;
        uint8_t body[1024];uint16_t type,channel;size_t size;
        if(command(fd,1,NULL,0,deadline))return -1;
        for(unsigned i=0;i<WIFI_AUTH_BARRIER_PACKETS;i++) {
            int rc=receive_wifi_packet(fd,control_cid,&type,&channel,body,&size,deadline,NULL OHC_FE35_META_ARG(NULL));
            if(rc<0)return -1;
            if(rc>0)continue;
#ifdef OHC_DEMO_LOCAL_OWNER
            if(take_wifi_auth_closed(early,type,channel,body,size))continue;
#endif
            if(type==7 && channel==control_cid && early && !hold_wifi_auth_fragment(early,body,size)) continue;
            if(type==4 && !channel && size==3 && body[0]==0x60 && body[2]==2) return 0;
            return -1;
        }
        return -1;
    }
#else
    (void)control_cid;(void)early;
#endif
    uint8_t barrier[3];
    return query(fd,1,0x60,barrier,sizeof(barrier));
}

static int close_auth_listener(int fd, uint8_t channel, uint32_t handle, int *failure_stage,
                               uint16_t control_cid, wifi_auth_data *early) {
    int64_t deadline = now_ms() + 4000;
    if (handle) {
        uint8_t params[] = {(uint8_t)handle, (uint8_t)(handle >> 8),
                            (uint8_t)(handle >> 16), (uint8_t)(handle >> 24)};
        if (command(fd, 0x31, params, sizeof(params), deadline)) {
            if (failure_stage && !*failure_stage) *failure_stage = 1;
            return -1;
        }
    }
    if (channel) {
        uint8_t params[] = {channel, 0};
        if (command(fd, 0x43, params, sizeof(params), deadline)) {
            if (failure_stage && !*failure_stage) *failure_stage = 2;
            return -1;
        }
    }
    if (channel || handle) {
        if (listener_barrier(fd,control_cid,early)) {
            if (failure_stage && !*failure_stage) *failure_stage = 3;
            return -1;
        }
    }
    return 0;
}

static int dispatch_bridge_batch(int fd, uint16_t cid, uint16_t mtu, fe35_bridge_handle bridge,
                                 fe35_bridge_batch batch, uint8_t *auth_channel,
                                 uint32_t *auth_handle, uint8_t auth_uuid[16],
                                 int64_t deadline, const char *run_dir, bool *preauth_wifi_busy_written) {
    size_t count = fe35_bridge_event_count(batch);
    int result = (!mtu || mtu>512) ? -1 : 0;
    if (count > FE35_BRIDGE_MAX_EVENTS) result = -1;
    for (size_t i = 0; !result && i < count; ++i) {
        fe35_bridge_event event;
        if (fe35_bridge_copy_event(batch, i, &event)) { result = -1; break; }
        if (strcmp(event.kind, "SEND_FRAME") == 0) {
            if (!event.frame_size || event.frame_size > FE35_BRIDGE_MAX_FRAME) result = -1;
            for (size_t offset = 0; !result && offset < event.frame_size;) {
                size_t part = event.frame_size - offset;
                if (part > mtu) part = mtu;
                if (send_btstack_packet(fd, 7, cid, event.frame + offset, part, deadline, run_dir)) result = -1;
                offset += part;
            }
            /* Count only a complete write to the local BTstack socket, not peer receipt. */
            if (!result && preauth_wifi_busy_written && event.channel == OHC_FE35_SEND_PREAUTH_WIFI_BUSY)
                *preauth_wifi_busy_written = true;
        } else if (strcmp(event.kind, "OPEN_AUTH_LISTENER") == 0) {
            if (event.uuid_size != 16 || *auth_channel || *auth_handle) { result = -1; }
            else {
                memcpy(auth_uuid, event.uuid, 16);
                if (open_auth_listener(fd, auth_uuid, auth_channel, auth_handle)) result = -1;
                else {
                    fe35_bridge_batch ready = fe35_bridge_listener_ready(bridge, *auth_channel);
                    if (!ready) result = -1;
                    else {
                        result = dispatch_bridge_batch(fd, cid, mtu, bridge, ready, auth_channel,
                            auth_handle, auth_uuid, deadline, run_dir, preauth_wifi_busy_written);
                        fe35_bridge_release_batch(ready);
                    }
                }
            }
        } else if (strcmp(event.kind, "CLOSE_AUTH_LISTENER") == 0) {
            if (close_auth_listener(fd, *auth_channel, *auth_handle, NULL, 0, NULL)) result = -1;
            else { *auth_channel = 0; *auth_handle = 0; memset(auth_uuid, 0, 16); }
        } else if (strncmp(event.kind, "ERROR", 5) == 0 ||
                   strcmp(event.kind, "CONTROL_ABORTED") == 0 ||
                   strcmp(event.kind, "CLOSED") == 0) {
            result = -1;
        } else if (strcmp(event.kind, "HANDSHAKE_COMPLETED") != 0 &&
                   strcmp(event.kind, "IGNORED") != 0 &&
                   strcmp(event.kind, "INPUT_DISCARDED") != 0 &&
                   strcmp(event.kind, "SOCKET_REQUEST_REJECTED") != 0) {
            result = -1;
        }
        memset(&event, 0, sizeof(event));
    }
    return result;
}

/* Bounded FE35 control path: accept one RFCOMM stream, pass data through the
 * public Kotlin/Native bridge, then explicitly release owned services/CID.
 * Peer addresses, session bytes, UUIDs, and key material are never logged.
 */
typedef struct {
    int fd; uint16_t cid, mtu; int64_t deadline; const char *run_dir;
} auth_writer;
static int auth_send(void *context,const uint8_t *bytes,size_t size) {
    auth_writer *w=context;
#if defined(OPENHC_BTSTACK_TEST) || defined(OPENHC_FE35_SIMULATOR_TEST)
    fe36_diag_send_begin(size);
    if(!bytes || !size || size>4096 || !w->cid || !w->mtu || w->mtu>512) return fe36_diag_send_end(-1,size);
#else
    if(!bytes || !size || size>4096 || !w->cid || !w->mtu || w->mtu>512) return -1;
#endif
    for(size_t at=0;at<size;) {
        size_t n=size-at; if(n>w->mtu) n=w->mtu;
#if defined(OPENHC_BTSTACK_TEST) || defined(OPENHC_FE35_SIMULATOR_TEST)
        if(scan_poll()) {
            fe36_diag.io_reason=FE36_D_CANCEL;
            return fe36_diag_send_end(-1,size);
        }
        if(send_btstack_packet(w->fd,7,w->cid,bytes+at,n,w->deadline,w->run_dir)) return fe36_diag_send_end(-1,size);
        ++fe36_diag.fragments;
#else
        if(scan_poll() || send_btstack_packet(w->fd,7,w->cid,bytes+at,n,w->deadline,w->run_dir)) return -1;
#endif
        at+=n;
    }
#if defined(OPENHC_BTSTACK_TEST) || defined(OPENHC_FE35_SIMULATOR_TEST)
    int result=scan_poll();
    if(result) fe36_diag.io_reason=FE36_D_CANCEL;
    return fe36_diag_send_end(result,size);
#else
    return scan_poll();
#endif
}
/* No packet=JSON assumption: every byte is copied into the Native framer. A
 * single accepted incarnation (1) is scoped to this stack invocation and
 * captured common generation; reusable daemon CIDs are never authority. */
static int auth_stream(int fd,const char *run_dir,fe36_auth_transport *auth,
    fe35_bridge_handle bridge,uint16_t control_cid,uint16_t control_mtu,uint8_t *listener,uint32_t *listener_handle,
    uint8_t uuid[16],const uint8_t peer[6],uint16_t acl,
    uint16_t *auth_cid,
#ifdef OHC_DEMO_LOCAL_OWNER
    uint16_t *negotiated_auth_mtu,
#endif
    int *auth_opened,int *auth_disconnected,int *control_disconnected,int *uncertain,
    const char **stage,uint8_t *packet_meta,bool *preauth_wifi_busy_written) {
    uint8_t body[1024]; uint16_t type,channel,mtu=0; size_t size;
    int connected=0; int64_t start=now_ms(),last=start,deadline=start+30000;
#ifdef OPENHC_TRANSPORT_TEST_TIMEOUTS
    deadline=start+2500;
#endif
    auth_writer writer={fd,0,0,deadline,run_dir};
#if defined(OHC_DEMO_LOCAL_OWNER) || defined(OPENHC_BTSTACK_TEST) || defined(OPENHC_FE35_SIMULATOR_TEST)
    *stage="AUTH_WAIT_INCOMING";
#else
    (void)stage;(void)packet_meta;
#endif
    for(unsigned packets=0;packets<4096;packets++) {
        int64_t now=now_ms();
        if(now<last || now>=deadline || scan_poll()) return -1;
        last=now;
        if(connected && auth->step(auth->context,FE36_IO_TICK,1,NULL,0,now,auth_send,&writer)<0) return -1;
#if defined(OHC_DEMO_LOCAL_OWNER) || defined(OPENHC_BTSTACK_TEST) || defined(OPENHC_FE35_SIMULATOR_TEST)
        int notification=0;
        int received=receive_transport_packet_detail(fd,UINT16_MAX,&type,&channel,body,&size,
            deadline,run_dir,NULL,NULL,control_cid,*auth_cid,&notification,packet_meta);
        if(received==-2) {
            *stage=connected?"AUTH_DATA_PACKET_REJECTED":
                (*auth_cid?"AUTH_OPEN_PACKET_REJECTED":"AUTH_INCOMING_PACKET_REJECTED");
        }
        if(received) return -1;
        if(notification) continue;
#else
        if(receive_transport_packet(fd,UINT16_MAX,&type,&channel,body,&size,deadline,run_dir)) return -1;
#endif
        if(type==4) {
            if(body[0]==0x82) {
                /* Unknown/duplicate/control-CID reuse/other peer never accepted. */
                uint16_t candidate=(uint16_t)le16(body+9);
                if(*auth_cid || body[8]!=*listener || !candidate || candidate==control_cid ||
                    memcmp(body+2,peer,6)) { *uncertain=1; return -1; }
                *auth_cid=candidate;
#if defined(OHC_DEMO_LOCAL_OWNER) || defined(OPENHC_BTSTACK_TEST) || defined(OPENHC_FE35_SIMULATOR_TEST)
                *stage="AUTH_WAIT_OPEN";
#endif
                uint8_t params[]={(uint8_t)candidate,(uint8_t)(candidate>>8)};
                if(command(fd,0x44,params,sizeof(params),deadline)) return -1;
            } else if(body[0]==0x80) {
                if(connected || (size==17 && (!*auth_cid || le16(body+12)!=*auth_cid))) *uncertain=1;
                if(!*auth_cid || connected || size!=17 || body[2] || body[11]!=*listener ||
                    le16(body+12)!=*auth_cid || body[16]!=1 || memcmp(body+3,peer,6) ||
                    le16(body+9)!=acl || !(mtu=(uint16_t)le16(body+14)) || mtu>512) return -1;
                *auth_opened=connected=1; writer.cid=*auth_cid; writer.mtu=mtu;
#ifdef OHC_DEMO_LOCAL_OWNER
                if(negotiated_auth_mtu) *negotiated_auth_mtu=mtu;
#endif
#if defined(OHC_DEMO_LOCAL_OWNER) || defined(OPENHC_BTSTACK_TEST) || defined(OPENHC_FE35_SIMULATOR_TEST)
                *stage="AUTH_EXCHANGE";
#endif
                if(auth->step(auth->context,FE36_IO_CONNECTED,1,NULL,0,now_ms(),auth_send,&writer)) return -1;
            } else if(body[0]==0x81) {
                if(le16(body+2)!=control_cid && (!*auth_cid || le16(body+2)!=*auth_cid)) *uncertain=1;
                if(le16(body+2)==control_cid) *control_disconnected=1;
                if(*auth_cid && le16(body+2)==*auth_cid) *auth_disconnected=1;
                /* Reference WirelessReceiverSession: before WiFi, FE35 close is
                 * fatal even during authentication. This slice has no WiFi. */
                return -1;
            } else return -1;
        } else {
            if(channel==control_cid) {
                fe35_bridge_batch batch=fe35_bridge_feed(bridge,body,size);
                if(!batch) return -1;
                int failed=dispatch_bridge_batch(fd,control_cid,control_mtu,bridge,batch,listener,
                    listener_handle,uuid,deadline,run_dir,preauth_wifi_busy_written);
                fe35_bridge_release_batch(batch);memset(body,0,sizeof(body));
                if(failed) *uncertain=1;
                if(failed || !*listener) return -1;
                continue;
            }
            if(!connected || channel!=*auth_cid || !size || size>mtu) {
                if(channel!=*auth_cid) *uncertain=1;
                return -1;
            }
            int step=auth->step(auth->context,FE36_IO_DATA,1,body,size,now_ms(),auth_send,&writer);
            memset(body,0,sizeof(body));
            if(step<0 || scan_poll()) return -1;
            if(step==1) return 0;
        }
    }
    return -1;
}
/* All effects stay on the existing synchronous transport worker. Provider only supplies an
 * already owned listener/config; no radio configuration or detached lease is introduced. */
static int wifi_batch(int fd,uint16_t cid,uint16_t mtu,fe35_bridge_batch batch,
                       int *listen_requested,int *wait_tcp,int *accepted,int *valid_request,
                       int *response_sent,int64_t deadline,const char *dir) {
    if(!batch) return -1;
    int failed=0;size_t count=fe35_bridge_event_count(batch);
    if(count>FE35_BRIDGE_MAX_EVENTS) failed=1;
    for(size_t i=0;!failed && i<count;i++) {
        fe35_bridge_event e;
        if(fe35_bridge_copy_event(batch,i,&e)) {failed=1;break;}
        if(!strcmp(e.kind,"SEND_FRAME") || !strcmp(e.kind,"WIFI_CHANNEL_ACCEPT_RESPONSE")) {
            if(!e.frame_size || e.frame_size>FE35_BRIDGE_MAX_FRAME) failed=1;
            for(size_t at=0;!failed && at<e.frame_size;) {
                size_t n=e.frame_size-at;if(n>mtu)n=mtu;
                if(scan_poll() || send_btstack_packet(fd,7,cid,e.frame+at,n,deadline,dir)) failed=1;
                at+=n;
            }
            /* The bridge marks only a parsed channel-3 acceptance as this event. A generic
             * SEND_FRAME can be a refusal or another control message and is not evidence. */
            if(!failed && !strcmp(e.kind,"WIFI_CHANNEL_ACCEPT_RESPONSE")) {
                *valid_request=1;
                *response_sent=1;
            }
        } else if(!strcmp(e.kind,"WIFI_LISTEN")) *listen_requested=1;
        else if(!strcmp(e.kind,"WIFI_WAIT_TCP")) *wait_tcp=1;
        else if(!strcmp(e.kind,"TCP_CONTROL_ACCEPTED")) *accepted=1;
        else if(!strcmp(e.kind,"WIFI_NETWORK_REQUESTED")) {
            *valid_request=1;
#ifdef OPENHC_FE35_SIMULATOR_TEST
            puts("BTSTACK_WIFI_NETWORK_PENDING");fflush(stdout);
#endif
        } else if(strcmp(e.kind,"IGNORED_FRAME")) failed=1;
        memset(&e,0,sizeof(e));
    }
    fe35_bridge_release_batch(batch);return failed?-1:0;
}
/* Owned TCP stays on this worker and uses the existing owner poll, not a fresh lease.
 * Batches are fully bounded; all writes handle partial progress/EAGAIN and cancellation. */
static int tcp_control_batch(int tcp,fe35_bridge_batch batch,int *ended) {
    if(!batch) return -1;
    int failed=0;size_t count=fe35_bridge_event_count(batch);
    if(count>FE35_BRIDGE_MAX_EVENTS) failed=1;
    for(size_t i=0;!failed && i<count;i++) {
        fe35_bridge_event e;
        if(fe35_bridge_copy_event(batch,i,&e)) {failed=1;break;}
        if(!strcmp(e.kind,"SEND_FRAME")) {
            if(!e.frame_size || e.frame_size>FE35_BRIDGE_MAX_FRAME) failed=1;
            for(size_t at=0;!failed && at<e.frame_size;) {
                if(scan_poll()) {failed=1;break;}
                struct pollfd p={tcp,POLLOUT,0};int ready=poll(&p,1,20);
                if(ready<0) {if(errno==EINTR)continue;failed=1;break;}
                if(!ready) continue;
                if(!(p.revents&POLLOUT) || (p.revents&(POLLERR|POLLHUP|POLLNVAL))) {failed=1;break;}
                ssize_t n=send_without_sigpipe(tcp,e.frame+at,e.frame_size-at);
                if(n<0 && (errno==EINTR || errno==EAGAIN || errno==EWOULDBLOCK)) continue;
                if(n<=0) {failed=1;break;}
                at+=(size_t)n;
            }
        } else if(!strcmp(e.kind,"TCP_DISCONNECT")) *ended=1;
        else if(!strcmp(e.kind,"TCP_CONTROL_DETACHED")) *ended=2;
        else if(strcmp(e.kind,"HANDSHAKE_COMPLETED") && strcmp(e.kind,"SOCKET_REQUEST_REJECTED") &&
                strcmp(e.kind,"IGNORED_FRAME")) failed=1;
        memset(&e,0,sizeof(e));
    }
    fe35_bridge_release_batch(batch);return failed?-1:0;
}
static int tcp_control_stream(int fd,int tcp,const char *dir,fe35_wifi_transport *wifi,
                              uint16_t cid,int *disconnected,int *settled,int *uncertain
#ifdef OHC_DEMO_LOCAL_OWNER
                              ,wifi_auth_data *handoff
#endif
                              ) {
    int ended=0,control_detached=0;
    if(scan_poll() || tcp_control_batch(tcp,wifi->tcp_step(wifi->context,tcp,NULL,0,now_ms()),&ended)) return -1;
#ifdef OPENHC_FE35_SIMULATOR_TEST
    puts("BTSTACK_WIFI_LIVE_CONTROL_STARTED");fflush(stdout);
#endif
    for(;;) {
        if(scan_poll()) return -1;
        if(tcp_control_batch(tcp,wifi->tcp_step(wifi->context,tcp,NULL,0,now_ms()),&ended)) return -1;
        if(ended==1)return 0;
        if(ended==2) {
            if(shutdown(tcp,SHUT_RDWR) && errno!=ENOTCONN)return -1;
            control_detached=1;ended=0;
        }
        struct pollfd p[2]={{fd,POLLIN,0},{control_detached?-1:tcp,POLLIN,0}};
        int ready=poll(p,2,20);if(ready<0) {if(errno==EINTR)continue;return -1;}
        /* The daemon and original owner still have priority over simultaneous TCP input. */
        if(p[0].revents) {
            uint8_t body[1024];uint16_t type,channel;size_t size;
            int64_t deadline=now_ms()+4000;
            int rc=*disconnected ? receive_transport_packet(fd,UINT16_MAX,&type,&channel,body,&size,deadline,dir) :
                receive_wifi_packet(fd,cid,&type,&channel,body,&size,deadline,dir OHC_FE35_META_ARG(NULL));
            if(rc<0) {*uncertain=1;return -1;}
            if(rc>0 && !channel && body[0]==0x83) continue;
#ifdef OHC_DEMO_LOCAL_OWNER
            if(!rc && take_wifi_auth_closed(handoff,type,channel,body,size))continue;
#endif
            /* Pinned WirelessReceiverSession: remote FE35 close after phoneOnWifi is
             * settled. Keep TCP and lease; do not proactively close FE35 on join. */
            if(!rc && type==4 && channel==0 && size==4 && body[0]==0x81 && le16(body+2)==cid && !*disconnected) {
                *disconnected=1;*settled=1;continue;
            }
            memset(body,0,sizeof(body));*uncertain=1;return -1;
        }
        if(p[1].revents) {
            if(scan_poll()) return -1;
            uint8_t body[4096];ssize_t n=recv(tcp,body,sizeof(body),0);
            if(n<0 && (errno==EINTR || errno==EAGAIN || errno==EWOULDBLOCK)) continue;
            if(n<0) return -1;
            if(!n) {
                /* EOF may retire Nearby only after the authenticated business20
                 * listener has actually answered. The common session decides;
                 * absent/legacy implementations fail closed on this sentinel. */
                ended=0;
                if(tcp_control_batch(tcp,wifi->tcp_step(wifi->context,tcp,NULL,SIZE_MAX,now_ms()),&ended) || ended!=2) return -1;
                if(shutdown(tcp,SHUT_RDWR) && errno!=ENOTCONN)return -1;
                control_detached=1;ended=0;continue;
            }
            int failed=tcp_control_batch(tcp,wifi->tcp_step(wifi->context,tcp,body,(size_t)n,now_ms()),&ended);
            memset(body,0,sizeof(body));
            if(failed || scan_poll()) return -1;
            if(ended==1) return 0; /* ACK written before final close and typed cleanup. */
            if(ended==2) {
                if(shutdown(tcp,SHUT_RDWR) && errno!=ENOTCONN)return -1;
                control_detached=1;ended=0;
            }
        }
    }
}
static int wifi_failure(const char **stage,const char *failure) {
    if(stage) *stage=failure;
    return -1;
}

static const char *wifi_fe35_closed_stage(int wants_listen,int reported_listen,
                                           int wait_tcp,int listener_readable,unsigned network_stage) {
    if(!wait_tcp && !wants_listen) {
        /* The append-only stage table keeps all network readiness results together. */
        if(network_stage>=ohc_fe35_inbound_stage_code("WIFI_BRIDGE_ADDRESS_NOT_READY") &&
           network_stage<=ohc_fe35_inbound_stage_code("WIFI_BRIDGE_INTERFACE_CHANGED")) {
            return ohc_fe35_inbound_stages[network_stage];
        }
    }
    if(!wants_listen) return "WIFI_FE35_CLOSED_BEFORE_LISTEN";
    if(reported_listen && !wait_tcp) return "WIFI_FE35_CLOSED_LISTENING";
    if(wait_tcp && listener_readable) return "WIFI_FE35_CLOSED_TCP_READY";
    if(wait_tcp) return "WIFI_FE35_CLOSED_TCP_WAIT";
    return "WIFI_FE35_CLOSED_LISTEN_REQUESTED";
}

static const char *wifi_fe35_negotiation_stage(int valid_request,int response_sent,
                                             bool preauth_wifi_busy_written,bool post_auth_control_data) {
    if(response_sent) return "WIFI_NETWORK_READY_CONFIRMATION_MISSING";
    if(valid_request) return "WIFI_NETWORK_READY_NEGOTIATION";
    if(preauth_wifi_busy_written) return "WIFI_NETWORK_READY_PREAUTH_BUSY_NO_REQUEST";
    return post_auth_control_data ? "WIFI_NETWORK_READY_CONTROL_NO_REQUEST" : "WIFI_NETWORK_READY_NO_CONTROL_DATA";
}

#ifdef OHC_DEMO_LOCAL_OWNER
static const char *wifi_fe35_other_channel_stage(uint16_t channel, const wifi_auth_data *early) {
    if (!early || !early->auth_cid || channel != early->auth_cid) return "WIFI_FE35_OTHER_CHANNEL";
    return early->auth_disconnected && *early->auth_disconnected
        ? "WIFI_FE35_AUTH_CHANNEL_CLOSED" : "WIFI_FE35_AUTH_CHANNEL_ACTIVE";
}
#endif

static int wifi_stream(int fd,const char *dir,fe35_bridge_handle bridge,fe35_wifi_transport *wifi,
                         uint16_t cid,uint16_t mtu,int *tcp,int *disconnected,int *settled,int *uncertain,
                         wifi_auth_data *early,bool preauth_wifi_busy_written,const char **stage
                         OHC_FE35_META_PARAM) {
    int listener=-1,wants_listen=0,wait_tcp=0,accepted=0,reported_listen=0;
    int valid_request=0,response_sent=0;
    bool post_auth_control_data=false;
    size_t next_fragment=0;
    uint32_t peer=0;
    int64_t last=now_ms();
    if(wifi_batch(fd,cid,mtu,wifi->step(wifi->context,FE35_WIFI_BEGIN,bridge,last,-1,&listener,&peer),
        &wants_listen,&wait_tcp,&accepted,&valid_request,&response_sent,last+4000,dir)) return wifi_failure(stage,"WIFI_BEGIN");
    for(unsigned iterations=0;iterations<20000;iterations++) {
        int64_t now=now_ms();
        if(now<last || scan_poll()) return wifi_failure(stage,wait_tcp ? "WIFI_TCP_WAIT" : "WIFI_NEGOTIATION");
        last=now;
        if(wifi_batch(fd,cid,mtu,fe35_bridge_tick(bridge,now),&wants_listen,&wait_tcp,&accepted,&valid_request,&response_sent,now+4000,dir))
            return wifi_failure(stage,"WIFI_NEGOTIATION");
        if(wifi_batch(fd,cid,mtu,wifi->step(wifi->context,FE35_WIFI_NETWORK,bridge,now,-1,&listener,&peer),
            &wants_listen,&wait_tcp,&accepted,&valid_request,&response_sent,now+4000,dir)) return wifi_failure(stage,"WIFI_NETWORK");
        if(wants_listen && !reported_listen) {
            reported_listen=1;
            if(wifi_batch(fd,cid,mtu,wifi->step(wifi->context,FE35_WIFI_LISTEN,bridge,now,-1,&listener,&peer),
                &wants_listen,&wait_tcp,&accepted,&valid_request,&response_sent,now+4000,dir)) return wifi_failure(stage,"WIFI_LISTEN");
            if(listener<0) return wifi_failure(stage,"WIFI_LISTEN");
        }
        struct pollfd p[2]={{fd,POLLIN,0},{wait_tcp?listener:-1,POLLIN,0}};
        bool replaying=early && next_fragment<early->count;
        if(!replaying && poll(p,2,20)<0) {
            if(errno==EINTR)continue;
            return wifi_failure(stage,wait_tcp ? "WIFI_TCP_WAIT" : "WIFI_NEGOTIATION");
        }
        /* Drain earlier RFCOMM bytes first. Bluetooth still wins over a ready TCP accept. */
        if(replaying || p[0].revents) {
            uint8_t body[1024],*data=body;
            uint16_t type,channel;size_t size;
            if(replaying) {
                wifi_auth_fragment *fragment=&early->fragments[next_fragment++];
                data=fragment->bytes;size=fragment->size;
            } else {
                int rc=receive_wifi_packet(fd,cid,&type,&channel,body,&size,now+4000,dir OHC_FE35_META_ARG(packet_meta));
#ifdef OHC_DEMO_LOCAL_OWNER
                if(rc<0) {
                    if(rc!=-2) return wifi_failure(stage,"WIFI_FE35_IO");
                    if(type==7) return wifi_failure(stage,!channel ? "WIFI_FE35_PACKET_CHANNEL_REJECTED" :
                        (size>512 ? "WIFI_FE35_PACKET_LENGTH_REJECTED" : "WIFI_FE35_PACKET_REJECTED"));
                    if(type==4) return wifi_failure(stage,"WIFI_FE35_EVENT_REJECTED");
                    return wifi_failure(stage,"WIFI_FE35_PACKET_TYPE_REJECTED");
                }
#else
                if(rc<0) return wifi_failure(stage,rc==-2 ? "WIFI_FE35_PACKET_REJECTED" : "WIFI_FE35_IO");
#endif
                if(rc>0)continue;
                if(type==4) {
#ifdef OHC_DEMO_LOCAL_OWNER
                    if(take_wifi_auth_closed(early,type,channel,body,size))continue;
#endif
                    if(body[0]==0x81 && le16(body+2)==cid) {
                        *disconnected=1;
#ifdef OHC_DEMO_LOCAL_OWNER
                        const unsigned network_stage=demo_owner_wifi_readiness_stage(wifi->context);
#else
                        const unsigned network_stage=0;
#endif
                        const char *closed=wifi_fe35_closed_stage(wants_listen,reported_listen,
                            wait_tcp,(p[1].revents&POLLIN)!=0,network_stage);
                        if(!strcmp(closed,"WIFI_NETWORK_READY_NEGOTIATION"))
                            closed=wifi_fe35_negotiation_stage(valid_request,response_sent,
                                preauth_wifi_busy_written,post_auth_control_data);
                        return wifi_failure(stage,closed); /* before accepted TCP, FE35 EOF is fatal */
                    }
                    *uncertain=1;
#ifdef OHC_DEMO_LOCAL_OWNER
                    return wifi_failure(stage,body[0]==0x81 ? "WIFI_FE35_UNEXPECTED_CLOSE" :
                        "WIFI_FE35_EVENT_REJECTED");
#else
                    return wifi_failure(stage,"WIFI_FE35_PACKET_REJECTED");
#endif
                }
#ifdef OHC_DEMO_LOCAL_OWNER
                if(*tcp<0 && type==7 && early && early->auth_cid && early->auth_mtu &&
                    early->auth_disconnected && !*early->auth_disconnected &&
                    channel==early->auth_cid && size>0 && size<=early->auth_mtu) {
                    /* The authenticated FE36 endpoint remains open, but its
                     * successful auth layer is terminal; discard this tail. */
                    memset(body,0,sizeof(body));
                    continue;
                }
#endif
                if(type!=7 || channel!=cid || !size || size>mtu) {
                    *uncertain=1;
#ifdef OHC_DEMO_LOCAL_OWNER
                    return wifi_failure(stage,type!=7 ? "WIFI_FE35_PACKET_TYPE_REJECTED" :
                        (channel!=cid ? wifi_fe35_other_channel_stage(channel,early) : "WIFI_FE35_PACKET_LENGTH_REJECTED"));
#else
                    return wifi_failure(stage,"WIFI_FE35_PACKET_REJECTED");
#endif
                }
            }
            /* Count validated control data fed after auth, including queued fragments. */
            post_auth_control_data=true;
            fe35_bridge_batch batch=fe35_bridge_feed(bridge,data,size);memset(data,0,replaying?size:sizeof(body));
            if(wifi_batch(fd,cid,mtu,batch,&wants_listen,&wait_tcp,&accepted,&valid_request,&response_sent,now+4000,dir))
                return wifi_failure(stage,"WIFI_FE35_PROCESS");
            continue; /* re-poll original owner before accepting TCP */
        }
        if(p[1].revents) {
            if(!(p[1].revents&POLLIN) || scan_poll()) return wifi_failure(stage,"WIFI_TCP_WAIT");
            struct sockaddr_in address={0};socklen_t size=sizeof(address);
            *tcp=accept(listener,(struct sockaddr *)&address,&size);
            if(*tcp<0) return wifi_failure(stage,"WIFI_TCP_ACCEPT");
            if(size!=sizeof(address) || address.sin_family!=AF_INET || address.sin_addr.s_addr!=peer)
                return wifi_failure(stage,"WIFI_TCP_OWNERSHIP");
            if(fcntl(*tcp,F_SETFD,FD_CLOEXEC) || fcntl(*tcp,F_SETFL,O_NONBLOCK) || scan_poll())
                return wifi_failure(stage,"WIFI_TCP_ACCEPT");
            if(protect_socket_sigpipe(*tcp)) return wifi_failure(stage,"WIFI_TCP_ACCEPT");
            if(wifi_batch(fd,cid,mtu,wifi->step(wifi->context,FE35_WIFI_ACCEPT,bridge,now_ms(),*tcp,&listener,&peer),
                &wants_listen,&wait_tcp,&accepted,&valid_request,&response_sent,now+4000,dir) || !accepted || scan_poll())
                return wifi_failure(stage,"WIFI_TCP_OWNERSHIP");
            int rc=wifi->tcp_step ? tcp_control_stream(fd,*tcp,dir,wifi,cid,disconnected,settled,uncertain
#ifdef OHC_DEMO_LOCAL_OWNER
                ,early
#endif
                ) : 0;
            if(rc && stage) *stage="WIFI_TCP_CONTROL";
            return rc;
        }
    }
    return wifi_failure(stage,wait_tcp ? "WIFI_TCP_WAIT" : "WIFI_NEGOTIATION");
}
#ifdef OPENHC_TRANSPORT_TEST_TIMEOUTS
/* Hosted Simulator and its synthetic peer are scheduled independently. Give
 * actual responses to ACCEPT/close finite scheduling slack, keeping the
 * standalone fault fixtures at their original timeout and owner clocks unchanged. */
#if defined(OPENHC_FE35_SIMULATOR_TEST) && !defined(OPENHC_BTSTACK_TEST)
#define OHC_INBOUND_TEST_PEER_WAIT_MS 1500
#else
#define OHC_INBOUND_TEST_PEER_WAIT_MS 150
#endif
#endif
/* The pinned daemon powers the controller when it admits the original Owner.
 * Initialization can still be in flight on that same socket. Ask once, then
 * wait for a matching state event under the original cancellation/deadline. */
static int wait_local_controller(int fd) {
    const int64_t now=now_ms();
    if(now<0 || now>INT64_MAX-4000)return -1;
    const int64_t end=now+4000;
    if(command(fd,1,NULL,0,end))return -1;
    for(unsigned i=0;i<32;i++) {
        uint8_t header[6],body[1024];
        if(transfer(fd,header,sizeof(header),0,end))return -1;
        const size_t size=le16(header+4);
        if(size<2 || size>sizeof(body) || le16(header)!=4 || le16(header+2) ||
           transfer(fd,body,size,0,end) || body[1]!=size-2)return -1;
        if(body[0]!=0x60)continue;
        if(size!=3 || body[2]>2)return -1;
        if(body[2]==2)return scan_poll()?-1:0;
    }
    return -1;
}

/* The issuer-provided address must still match this controller after ARM.
 * Query on the same exclusive daemon stream, before registering either service. */
static int verify_local_controller(int fd, const uint8_t expected_wire[6]) {
    uint8_t request[] = {1, 0, 0, 0, 3, 0, 0x09, 0x10, 0};
    const int64_t now = now_ms();
    if (now < 0 || now > INT64_MAX - 4000) return -1;
    int64_t deadline = now + 4000;
#ifdef OPENHC_TRANSPORT_TEST_TIMEOUTS
    deadline = now + 150;
#endif
    if (transfer_guarded(fd, request, sizeof(request), 1, deadline, NULL)) return -1;
    for (unsigned i = 0; i < 32; ++i) {
        uint8_t header[6], body[1024];
        if (transfer_guarded(fd, header, sizeof(header), 0, deadline, NULL)) return -1;
        const size_t size = le16(header + 4);
        if (size > sizeof(body) || transfer_guarded(fd, body, size, 0, deadline, NULL)) return -1;
        if (le16(header) != 4 || le16(header + 2) != 0 || size < 2) return -1;
        if (body[0] != 0x0e) continue;
        if (size < 5 || body[1] != size - 2) return -1;
        if (le16(body + 3) != 0x1009) continue;
        bool verified = size == 12 && body[5] == 0 && !memcmp(body + 6, expected_wire, 6);
        fe35_bridge_input_wipe(body, sizeof(body));
        return verified && !scan_poll() ? 0 : -1;
    }
    return -1;
}

static int transport_inbound(int authenticated_fd, int64_t original_deadline,
                              const uint8_t *expected_local_wire,
                              const char *path, const char *run_dir, fe35_bridge_handle bridge,
                              fe35_scan_transport *scan, bool *cleanup_confirmed,fe36_auth_transport *auth,
                              fe35_wifi_transport *wifi) {
    uint8_t state[3], reply[7], owned_channel = 0;
    uint32_t handle = 0;
    uint16_t cid = 0, packet_type = 0, packet_channel = 0, control_mtu=512;
#ifdef OHC_DEMO_LOCAL_OWNER
    uint16_t auth_mtu=0;
#endif
    uint8_t body[1024], auth_channel = 0, auth_uuid[16] = {0};
    uint32_t auth_handle = 0;
    uint8_t peer[6]={0}; uint16_t acl=0, auth_cid=0;
    int auth_opened=0, auth_disconnected=0, auth_verified=0;
    bool preauth_wifi_busy_written=false;
    bool *wifi_busy_evidence=wifi ? &preauth_wifi_busy_written : NULL;
    size_t size = 0;
    int fd = authenticated_fd, result = 1, accepted = 0, opened = 0, disconnected = 0;
    int tcp=-1;
    int tcp_control_settled=0;
#ifdef OHC_DEMO_LOCAL_OWNER
    bool wifi_continued=false;
#endif
    int listener_ready = 0, session_started = 0;
    int registration_pending = 0, cleanup_uncertain = 0;
#if defined(OPENHC_BTSTACK_TEST) || defined(OPENHC_FE35_SIMULATOR_TEST)
    /* One completion record only, never packet-loop output or peer payload.
     * Each process owns its monotonic clock; compare durations on each side. */
    int64_t incoming_start = -1, incoming_deadline = -1, incoming_end = -1;
    int incoming_received = -3, incoming_confirmed = -1;
    int64_t cleanup_start = -1, cleanup_end = -1;
#endif
    if (cleanup_confirmed) *cleanup_confirmed = false;
    unsigned status = 0;
    uint8_t rejected_header[2] = {0};
    uint8_t packet_meta[OHC_FE35_PACKET_META_SIZE] = {0};
    const char *stage = "GUARD";
    if (current_scan || (scan && (!scan->notify || scan->generation <= 0)) ||
        (auth && (!scan || !auth->context || !auth->step || !auth->commit || !auth->cancel)) ||
        (wifi && (!auth || !wifi->context || !wifi->step || !wifi->cancel))) {
        if (authenticated_fd >= 0) close(authenticated_fd);
        if (bridge) fe35_bridge_close(bridge);
        return 1;
    }
    current_scan = scan;
    current_original_deadline = original_deadline;
    scan_ended = 0;
#if defined(OPENHC_BTSTACK_TEST) || defined(OPENHC_FE35_SIMULATOR_TEST)
    fe36_diag_reset();
#endif
    /* The original lease has already been validated by the Owner. It never
     * consults the legacy power-driver markers (including during teardown). */
    if (!bridge || (authenticated_fd < 0 && guard_ready(run_dir))) goto done;
    if (scan_poll()) goto done;
    if (fd < 0) {
        fd = connect_daemon(path);
        if (fd < 0) { stage = "CONNECT"; goto done; }
    } else {
#ifdef OPENHC_WINDOWS_SOCKET_TEST
        /* The Winsock carrier does not exercise inherited Unix descriptors. */
        stage = "AUTHENTICATED_ENDPOINT_INVALID";
        goto done;
#else
        /* Ownership transfers on entry. Authentication is the caller's
         * responsibility; enforce the connected Unix-stream shape and the
         * transport's nonblocking/CLOEXEC/SIGPIPE invariants before any I/O. */
        struct sockaddr_un peer;
        socklen_t peer_size = sizeof(peer);
        int socket_type = 0;
        socklen_t socket_type_size = sizeof(socket_type);
        int flags = fcntl(fd, F_GETFL, 0);
        int descriptor_flags = fcntl(fd, F_GETFD, 0);
        if (getsockopt(fd, SOL_SOCKET, SO_TYPE, &socket_type, &socket_type_size) ||
            socket_type != SOCK_STREAM || getpeername(fd, (struct sockaddr *)&peer, &peer_size) ||
            peer.sun_family != AF_UNIX || flags < 0 || descriptor_flags < 0 ||
            fcntl(fd, F_SETFL, flags | O_NONBLOCK) < 0 ||
            fcntl(fd, F_SETFD, descriptor_flags | FD_CLOEXEC) < 0 || protect_socket_sigpipe(fd)) {
            stage = "AUTHENTICATED_ENDPOINT_INVALID";
            goto done;
        }
#endif
    }
    stage = "STATE";
    if (authenticated_fd >= 0 ? wait_local_controller(fd) :
        (query(fd, 1, 0x60, state, sizeof(state)) || state[2] != 2)) goto done;

    if (authenticated_fd >= 0) {
        stage = "LOCAL_CONTROLLER_ADDRESS";
        if (!expected_local_wire || verify_local_controller(fd, expected_local_wire)) goto done;
    }
    stage = "RFCOMM_LISTEN";
    for (uint8_t channel = 16; channel <= 23; ++channel) {
        uint8_t params[] = {channel, 0, 2};
        registration_pending = 1;
        if (exchange(fd, 0x42, params, sizeof(params), 0x85, reply, 4)) goto done;
        status = reply[2];
        if (reply[3] != channel) goto done;
        registration_pending = 0;
        if (status == 0) { owned_channel = channel; break; }
        if (status != 0x71) goto done;
    }
    if (!owned_channel) { stage = "RFCOMM_CHANNELS_BUSY"; goto done; }
    if (scan_event("RFCOMM_READY", owned_channel)) goto done;

    stage = "FE35_SDP";
    {
        uint8_t record[64];
        size_t record_size = service_record(record, 0xfe35, owned_channel);
        registration_pending = 1;
        if (exchange(fd, 0x30, record, record_size, 0x90, reply, 7)) goto done;
        status = reply[2];
        uint32_t candidate = le32(reply + 3);
        if (status) { registration_pending = 0; goto done; }
        if (candidate < 0x10000) goto done;
        handle = candidate;
        registration_pending = 0;
    }
    if (scan_poll() || scan_event("SDP_READY", owned_channel)) goto done;

    stage = "INCOMING_TIMEOUT";
    {
        int64_t deadline = now_ms() + 25000;
#ifdef OPENHC_TRANSPORT_TEST_TIMEOUTS
        deadline = now_ms() + OHC_INBOUND_TEST_PEER_WAIT_MS;
#endif
#if defined(OPENHC_BTSTACK_TEST) || defined(OPENHC_FE35_SIMULATOR_TEST)
        incoming_start = now_ms();
        incoming_deadline = deadline;
#endif
        int found = 0;
        for (unsigned n = 0; n < 64; ++n) {
            const char *rejection = "INCOMING_EVENT_REJECTED";
#if defined(OHC_DEMO_LOCAL_OWNER) || defined(OPENHC_BTSTACK_TEST) || defined(OPENHC_FE35_SIMULATOR_TEST)
            int notification = 0;
#endif
            int received = receive_transport_packet_detail(fd, 0, &packet_type, &packet_channel,
                                                           body, &size, deadline, run_dir, &rejection,
                                                           rejected_header, 0, 0,
#if defined(OHC_DEMO_LOCAL_OWNER) || defined(OPENHC_BTSTACK_TEST) || defined(OPENHC_FE35_SIMULATOR_TEST)
                                                           &notification, packet_meta);
#else
                                                           NULL, NULL);
#endif
#if defined(OPENHC_BTSTACK_TEST) || defined(OPENHC_FE35_SIMULATOR_TEST)
            incoming_end = now_ms();
            incoming_received = received;
#endif
            if (received) { if (received == -2) stage = rejection; goto done; }
#if defined(OHC_DEMO_LOCAL_OWNER) || defined(OPENHC_BTSTACK_TEST) || defined(OPENHC_FE35_SIMULATOR_TEST)
            if (notification) continue;
#endif
            if (packet_type != 4 || body[0] != 0x82) continue;
            if (size != 11 || body[8] != owned_channel) { stage = "INCOMING_EVENT_SHAPE"; goto done; }
            cid = (uint16_t)le16(body + 9);
            memcpy(peer,body+2,6);
            if (!cid) { stage = "INCOMING_CID_INVALID"; goto done; }
            found = 1;
            break;
        }
        if (!found) goto done;
    }

    stage = "RFCOMM_ACCEPT";
    {
        uint8_t params[] = {(uint8_t)cid, (uint8_t)(cid >> 8)};
#if defined(OPENHC_BTSTACK_TEST) || defined(OPENHC_FE35_SIMULATOR_TEST)
        fe35_open_diag.accept_attempted=true;
        fe35_open_diag.accept_before=now_ms();
#endif
        if (command(fd, 0x44, params, sizeof(params), now_ms() + 4000)) goto done;
#if defined(OPENHC_BTSTACK_TEST) || defined(OPENHC_FE35_SIMULATOR_TEST)
        fe35_open_diag.accept_returned=now_ms();
#endif
        accepted = 1;
    }
    stage = "INCOMING_OPEN";
    {
        int64_t deadline = now_ms() + 10000;
#ifdef OPENHC_TRANSPORT_TEST_TIMEOUTS
        deadline = now_ms() + OHC_INBOUND_TEST_PEER_WAIT_MS;
#endif
#if defined(OPENHC_BTSTACK_TEST) || defined(OPENHC_FE35_SIMULATOR_TEST)
        fe35_open_diag.active=true;
        fe35_open_diag.start=now_ms();
        fe35_open_diag.deadline=deadline;
#endif
        int found = 0;
        for (unsigned n = 0; n < 64; ++n) {
#if defined(OHC_DEMO_LOCAL_OWNER) || defined(OPENHC_BTSTACK_TEST) || defined(OPENHC_FE35_SIMULATOR_TEST)
            const char *rejection = NULL;
            int notification = 0;
            int received = receive_transport_packet_detail(fd, 0, &packet_type, &packet_channel,
                                                           body, &size, deadline, run_dir, &rejection,
                                                           rejected_header, cid, 0, &notification, packet_meta);
#else
            int received = receive_transport_packet(fd, 0, &packet_type, &packet_channel,
                                                    body, &size, deadline, run_dir);
#endif
#if defined(OPENHC_BTSTACK_TEST) || defined(OPENHC_FE35_SIMULATOR_TEST)
            fe35_open_diag.end=now_ms();
            fe35_open_diag.count=n+1;
            fe35_open_diag.received=received;
            /* Failed/incomplete packets must not publish stale parsed fields. */
            fe35_open_diag.type=received?0:packet_type;
            fe35_open_diag.event=(!received && packet_type==4)?body[0]:0;
#endif
            if (received) {
                if (received == -2)
#if defined(OHC_DEMO_LOCAL_OWNER) || defined(OPENHC_BTSTACK_TEST) || defined(OPENHC_FE35_SIMULATOR_TEST)
                {
                    if (!strcmp(rejection, "INCOMING_EVENT_CODE_REJECTED"))
                        stage = "OPEN_EVENT_CODE_REJECTED";
                    else if (!strcmp(rejection, "INCOMING_EVENT_LENGTH_REJECTED"))
                        stage = "OPEN_EVENT_LENGTH_REJECTED";
                    else
                        stage = "OPEN_PACKET_ENVELOPE_REJECTED";
                }
#else
                    stage = "OPEN_EVENT_REJECTED";
#endif
                goto done;
            }
#if defined(OHC_DEMO_LOCAL_OWNER) || defined(OPENHC_BTSTACK_TEST) || defined(OPENHC_FE35_SIMULATOR_TEST)
            if (notification) continue;
            if (packet_type == 4 && body[0] == 0x81 && le16(body + 2) == cid) {
                stage = "INCOMING_OPEN_CLOSED";
                goto done;
            }
#endif
            if (packet_type != 4 || body[0] != 0x80) continue;
#if defined(OHC_DEMO_LOCAL_OWNER) || defined(OPENHC_BTSTACK_TEST) || defined(OPENHC_FE35_SIMULATOR_TEST)
            if (body[2] != 0) {
                rejected_header[0] = body[0];
                rejected_header[1] = body[2];
                stage = "OPEN_RESULT_FAILED";
                goto done;
            }
#else
            if (size == 16 && body[2] != 0) { stage = "ACCEPT_FAILED"; goto done; }
#endif
            int strict = size == 17 && body[1] == 15;
            int reference = size == 17 && body[1] == 16;
            if ((!strict && !reference) || body[2] || body[11] != owned_channel ||
                le16(body + 12) != cid || body[16] != 1 ||
                (auth && (memcmp(peer,body+3,6) || !le16(body+14) || le16(body+14)>512))) {
                stage = "INCOMING_OPEN_PROFILE";
                goto done;
            }
            found = opened = 1;
#if defined(OPENHC_BTSTACK_TEST) || defined(OPENHC_FE35_SIMULATOR_TEST)
            fe35_open_diag.outcome=1;
            fe35_open_diag.active=false;
#endif
            acl=(uint16_t)le16(body+9);
            if(auth) control_mtu=(uint16_t)le16(body+14);
            if (scan_event("ACCEPTED", owned_channel)) goto done;
            printf("BTSTACK_FE35_INCOMING_OPENED_PROFILE=%s\n",
                   strict ? "strict-17" : "reference-17-len16");
            break;
        }
        if (!found) goto done;
    }

    stage = "BRIDGE_START";
    {
        fe35_bridge_batch batch = fe35_bridge_start(bridge, now_ms());
        if (!batch) goto done;
        session_started = 1;
        int64_t deadline = now_ms() + 4000;
        int dispatched = dispatch_bridge_batch(fd, cid, control_mtu, bridge, batch, &auth_channel,
            &auth_handle, auth_uuid, deadline, run_dir, wifi_busy_evidence);
        fe35_bridge_release_batch(batch);
        if (dispatched) { cleanup_uncertain = 1; goto done; }
    }

    stage = "CONTROL_STREAM";
    {
        int64_t session_deadline = now_ms() + 30000;
#ifdef OPENHC_TRANSPORT_TEST_TIMEOUTS
        session_deadline = now_ms() + 2500;
#endif
        for (unsigned n = 0; n < 512 && now_ms() < session_deadline; ++n) {
            int64_t receive_deadline = now_ms() + 1000;
            if (receive_deadline > session_deadline) receive_deadline = session_deadline;
#if defined(OHC_DEMO_LOCAL_OWNER) || defined(OPENHC_BTSTACK_TEST) || defined(OPENHC_FE35_SIMULATOR_TEST)
            int notification = 0;
            int received = receive_transport_packet_detail(fd, cid, &packet_type, &packet_channel,
                                                           body, &size, receive_deadline, run_dir,
                                                           NULL, NULL, cid, 0, &notification, packet_meta);
            if (!received && notification) continue;
#else
            int received = receive_transport_packet(fd, cid, &packet_type, &packet_channel,
                                                    body, &size, receive_deadline, run_dir);
#endif
            if (received == -1) {
                fe35_bridge_batch tick = fe35_bridge_tick(bridge, now_ms());
                if (!tick) { stage = "BRIDGE_TICK_FAILED"; goto done; }
                int timed_out = 0;
                for (size_t i = 0; i < fe35_bridge_event_count(tick); ++i) {
                    fe35_bridge_event event;
                    if (fe35_bridge_copy_event(tick, i, &event)) { timed_out = 1; break; }
                    if (strcmp(event.kind, "HANDSHAKE_TIMED_OUT") == 0) timed_out = 1;
                    memset(&event, 0, sizeof(event));
                }
                fe35_bridge_release_batch(tick);
                if (timed_out) { stage = "HANDSHAKE_TIMEOUT"; goto done; }
                continue;
            }
            if (received) { stage = received == -2 ? "CONTROL_PACKET_REJECTED" : "CONTROL_IO"; goto done; }
            if (packet_type == 4 && body[0] == 0x81 && le16(body + 2) == cid) {
                disconnected = 1;
                break;
            }
            if (packet_type != 7 || packet_channel != cid) { stage = "CONTROL_PACKET_SHAPE"; goto done; }
            fe35_bridge_batch batch = fe35_bridge_feed(bridge, body, size);
            if (!batch) { stage = "BRIDGE_FEED_FAILED"; goto done; }
            for (size_t i = 0; i < fe35_bridge_event_count(batch); ++i) {
                fe35_bridge_event event;
                if (fe35_bridge_copy_event(batch, i, &event)) { stage = "BRIDGE_EVENT_INVALID"; result = 1; break; }
                if (strcmp(event.kind, "HANDSHAKE_COMPLETED") == 0) listener_ready = 1;
                if (strcmp(event.kind, "OPEN_AUTH_LISTENER") == 0) listener_ready = 0;
                memset(&event, 0, sizeof(event));
            }
            if (strcmp(stage, "BRIDGE_EVENT_INVALID") == 0) { fe35_bridge_release_batch(batch); goto done; }
            int dispatched = dispatch_bridge_batch(fd, cid, control_mtu, bridge, batch, &auth_channel,
                &auth_handle, auth_uuid, now_ms() + 4000, run_dir, wifi_busy_evidence);
            fe35_bridge_release_batch(batch);
            if (dispatched) { cleanup_uncertain = 1; stage = "BRIDGE_EVENT_DISPATCH"; goto done; }
            if (auth_channel) listener_ready = 1;
            if(auth && auth_channel && listener_ready) {
                stage="AUTH_STREAM"; auth_strict_exchange=1;
                if(auth_stream(fd,run_dir,auth,bridge,cid,control_mtu,&auth_channel,&auth_handle,auth_uuid,peer,acl,&auth_cid,
#ifdef OHC_DEMO_LOCAL_OWNER
                    &auth_mtu,
#endif
                    &auth_opened,&auth_disconnected,&disconnected,&cleanup_uncertain,&stage,packet_meta,
                    wifi_busy_evidence)) goto done;
                auth_verified=1; break;
            }
        }
    }
    if (session_started && listener_ready && (!auth || auth_verified)) {
        result = 0;
    } else stage = disconnected ? "CONTROL_DISCONNECTED_EARLY" : "SESSION_DEADLINE";
    if(wifi && !result) {
#ifdef OHC_DEMO_LOCAL_OWNER
        /* Authentication has finished writing. Retire the listener before the
         * private commit while letting the peer close this verified CID. */
        stage="WIFI_AUTH_LISTENER_RELEASE";
        if(!auth_cid || !auth_opened || !auth_verified) {result=1;goto done;}
        wifi_auth_data early={.mtu=control_mtu,.auth_cid=auth_cid,.auth_mtu=auth_mtu,
            .auth_disconnected=&auth_disconnected};
        wifi_auth_data *pending=&early;
#else
        stage="WIFI_AUTH_RELEASE";
        uint8_t params[]={(uint8_t)auth_cid,(uint8_t)(auth_cid>>8),0};
        if(!auth_cid || command(fd,0x41,params,sizeof(params),now_ms()+4000)) {result=1;goto done;}
        wifi_auth_data *pending=NULL;
#if defined(OPENHC_BTSTACK_TEST) || defined(OPENHC_FE35_SIMULATOR_TEST)
        /* This queue lives only across release, commit and negotiation of this owner. */
        wifi_auth_data early={.mtu=control_mtu};
        pending=&early;
        stage="WIFI_AUTH_CLOSE_WAIT";
        int closed=wait_wifi_auth_close(fd,run_dir,auth_cid,cid,packet_meta,&early);
        if(closed) {
            if(closed==-2) stage="WIFI_AUTH_CLOSE_PACKET_REJECTED";
            result=1;cleanup_uncertain=1;goto done;
        }
        auth_disconnected=1;
        stage="WIFI_AUTH_LISTENER_RELEASE";
#else
        if(receive_transport_packet(fd,auth_cid,&packet_type,&packet_channel,body,&size,now_ms()+4000,run_dir) ||
            packet_type!=4 || body[0]!=0x81 || le16(body+2)!=auth_cid) {result=1;cleanup_uncertain=1;goto done;}
        auth_disconnected=1;
#endif
#endif
        if(close_auth_listener(fd,auth_channel,auth_handle,NULL,cid,pending)) {result=1;cleanup_uncertain=1;goto done;}
        auth_channel=0;auth_handle=0;
        /* This is private one-shot transfer into the continuing owner, not final success. */
#if defined(OHC_DEMO_LOCAL_OWNER) || defined(OPENHC_BTSTACK_TEST) || defined(OPENHC_FE35_SIMULATOR_TEST)
        stage="WIFI_AUTH_COMMIT";
#endif
        if(scan_poll() || auth->commit(auth->context,1,now_ms()) || scan_poll()) {result=1;goto done;}
        stage="WIFI_NEGOTIATION_TCP";
        const char **wifi_stage=NULL;
#if defined(OHC_DEMO_LOCAL_OWNER) || defined(OPENHC_BTSTACK_TEST) || defined(OPENHC_FE35_SIMULATOR_TEST)
        wifi_stage=&stage;
#endif
#ifdef OHC_DEMO_LOCAL_OWNER
        wifi_continued=true;
#endif
        if(wifi_stream(fd,run_dir,bridge,wifi,cid,control_mtu,&tcp,&disconnected,&tcp_control_settled,
                       &cleanup_uncertain,pending,preauth_wifi_busy_written,wifi_stage
                       OHC_FE35_META_ARG(packet_meta))) result=1;
    }
done:;
#if defined(OPENHC_BTSTACK_TEST) || defined(OPENHC_FE35_SIMULATOR_TEST)
    fe35_open_diag.active=false;
#endif
#if defined(OPENHC_BTSTACK_TEST) || defined(OPENHC_FE35_SIMULATOR_TEST)
    cleanup_start = now_ms();
#endif
    /* Immutable pre-cleanup observation. Final failure/cleanup certainty below
     * remains independent. No packet-loop IO or protocol/timing changes. */
    const unsigned primary_code = result ? ohc_fe35_inbound_stage_code(stage) : OHC_FE35_STAGE_COUNT;
    int final_cleanup_ok = 0, final_close_ok = 0, cleanup_failure_stage = 0;
    if(tcp>=0 && close(tcp)) {result=1;cleanup_uncertain=1;stage="WIFI_TCP_CLOSE_UNCONFIRMED";}
    if(wifi && !wifi->cancel(wifi->context)) {result=1;cleanup_uncertain=1;stage="WIFI_NETWORK_CLEANUP_UNCONFIRMED";}
    /* Revoke pairing before touching resources. The common model emits CLOSE
     * once; a later CLEANED/failed callback cannot request a second cleanup. */
    if (scan && (!auth || result)) {
        (void)scan->notify(scan->context, scan->generation, result ? "FAILED" : "STOP", 0, now_ms());
        current_scan = NULL;
    }
    /* Original lease expiry or Stop must not suppress teardown commands. On
     * success, bind again below before checking whether completion may commit. */
    bool rebind_original = current_original_deadline && current_scan;
    if (rebind_original) current_scan = NULL;
    if (fd >= 0) {
        int cleanup_ok = 1;
        int64_t deadline = now_ms() + 4000;
#ifdef OHC_DEMO_LOCAL_OWNER
        bool control_closed_in_auth_cleanup=false;
#endif
        /* Pending accepted CID is owned even if OPEN was malformed/lost. Try
         * closing it, but never manufacture cleanup certainty from socket EOF. */
        if(auth_cid && !auth_disconnected) {
            uint8_t params[]={(uint8_t)auth_cid,(uint8_t)(auth_cid>>8),0};
            if(FE36_AUTH_CLOSE_COMMAND(fd,0x41,params,sizeof(params),deadline)) { cleanup_ok=0; cleanup_failure_stage=4; }
            else {
                int confirmed=0; int64_t close_deadline=now_ms()+5000;
#ifdef OPENHC_TRANSPORT_TEST_TIMEOUTS
                close_deadline=now_ms()+OHC_INBOUND_TEST_PEER_WAIT_MS;
#endif
                for(unsigned i=0;i<64;i++) {
                    if(FE36_AUTH_CLOSE_RECEIVE(fd,auth_cid,&packet_type,&packet_channel,body,&size,close_deadline,run_dir)) break;
#ifdef OHC_DEMO_LOCAL_OWNER
                    if(wifi_continued && record_wifi_cleanup_closed(packet_type,packet_channel,body,size,
                            opened ? cid : 0,&disconnected,auth_cid,&auth_disconnected)) {
                        if(auth_disconnected) {confirmed=1;break;}
                        control_closed_in_auth_cleanup=true;
                        continue;
                    }
#endif
                    if(packet_type==4 && body[0]==0x81 && le16(body+2)==auth_cid) {confirmed=1;break;}
                    /* Unexpected data or events must still fail closed. */
                    cleanup_ok=0; if (!cleanup_failure_stage) cleanup_failure_stage=5;
                }
                if(!confirmed) { cleanup_ok=0; if (!cleanup_failure_stage) cleanup_failure_stage=5; }
                else auth_disconnected=1;
            }
#if defined(OPENHC_BTSTACK_TEST) || defined(OPENHC_FE35_SIMULATOR_TEST)
            fe36_diag_close_end(auth_disconnected);
#endif
        }
        if (auth_channel || auth_handle) {
            int listener_failure_stage = 0;
            if (close_auth_listener(fd, auth_channel, auth_handle, &listener_failure_stage, 0, NULL)) {
                cleanup_ok = 0;
                if (!cleanup_failure_stage) cleanup_failure_stage = listener_failure_stage;
            }
            auth_channel = 0;
            auth_handle = 0;
        }
        if (opened && cid && !tcp_control_settled
#ifdef OHC_DEMO_LOCAL_OWNER
            && !control_closed_in_auth_cleanup
#endif
        ) {
            uint8_t params[] = {(uint8_t)cid, (uint8_t)(cid >> 8), 0};
            if (command(fd, 0x41, params, sizeof(params), deadline)) { cleanup_ok = 0; if (!cleanup_failure_stage) cleanup_failure_stage=6; }
            else {
                int64_t close_deadline = now_ms() + 5000;
#ifdef OPENHC_TRANSPORT_TEST_TIMEOUTS
                close_deadline = now_ms() + OHC_INBOUND_TEST_PEER_WAIT_MS;
#endif
                int confirmed = 0;
                for (unsigned i = 0; i < 64; ++i) {
                    if (receive_transport_packet(fd, cid, &packet_type, &packet_channel,
                                                 body, &size, close_deadline, run_dir)) break;
#ifdef OHC_DEMO_LOCAL_OWNER
                    if(wifi_continued && record_wifi_cleanup_closed(packet_type,packet_channel,body,size,
                            cid,&disconnected,auth_cid,&auth_disconnected)) {
                        if(le16(body+2)==cid) {confirmed=1;break;}
                        continue;
                    }
#endif
                    if (packet_type == 4 && body[0] == 0x81 && le16(body + 2) == cid) {
                        confirmed = 1;
                        break;
                    }
                    /* A verified candidate is still revocable throughout
                     * cleanup. Do not discard unexpected data/events here
                     * and subsequently promote it on a later close ACK. */
                    if (auth) { cleanup_ok = 0; if (!cleanup_failure_stage) cleanup_failure_stage=7; }
                }
                if (!confirmed) { cleanup_ok = 0; if (!cleanup_failure_stage) cleanup_failure_stage=7; }
                else disconnected = 1;
            }
        }
        if (handle) {
            uint8_t params[] = {(uint8_t)handle, (uint8_t)(handle >> 8),
                                (uint8_t)(handle >> 16), (uint8_t)(handle >> 24)};
            if (command(fd, 0x31, params, sizeof(params), deadline)) { cleanup_ok = 0; if (!cleanup_failure_stage) cleanup_failure_stage=8; }
        }
        if (owned_channel) {
            uint8_t params[] = {owned_channel, 0};
            if (command(fd, 0x43, params, sizeof(params), deadline)) { cleanup_ok = 0; if (!cleanup_failure_stage) cleanup_failure_stage=9; }
        }
        if (handle || owned_channel) {
            int barrier_failed;
#ifdef OHC_DEMO_LOCAL_OWNER
            if(wifi_continued) {
                /* A duplicate receipt may follow the final close, before the
                 * daemon confirms the listener has been removed. */
                int64_t barrier_deadline=now_ms()+4000;
                barrier_failed=1;
                if(!command(fd,1,NULL,0,barrier_deadline)) {
                    for(unsigned i=0;i<32;i++) {
                        if(receive_transport_packet(fd,0,&packet_type,&packet_channel,body,&size,
                                barrier_deadline,run_dir)) break;
                        if(record_wifi_cleanup_closed(packet_type,packet_channel,body,size,
                                opened ? cid : 0,&disconnected,auth_cid,&auth_disconnected)) continue;
                        if(packet_type==4 && !packet_channel && size==3 && body[0]==0x60) barrier_failed=0;
                        break;
                    }
                }
            } else
#endif
            {
                uint8_t barrier[3];
                barrier_failed=query(fd,1,0x60,barrier,sizeof(barrier));
            }
            if(barrier_failed) { cleanup_ok = 0; if (!cleanup_failure_stage) cleanup_failure_stage=10; }
        }
        if (!cleanup_ok) { result = 1; stage = "CLEANUP_UNCONFIRMED"; }
        /* Socket teardown alone does not confirm an unacknowledged registration
         * or pending CID. Preserve protocol status; report certainty separately. */
        int close_ok = close(fd) == 0;
        if (!close_ok && !cleanup_failure_stage) cleanup_failure_stage = 11;
        final_cleanup_ok = cleanup_ok;
        final_close_ok = close_ok;
        bool confirmed=openhc_fe35_cleanup_confirmed(cleanup_ok,close_ok,
                registration_pending,cleanup_uncertain,cid!=0,opened,disconnected,
                auth_cid!=0,auth_disconnected);
#if defined(OPENHC_BTSTACK_TEST) || defined(OPENHC_FE35_SIMULATOR_TEST)
        incoming_confirmed = confirmed;
#endif
        if (cleanup_confirmed) *cleanup_confirmed = confirmed;
        if (rebind_original) current_scan = scan;
        if(auth && !result && (!confirmed || scan_poll() || (!wifi && auth->commit(auth->context,1,now_ms())))) {
            result=1; stage=wifi?"WIFI_COMPLETION_REVOKED":"AUTH_COMMIT_REVOKED";
        }
    }
    if(auth) {
        auth->cancel(auth->context);
        if(scan && current_scan) (void)scan->notify(scan->context,scan->generation,result?"FAILED":"STOP",0,now_ms());
    }
    current_scan=NULL; current_original_deadline=0; auth_strict_exchange=0;
#if defined(OPENHC_BTSTACK_TEST) || defined(OPENHC_FE35_SIMULATOR_TEST)
    cleanup_end = now_ms();
    if (incoming_start >= 0) {
        printf("BTSTACK_FE35_INCOMING_BOUNDARY=%lld,%lld,%lld,%d,%lld,%lld,%d,%d\n",
            (long long)incoming_start,(long long)incoming_deadline,(long long)incoming_end,
            incoming_received,(long long)cleanup_start,(long long)cleanup_end,
            result,incoming_confirmed);
    }
#endif
    memset(peer,0,sizeof(peer));
    printf("BTSTACK_FE35_INBOUND_PRIMARY_STAGE=%s\n",
        primary_code < OHC_FE35_STAGE_COUNT ? ohc_fe35_inbound_stages[primary_code] : "NONE");
#ifdef OHC_DEMO_LOCAL_OWNER
    if (primary_code < OHC_FE35_STAGE_COUNT) demo_owner_report_inbound_stage(primary_code, rejected_header, packet_meta);
#endif
#if defined(OPENHC_BTSTACK_TEST) || defined(OPENHC_FE35_SIMULATOR_TEST)
    if (ohc_fe35_inbound_has_rejected_header(primary_code))
        printf("BTSTACK_FE35_REJECTED_EVENT code=%u %s=%u\n",
               (unsigned)rejected_header[0],
               primary_code == ohc_fe35_inbound_stage_code("OPEN_RESULT_FAILED") ? "status" : "param_length",
               (unsigned)rejected_header[1]);
    if (ohc_fe35_inbound_has_packet_meta(primary_code))
        printf("BTSTACK_FE35_REJECTED_PACKET type=%u size=%u event=%u\n",
               (unsigned)le16(packet_meta), (unsigned)le16(packet_meta + 2),
               (unsigned)le16(packet_meta + 4));
    if (fe35_open_diag.accept_attempted) {
        printf("BTSTACK_FE35_ACCEPT_WRITE before_ms=%lld success_ms=%lld\n",
               (long long)fe35_open_diag.accept_before,
               accepted ? (long long)fe35_open_diag.accept_returned : -1LL);
    }
    if(fe35_open_diag.count) {
        const fe36_diag_progress *p=&fe35_open_diag.last;
        printf("BTSTACK_FE35_OPEN_READ start_ms=%lld deadline_ms=%lld end_ms=%lld "
               "attempts=%u received=%d subread=%u bytes=%u wanted=%u reason=%d type=%u event=%u opened=%u\n",
               (long long)fe35_open_diag.start,(long long)fe35_open_diag.deadline,(long long)fe35_open_diag.end,
               fe35_open_diag.count,fe35_open_diag.received,p->stage,p->bytes,p->wanted,p->reason,
               fe35_open_diag.type,fe35_open_diag.event,fe35_open_diag.outcome);
    }
    fe36_diag_flush();
#endif
    printf("BTSTACK_FE35_INBOUND_CLEANUP_FACTS=%d,%d,%d,%d,%d,%d,%d,%d,%d,%d\n",
        final_cleanup_ok,final_close_ok,registration_pending,cleanup_uncertain,
        cid!=0,opened,disconnected,auth_cid!=0,auth_disconnected,cleanup_failure_stage);
    if (result) printf("BTSTACK_FE35_INBOUND_FAILED=%s\n",
        !strcmp(stage, "OPEN_RESULT_FAILED") ? "ACCEPT_FAILED" : stage);
    else {
        puts("BTSTACK_FE35_BRIDGE_SESSION_OK");
        if(wifi) puts("BTSTACK_NEARBY_TCP_BOUNDARY_CLEANED");
        if (disconnected) puts("BTSTACK_FE35_DISCONNECT_CONFIRMED");
    }
    if (bridge) fe35_bridge_close(bridge);
    if (scan) {
        /* Teardown-tail notification only, including CLEANUP_UNCONFIRMED.
         * The typed return, not this callback, carries cleanup certainty. */
        (void)scan->notify(scan->context, scan->generation, "CLEANED", 0, now_ms());
        scan_ended = 0;
    }
    (void)accepted;
    (void)auth_opened;
    return result;
}

static int inbound_with_bridge(const char *path, const char *run_dir) {
    fe35_bridge_input input;
    if (guard_ready(run_dir)) {
        puts("BTSTACK_FE35_INBOUND_FAILED=GUARD");
        return 1;
    }
    if (read_bridge_input(&input)) {
        memset(&input, 0, sizeof(input));
        puts("BTSTACK_FE35_INBOUND_FAILED=BRIDGE_INPUT");
        return 1;
    }
    fe35_bridge_handle bridge = fe35_bridge_create(&input);
    memset(&input, 0, sizeof(input));
    if (!bridge) {
        puts("BTSTACK_FE35_INBOUND_FAILED=BRIDGE_CREATE");
        return 1;
    }
    return transport_inbound(-1, 0, NULL, path, run_dir, bridge, NULL, NULL,NULL,NULL);
}

fe35_scan_completion openhc_btstack_scan_inbound(const char *run_dir, fe35_bridge_handle bridge,
                                                fe35_scan_transport *scan) {
    return openhc_btstack_scan_auth_inbound(run_dir,bridge,scan,NULL);
}
fe35_scan_completion openhc_btstack_scan_auth_inbound(const char *run_dir, fe35_bridge_handle bridge,
                                                fe35_scan_transport *scan,fe36_auth_transport *auth) {
    return openhc_btstack_scan_wifi_inbound(run_dir,bridge,scan,auth,NULL);
}
fe35_scan_completion openhc_btstack_scan_wifi_inbound(const char *run_dir, fe35_bridge_handle bridge,
    fe35_scan_transport *scan,fe36_auth_transport *auth,fe35_wifi_transport *wifi) {
    fe35_scan_completion completion = { .returned = true, .cleanup_confirmed = false, .status = 1 };
    if (!scan) { if (bridge) fe35_bridge_close(bridge); return completion; }
#ifdef OPENHC_FE35_SIMULATOR_TEST
    const char *path = getenv("OPENHC_FE35_TEST_SOCKET");
    if (!path || !*path) { if (bridge) fe35_bridge_close(bridge); return completion; }
#else
    const char *path = "/tmp/BTstack";
#endif
    completion.status = transport_inbound(-1, 0, NULL, path, run_dir, bridge, scan, &completion.cleanup_confirmed,auth,wifi);
    return completion;
}

static int remove_services(int fd, uint8_t channels[2], uint32_t handles[2]) {
    /* Unregister has no reply. A subsequent GET_STATE is an ordered processing
     * barrier; this is not a remote SDP-absence query or a radio-close proof.
     */
    int64_t start = now_ms();
    if (start < 0) return -1;
    int64_t deadline = start + 4000;
    for (int i = 1; i >= 0; --i) {
        if (handles[i]) {
            uint32_t h = handles[i];
            uint8_t params[] = {(uint8_t)h, (uint8_t)(h >> 8), (uint8_t)(h >> 16), (uint8_t)(h >> 24)};
            if (command(fd, 0x31, params, sizeof(params), deadline)) return -1;
        }
        if (channels[i]) {
            uint8_t params[] = {channels[i], 0};
            if (command(fd, 0x43, params, sizeof(params), deadline)) return -1;
        }
    }
    uint8_t state[3];
    if (query(fd, 1, 0x60, state, sizeof(state))) return -1;
    memset(channels, 0, 2);
    memset(handles, 0, 2 * sizeof(*handles));
    return state[2] == 0 ? 0 : -1;
}

#ifdef OPENHC_BTSTACK_TEST
static int services_probe(const char *path) {
#else
int openhc_btstack_services_probe(void) {
    const char *path = "/tmp/BTstack";
#endif
    uint8_t chosen[2] = {0}, owned[2] = {0}, reply[7], state[3];
    uint32_t handles[2] = {0};
    int fd = -1, result = 1;
    const char *stage = "CONNECT";
    unsigned status = 0;
    /* Two independent connections, explicit cleanup then same-channel reuse.
     * This verifies local re-registration, not an over-the-air close/reopen.
     */
    for (unsigned cycle = 0; cycle < 2; ++cycle) {
        fd = connect_daemon(path);
        if (fd < 0) goto done;
        stage = "STATE";
        if (query(fd, 1, 0x60, state, sizeof(state))) goto done;
        if (state[2] != 0) { stage = "STATE_NOT_OFF"; goto done; }
        for (unsigned i = 0; i < 2; ++i) {
            stage = i == 0 ? "FE35_RFCOMM" : "FE36_RFCOMM";
            uint8_t first = cycle ? chosen[i] : (i ? chosen[0] + 1 : 16);
            uint8_t last = cycle ? first : 23;
            for (uint8_t channel = first; channel <= last; ++channel) {
                uint8_t params[] = {channel, 0, 2}; /* requested MTU 512 */
                if (exchange(fd, 0x42, params, sizeof(params), 0x85, reply, 4)) goto done;
                status = reply[2];
                if (reply[3] != channel) goto done;
                if (!status) { chosen[i] = owned[i] = channel; break; }
                /* Only busy is safe to skip; never unregister somebody else's channel. */
                if (status != 0x71) goto done;
            }
            if (!owned[i]) { stage = "CHANNELS_UNAVAILABLE"; goto done; }
            stage = i == 0 ? "FE35_SDP" : "FE36_SDP";
            uint8_t record[64];
            size_t size = service_record(record, (uint16_t)(0xfe35 + i), chosen[i]);
            if (exchange(fd, 0x30, record, size, 0x90, reply, 7)) goto done;
            status = reply[2];
            uint32_t handle = le32(reply + 3);
            if (status || handle < 0x10000 || (i && handle == handles[0])) goto done;
            handles[i] = handle;
            printf("BTSTACK_FE%02X_LOCAL_CHANNEL=%u\n", 0x35 + i, chosen[i]);
            printf("BTSTACK_FE%02X_SDP_HANDLE=%u\n", 0x35 + i, handle);
        }
        stage = "CLEANUP";
        if (remove_services(fd, owned, handles)) goto done;
        close(fd);
        fd = -1;
        printf("BTSTACK_LOCAL_SERVICE_CYCLE_OK=%u\n", cycle + 1);
    }
    result = 0;
done:
    if (fd >= 0) {
        if (owned[0] || owned[1] || handles[0] || handles[1]) {
            /* A broken stream cannot guarantee explicit cleanup. Close still
             * invokes daemon-owned-client cleanup in the fixed reference.
             */
            if (remove_services(fd, owned, handles)) puts("BTSTACK_CLEANUP_UNCONFIRMED");
        }
        close(fd);
    }
    if (result) printf("BTSTACK_SERVICES_FAILED=%s STATUS=%u\n", stage, status);
    else puts("BTSTACK_LOCAL_SERVICES_OK");
    return result;
}

/* Takes ownership of an already authenticated, exclusive private BTdaemon
 * Unix stream. The caller must establish original Guard/session/daemon identity
 * and owner role before entry; this function only validates transport shape.
 * Never falls back to a pathname if the supplied stream is invalid. */
fe35_scan_completion openhc_btstack_scan_wifi_authenticated_fd(int daemon_fd, int64_t original_deadline_ms,
    const char *expected_local_address, fe35_bridge_handle bridge, fe35_scan_transport *scan, fe36_auth_transport *auth,
    fe35_wifi_transport *wifi) {
    fe35_scan_completion completion = { .returned = true, .cleanup_confirmed = false, .status = 1 };
    int64_t now = now_ms();
    uint8_t expected_wire[6] = {0};
    static const uint8_t denied[][6] = {{0}, {255,255,255,255,255,255}, {0,0,0,0,0,2}};
    if (daemon_fd < 0 || !scan || now < 0 || original_deadline_ms <= now ||
        !expected_local_address || strlen(expected_local_address) != 17 ||
        strspn(expected_local_address, "0123456789ABCDEF:") != 17 ||
        addr_from_text(expected_local_address, expected_wire) ||
        !memcmp(expected_wire, denied[0], 6) || !memcmp(expected_wire, denied[1], 6) ||
        !memcmp(expected_wire, denied[2], 6)) {
        if (daemon_fd >= 0) close(daemon_fd);
        if (bridge) fe35_bridge_close(bridge);
        return completion;
    }
    completion.status = transport_inbound(daemon_fd, original_deadline_ms, expected_wire, NULL, NULL, bridge, scan,
        &completion.cleanup_confirmed, auth, wifi);
    fe35_bridge_input_wipe(expected_wire, sizeof(expected_wire));
    return completion;
}

#ifdef OPENHC_BTSTACK_TEST
#ifndef OPENHC_WINDOWS_SOCKET_TEST
static int original_fd_test_notify(void *context, int64_t generation, const char *kind,
                                   int channel, int64_t now) {
    (void)generation; (void)channel; (void)now;
    if (context && !strcmp(kind, "SDP_READY")) {
        char stop = 1;
        return write(*(int *)context, &stop, sizeof(stop)) == sizeof(stop) ? 0 : -1;
    }
    return 0;
}
#endif

int main(int argc, char **argv) {
    if (argc == 2) return probe(argv[1]);
    if (argc == 3 && strcmp(argv[2], "--services") == 0) return services_probe(argv[1]);
    if (argc == 4 && strcmp(argv[2], "--btstack-control-inbound") == 0)
        return inbound_with_bridge(argv[1], argv[3]);
#ifndef OPENHC_WINDOWS_SOCKET_TEST
    if (argc == 4 && (!strcmp(argv[1], "--btstack-control-inbound-fd") ||
                      !strcmp(argv[1], "--btstack-control-inbound-fd-stop"))) {
        char *end = NULL;
        long inherited = strtol(argv[2], &end, 10);
        if (!end || *end || inherited < 0 || inherited > INT_MAX) return 2;
        errno = 0;
        long lease_ms = strtol(argv[3], &end, 10);
        if (!end || end == argv[3] || *end || errno || lease_ms < 0 || lease_ms > 5000) return 2;
        fe35_bridge_input input;
        if (read_bridge_input(&input)) return 1;
        fe35_bridge_handle bridge = fe35_bridge_create(&input);
        memset(&input, 0, sizeof(input));
        if (!bridge) return 1;
        int stop[2] = {-1, -1};
        bool stop_after_sdp = !strcmp(argv[1], "--btstack-control-inbound-fd-stop");
        if (stop_after_sdp && pipe(stop)) { fe35_bridge_close(bridge); return 1; }
        fe35_scan_transport scan = {stop_after_sdp ? &stop[1] : NULL, 1, stop[0], original_fd_test_notify};
        fe35_scan_completion result = openhc_btstack_scan_wifi_authenticated_fd((int)inherited,
            now_ms() + lease_ms, "A0:B1:C2:D3:E4:F5", bridge, &scan, NULL, NULL);
        if (stop_after_sdp) { close(stop[0]); close(stop[1]); }
        printf("BTSTACK_TEST_ORIGINAL_FD_COMPLETION=%d,%d\n", result.status, result.cleanup_confirmed);
        return result.status;
    }
#endif
    if (argc == 4 && strcmp(argv[2], "--btstack-local-address") == 0)
        return transport_local_address(argv[1], argv[3]);
    if (argc == 7 && strcmp(argv[2], "--transport") == 0) {
        char *end = NULL;
        unsigned long channel = strtoul(argv[4], &end, 10);
        if (!end || *end) return 2;
        return transport_synthetic(argv[1], argv[3], (unsigned)channel, argv[5], argv[6]);
    }
    return 2;
}
#else
int openhc_btstack_control_synthetic(const char *address, unsigned channel,
                                     const char *profile, const char *run_dir) {
    return transport_synthetic("/tmp/BTstack", address, channel, profile, run_dir);
}
int openhc_btstack_control_inbound(const char *run_dir) {
#ifdef OPENHC_FE35_SIMULATOR_TEST
    const char *path = getenv("OPENHC_FE35_TEST_SOCKET");
    if (!path || !*path) path = "/tmp/BTstack";
    return inbound_with_bridge(path, run_dir);
#else
    return inbound_with_bridge("/tmp/BTstack", run_dir);
#endif
}
int openhc_btstack_local_address(const char *run_dir) {
    return transport_local_address("/tmp/BTstack", run_dir);
}
#endif
