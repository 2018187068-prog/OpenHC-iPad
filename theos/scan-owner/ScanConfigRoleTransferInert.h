#ifndef OHC_SCAN_CONFIG_ROLE_TRANSFER_INERT_H
#define OHC_SCAN_CONFIG_ROLE_TRANSFER_INERT_H

#include "ScanNativeRecoveryCandidate.h"
#include <fcntl.h>
#include <sys/socket.h>
#include <sys/types.h>
#include <sys/uio.h>
#include <unistd.h>
#include <string.h>

/* Fixture-only protocol over a preconnected AF_UNIX datagram pair. The
 * custodian and receiver hold exclusive endpoints for the test lifetime.
 * The inherited parent PID is a fixture witness, not a wire credential. */
enum {
    OHC_CONFIG_ROLE_FRAME_SIZE = 20,
    OHC_CONFIG_ROLE_READ = 1,
    OHC_CONFIG_ROLE_MAX_SENT_RIGHTS = 8
};

/* Both ends of this exclusive fixture channel use the bounded sender below.
 * Size the receive buffer for every right it can send in one control message. */
typedef union {
    struct cmsghdr alignment;
    unsigned char bytes[CMSG_SPACE(OHC_CONFIG_ROLE_MAX_SENT_RIGHTS * sizeof(int))];
} ohc_config_role_control;

typedef struct {
    int endpoint;
    pid_t expected_custodian;
    ohc_native_binding original;
    bool consumed;
} ohc_config_role_receiver;

static inline void ohc_config_role_frame(unsigned char out[OHC_CONFIG_ROLE_FRAME_SIZE],
        uint64_t generation, uint64_t deadline) {
    memset(out, 0, OHC_CONFIG_ROLE_FRAME_SIZE);
    out[0] = 1;
    out[1] = OHC_CONFIG_ROLE_READ;
    for (unsigned i = 0; i < 8; i++) {
        out[4 + i] = (unsigned char)(generation >> (56 - 8 * i));
        out[12 + i] = (unsigned char)(deadline >> (56 - 8 * i));
    }
}

/* Sends borrowed descriptors. Even success leaves the source copies owned by
 * the sender. The variable counts and payload exist for negative tests. */
static inline bool ohc_config_role_send(int endpoint, unsigned char *payload,
        size_t size, const int *fds, size_t count) {
    ohc_config_role_control control = {0};
    if (count > OHC_CONFIG_ROLE_MAX_SENT_RIGHTS || (count && !fds)) return false;
    struct iovec data = {.iov_base = payload, .iov_len = size};
    struct msghdr message = {.msg_iov = &data, .msg_iovlen = 1};
    if (count) {
        message.msg_control = control.bytes;
        message.msg_controllen = CMSG_SPACE(count * sizeof(int));
        struct cmsghdr *entry = CMSG_FIRSTHDR(&message);
        entry->cmsg_level = SOL_SOCKET;
        entry->cmsg_type = SCM_RIGHTS;
        entry->cmsg_len = CMSG_LEN(count * sizeof(int));
        memcpy(CMSG_DATA(entry), fds, count * sizeof(int));
    }
    return sendmsg(endpoint, &message, MSG_DONTWAIT) == (ssize_t)size;
}

/* Reject unexpected truncation and close only complete rights visible in the
 * returned bytes. Some kernels can install rights beyond that visible prefix.
 * Full cleanup depends on the bounded sender and matched control capacity.
 * Serialize this function with all descriptor handling. */
static inline int ohc_config_role_collect(struct msghdr *message, bool valid) {
    if (message->msg_flags & (MSG_TRUNC | MSG_CTRUNC)) valid = false;
    size_t entries = 0, rights = 0;
    int first = -1;
    for (struct cmsghdr *entry = CMSG_FIRSTHDR(message); entry;
         entry = CMSG_NXTHDR(message, entry)) {
        entries++;
        const size_t head = CMSG_LEN(0);
        const size_t offset = (size_t)((unsigned char *)entry - (unsigned char *)message->msg_control);
        const size_t remaining = message->msg_controllen - offset;
        if (entry->cmsg_len < head || remaining < head) {
            valid = false;
            break;
        }
        size_t available = entry->cmsg_len;
        if (available > remaining) {
            available = remaining;
            valid = false;
        }
        if (entry->cmsg_level != SOL_SOCKET || entry->cmsg_type != SCM_RIGHTS) {
            valid = false;
        } else {
            const size_t bytes = available - head;
            if (bytes != sizeof(int)) valid = false;
            for (size_t i = 0; i < bytes / sizeof(int); i++) {
                int fd;
                memcpy(&fd, CMSG_DATA(entry) + i * sizeof(int), sizeof(fd));
                if (++rights == 1) first = fd;
                else close(fd);
            }
        }
        if (entry->cmsg_len > remaining) break;
    }
    if (valid && entries == 1 && rights == 1 && first >= 0) {
        const int flags = fcntl(first, F_GETFD);
        if (flags >= 0 && fcntl(first, F_SETFD, flags | FD_CLOEXEC) == 0) {
            const int check = fcntl(first, F_GETFD);
            if (check >= 0 && (check & FD_CLOEXEC)) return first;
        }
    }
    if (first >= 0) close(first);
    return -1;
}

/* Take at most one datagram per call. The first attempt consumes the grant.
 * Further calls can only drain and reject a replay, including its rights.
 * The caller supplies the fixture process witness and requested binding out
 * of band. The frame only has to agree with the original transaction. */
static inline int ohc_config_role_receive(ohc_config_role_receiver *receiver,
        pid_t custodian, const ohc_native_binding *requested, int64_t now) {
    const bool fresh = !receiver->consumed;
    receiver->consumed = true;
    unsigned char frame[OHC_CONFIG_ROLE_FRAME_SIZE];
    ohc_config_role_control control = {0};
    struct iovec data = {.iov_base = frame, .iov_len = sizeof(frame)};
    struct msghdr message = {.msg_iov = &data, .msg_iovlen = 1,
        .msg_control = control.bytes, .msg_controllen = sizeof(control.bytes)};
    int flags = MSG_DONTWAIT;
#ifdef MSG_CMSG_CLOEXEC
    flags |= MSG_CMSG_CLOEXEC;
#endif
    /* The fallback is safe here because this fixture has no concurrent exec. */
    const ssize_t received = recvmsg(receiver->endpoint, &message, flags);
    if (received < 0) return -1;
    unsigned char expected[OHC_CONFIG_ROLE_FRAME_SIZE];
    ohc_config_role_frame(expected, receiver->original.launch.generation,
                          (uint64_t)receiver->original.launch.deadline);
    const bool valid = fresh && received == (ssize_t)sizeof(frame) &&
        receiver->expected_custodian > 0 && custodian == receiver->expected_custodian &&
        now >= 0 && now < receiver->original.launch.deadline &&
        requested && ohc_native_bindings_equal(requested, &receiver->original) &&
        memcmp(frame, expected, sizeof(frame)) == 0;
    return ohc_config_role_collect(&message, valid);
}

#endif
