#if defined(__linux__) && !defined(_GNU_SOURCE)
#define _GNU_SOURCE
#endif
#include "IssuerLease.h"
#include "IssuerDiagnostic.h"
#include "../scan-owner/ScanLeaseChannel.h"
#include <fcntl.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/un.h>
#include <unistd.h>

bool ohc_issuer_socket_pair(int type, int pair[2]) {
    if (socketpair(AF_UNIX, type, 0, pair)) return false;
    for (unsigned i = 0; i < 2; ++i) {
        if (fcntl(pair[i], F_SETFD, FD_CLOEXEC) || fcntl(pair[i], F_SETFL, O_NONBLOCK)) goto fail;
#ifdef __APPLE__
        int one = 1;
        if (setsockopt(pair[i], SOL_SOCKET, SO_NOSIGPIPE, &one, sizeof(one))) goto fail;
#endif
    }
    return true;
fail:
    close(pair[0]);close(pair[1]);return false;
}

bool ohc_issuer_lease_open(ohc_issuer_lease_pair *pair) {
    if (!ohc_issuer_socket_pair(SOCK_STREAM, pair->end)) {
        *pair = (ohc_issuer_lease_pair)OHC_ISSUER_LEASE_EMPTY;
        return false;
    }
    pair->anchor = fcntl(pair->end[1], F_DUPFD_CLOEXEC, 8);
    if (pair->anchor >= 0) return true;
    ohc_issuer_lease_close(pair);
    return false;
}

void ohc_issuer_lease_close(ohc_issuer_lease_pair *pair) {
    /* Keep only the Guard-side anchor, so the Guard can see owner EOF. */
    if (pair->anchor >= 0) {
        shutdown(pair->anchor, SHUT_RDWR);
        close(pair->anchor);
    }
    for (unsigned i = 0; i < 2; ++i) if (pair->end[i] >= 0) close(pair->end[i]);
    *pair = (ohc_issuer_lease_pair)OHC_ISSUER_LEASE_EMPTY;
}

static bool live(uint64_t deadline) {
    uint64_t now = ohc_issuer_now();
    return now && now < deadline;
}

/* A bounded local datagram carries exactly one duplicated descriptor. The
 * caller already authenticated the role over Mach; this is only FD custody. */
bool ohc_issuer_lease_offer(ohc_issuer_lease_pair *pair, unsigned role, int channel,
        const ohc_issuer_lease_tag *tag) {
    if (role >= 2 || pair->end[role] < 0 || (role == 1 && pair->end[0] >= 0) ||
        !tag->attempt || !tag->nonce || !live(tag->deadline)) return false;
    ohc_issuer_lease_tag data = *tag;
    struct iovec bytes = {.iov_base = &data, .iov_len = sizeof(data)};
    union { struct cmsghdr alignment; unsigned char data[CMSG_SPACE(sizeof(int))]; } control = {0};
    struct msghdr message = {.msg_iov = &bytes, .msg_iovlen = 1,
        .msg_control = control.data, .msg_controllen = sizeof(control.data)};
    struct cmsghdr *header = CMSG_FIRSTHDR(&message);
    header->cmsg_len = CMSG_LEN(sizeof(int));
    header->cmsg_level = SOL_SOCKET;header->cmsg_type = SCM_RIGHTS;
    memcpy(CMSG_DATA(header), &pair->end[role], sizeof(int));
#ifdef __linux__
    int flags = MSG_NOSIGNAL;
#else
    int flags = 0;
#endif
    if (sendmsg(channel, &message, flags) != sizeof(data)) return false;
    close(pair->end[role]);pair->end[role] = -1;
    return true;
}

int ohc_issuer_lease_receive(int channel, uint64_t nonce, uint64_t deadline, bool guard,
        ohc_issuer_lease_tag *tag) {
    ohc_issuer_lease_tag data = {0};
    struct iovec bytes = {.iov_base = &data, .iov_len = sizeof(data)};
    union { struct cmsghdr alignment; unsigned char data[CMSG_SPACE(2 * sizeof(int))]; } control = {0};
    struct msghdr message = {.msg_iov = &bytes, .msg_iovlen = 1,
        .msg_control = control.data, .msg_controllen = sizeof(control.data)};
    ssize_t received = recvmsg(channel, &message, 0);
    if (received < 0) return -1;
    int fd = -1;
    unsigned count = 0;
    for (struct cmsghdr *header = CMSG_FIRSTHDR(&message); header; header = CMSG_NXTHDR(&message, header)) {
        if (header->cmsg_level != SOL_SOCKET || header->cmsg_type != SCM_RIGHTS ||
            header->cmsg_len < CMSG_LEN(0)) continue;
        size_t size = header->cmsg_len - CMSG_LEN(0);
        for (size_t offset = 0; offset + sizeof(int) <= size; offset += sizeof(int)) {
            int next;
            memcpy(&next, CMSG_DATA(header) + offset, sizeof(next));
            if (count++ == 0) fd = next; else close(next);
        }
    }
    struct sockaddr_un address = {0};
    int type = 0;
    socklen_t length = sizeof(type), address_length = sizeof(address);
    /* Guard receives its end after the owner has closed. The challenge
     * authenticates the offer and the Guard probe requires the paired frame
     * followed by EOF. A live peer address is only required for the owner. */
    if (fd < 0 || count != 1 || received != sizeof(data) || (message.msg_flags & (MSG_TRUNC | MSG_CTRUNC)) ||
        !data.attempt || data.nonce != nonce || data.deadline != deadline || !live(deadline) ||
        getsockopt(fd, SOL_SOCKET, SO_TYPE, &type, &length) || type != SOCK_STREAM ||
        (guard ? getsockname(fd, (struct sockaddr *)&address, &address_length) :
            getpeername(fd, (struct sockaddr *)&address, &address_length)) || address.sun_family != AF_UNIX ||
        fcntl(fd, F_SETFD, FD_CLOEXEC)) {
        if (fd >= 0) close(fd);
        return -1;
    }
    *tag = data;
    return fd;
}

bool ohc_issuer_lease_probe(int fd, const ohc_issuer_lease_tag *tag, bool guard) {
    /* Reuse the bounded wire codec, using only DENIED as a diagnostic marker.
     * The exact ns deadline is checked separately before and after I/O. */
    uint64_t now = ohc_issuer_now();
    if (!now || tag->deadline <= now) return false;
    uint64_t remaining = (tag->deadline - now) / UINT64_C(1000000);
    int timeout = remaining > 100 ? 100 : (int)remaining;
    if (!timeout) return false;
    ohc_lease_frame expected = {.op = OHC_L_DENIED, .generation = tag->attempt,
        .sequence = 1, .deadline = (int64_t)(tag->deadline / UINT64_C(1000000))};
    if (!guard) return ohc_lease_write(fd, &expected, timeout) && live(tag->deadline);
    ohc_lease_frame observed;
    char extra;
    return ohc_lease_read(fd, &observed, timeout) && observed.op == expected.op &&
        observed.generation == expected.generation && observed.sequence == expected.sequence &&
        observed.deadline == expected.deadline && !observed.flags && !observed.status &&
        recv(fd, &extra, 1, 0) == 0 && live(tag->deadline);
}
