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

enum { max_rights = 3 };

static bool rights_channel(int fd) {
    int type = 0;
    struct sockaddr_un peer = {0};
    socklen_t size = sizeof(type), length = sizeof(peer);
    return !getsockopt(fd, SOL_SOCKET, SO_TYPE, &type, &size) && type == SOCK_DGRAM &&
        !getpeername(fd, (struct sockaddr *)&peer, &length) && peer.sun_family == AF_UNIX;
}

bool ohc_issuer_rights_send(int channel, const void *data, size_t bytes,
        const int *fds, size_t count) {
    if (!data || !bytes || !fds || !count || count > max_rights || !rights_channel(channel)) return false;
    for (size_t i = 0; i < count; ++i) {
        if (fds[i] < 0) return false;
        for (size_t j = 0; j < i; ++j) if (fds[i] == fds[j]) return false;
    }
    struct iovec payload = {.iov_base = (void *)data, .iov_len = bytes};
    union { struct cmsghdr alignment; unsigned char data[CMSG_SPACE(max_rights * sizeof(int))]; } control = {0};
    struct msghdr message = {.msg_iov = &payload, .msg_iovlen = 1,
        .msg_control = control.data, .msg_controllen = CMSG_SPACE(count * sizeof(int))};
    struct cmsghdr *header = CMSG_FIRSTHDR(&message);
    header->cmsg_len = CMSG_LEN(count * sizeof(int));
    header->cmsg_level = SOL_SOCKET; header->cmsg_type = SCM_RIGHTS;
    memcpy(CMSG_DATA(header), fds, count * sizeof(int));
#ifdef __linux__
    int flags = MSG_NOSIGNAL | MSG_DONTWAIT;
#else
    int flags = MSG_DONTWAIT;
#endif
    return sendmsg(channel, &message, flags) == (ssize_t)bytes;
}

bool ohc_issuer_rights_receive(int channel, void *data, size_t bytes,
        int *fds, size_t count) {
    if (!data || !bytes || !fds || !count || count > max_rights) return false;
    for (size_t i = 0; i < count; ++i) fds[i] = -1;
    if (!rights_channel(channel)) return false;
    struct iovec payload = {.iov_base = data, .iov_len = bytes};
    union { struct cmsghdr alignment; unsigned char data[CMSG_SPACE((max_rights + 1) * sizeof(int))]; } control = {0};
    struct msghdr message = {.msg_iov = &payload, .msg_iovlen = 1,
        .msg_control = control.data, .msg_controllen = sizeof(control.data)};
    ssize_t received = recvmsg(channel, &message, MSG_DONTWAIT);
    if (received < 0) return false;
    size_t seen = 0, headers = 0;
    bool ok = received == (ssize_t)bytes && !(message.msg_flags & (MSG_TRUNC | MSG_CTRUNC));
    const size_t used = message.msg_controllen;
    for (size_t position = 0; used - position >= sizeof(struct cmsghdr);) {
        struct cmsghdr *header = (void *)(control.data + position);
        ++headers;
        if (header->cmsg_len < CMSG_LEN(0) || header->cmsg_len > used - position) { ok = false; break; }
        size_t size = header->cmsg_len - CMSG_LEN(0);
        size_t step = CMSG_SPACE(size);
        if (step > used - position) position = used; /* final header may be unpadded */
        else position += step;
        if (header->cmsg_level != SOL_SOCKET || header->cmsg_type != SCM_RIGHTS) { ok = false; continue; }
        if (size % sizeof(int)) ok = false;
        for (size_t offset = 0; offset + sizeof(int) <= size; offset += sizeof(int)) {
            int fd;
            memcpy(&fd, CMSG_DATA(header) + offset, sizeof(fd));
            if (seen < count) {
                fds[seen] = fd;
                if (fcntl(fd, F_SETFD, FD_CLOEXEC)) ok = false;
            } else close(fd);
            ++seen;
        }
    }
    if (ok && seen == count && headers == 1) return true;
    for (size_t i = 0; i < count; ++i) {
        if (fds[i] >= 0) close(fds[i]);
        fds[i] = -1;
    }
    return false;
}

/* A bounded local datagram carries exactly one duplicated descriptor. The
 * caller already authenticated the role over Mach; this is only FD custody. */
bool ohc_issuer_lease_offer(ohc_issuer_lease_pair *pair, unsigned role, int channel,
        const ohc_issuer_lease_tag *tag) {
    if (role >= 2 || pair->end[role] < 0 || (role == 1 && pair->end[0] >= 0) ||
        !tag->attempt || !tag->nonce || !live(tag->deadline)) return false;
    if (!ohc_issuer_rights_send(channel, tag, sizeof(*tag), &pair->end[role], 1)) return false;
    close(pair->end[role]);pair->end[role] = -1;
    return true;
}

int ohc_issuer_lease_receive(int channel, uint64_t nonce, uint64_t deadline, bool guard,
        ohc_issuer_lease_tag *tag) {
    ohc_issuer_lease_tag data = {0};
    int fd = -1;
    if (!ohc_issuer_rights_receive(channel, &data, sizeof(data), &fd, 1)) return -1;
    struct sockaddr_un address = {0};
    int type = 0;
    socklen_t length = sizeof(type), address_length = sizeof(address);
    /* Guard receives its end after the owner has closed. The challenge
     * authenticates the offer and the Guard probe requires the paired frame
     * followed by EOF. A live peer address is only required for the owner. */
    if (fd < 0 ||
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
