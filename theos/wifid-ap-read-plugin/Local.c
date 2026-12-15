#define _DARWIN_C_SOURCE 1
#include "Local.h"
#include <fcntl.h>
#include <mach/message.h>
#include <poll.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>

extern int proc_pidpath(int, void *, uint32_t) __attribute__((weak_import));
const struct sockaddr_un ap_address = {
    .sun_len = sizeof(struct sockaddr_un), .sun_family = AF_UNIX, .sun_path = AP_SOCKET
};

bool ap_directory(void) {
    const char *parents[] = {"/private", "/private/var", "/private/var/run", AP_DIRECTORY};
    struct stat st;
    for (size_t i = 0; i < sizeof(parents) / sizeof(*parents); ++i)
        if (lstat(parents[i], &st) || !S_ISDIR(st.st_mode) || st.st_uid || (st.st_mode & 0022))
            return false;
    return (st.st_mode & 07777) == 0700;
}

bool ap_endpoint(struct stat *info) {
    return ap_directory() && !lstat(AP_SOCKET, info) && S_ISSOCK(info->st_mode) &&
        !info->st_uid && (info->st_mode & 07777) == 0600;
}

bool ap_same_endpoint(const struct stat *before) {
    struct stat now;
    return ap_endpoint(&now) && before->st_dev == now.st_dev && before->st_ino == now.st_ino;
}

/* Root diagnostic only. Not an app signing policy or a Demo endpoint. */
bool ap_peer(int fd, const char *expected) {
#ifdef LOCAL_PEERTOKEN
    uid_t uid;
    gid_t gid;
    audit_token_t t, again;
    socklen_t n = sizeof(t);
    if (getpeereid(fd, &uid, &gid) || uid ||
        getsockopt(fd, SOL_LOCAL, LOCAL_PEERTOKEN, &t, &n) || n != sizeof(t) ||
        t.val[1] != uid || t.val[2] != gid || (pid_t)t.val[5] <= 1 || !t.val[7]) return false;
    char actual[4096] = {0}, path[4096];
    struct stat file;
    if (!proc_pidpath || !realpath(expected, path) || stat(path, &file) ||
        !S_ISREG(file.st_mode) || file.st_uid || (file.st_mode & 0022) ||
        proc_pidpath((int)t.val[5], actual, sizeof(actual)) <= 0 || strcmp(actual, path)) return false;
    n = sizeof(again);
    return !getsockopt(fd, SOL_LOCAL, LOCAL_PEERTOKEN, &again, &n) && n == sizeof(again) &&
        !memcmp(&t, &again, sizeof(t));
#else
    (void)fd; (void)expected;
    return false;
#endif
}

bool ap_nonblocking(int fd) {
    int flags = fcntl(fd, F_GETFL), one = 1;
    return flags >= 0 && !fcntl(fd, F_SETFL, flags | O_NONBLOCK) &&
        !fcntl(fd, F_SETFD, FD_CLOEXEC) &&
        !setsockopt(fd, SOL_SOCKET, SO_NOSIGPIPE, &one, sizeof(one));
}

static int64_t now_ms(void) {
    struct timespec now;
    if (clock_gettime(CLOCK_MONOTONIC, &now)) return -1;
    return (int64_t)now.tv_sec * 1000 + now.tv_nsec / 1000000;
}

/* One exact frame through EOF, bounded even when the sender trickles bytes. */
bool ap_receive(int fd, void *buffer, size_t size) {
    int64_t start = now_ms();
    size_t used = 0;
    char extra;
    for (;;) {
        int64_t now = now_ms();
        if (start < 0 || now < start || now - start >= 1500) return false;
        struct pollfd p = {.fd = fd, .events = POLLIN};
        if (poll(&p, 1, (int)(1500 - (now - start))) != 1) return false;
        ssize_t n = used == size ? recv(fd, &extra, 1, 0) :
            recv(fd, (char *)buffer + used, size - used, 0);
        if (n == 0) return used == size;
        if (n < 0 || used == size) return false;
        used += (size_t)n;
    }
}
