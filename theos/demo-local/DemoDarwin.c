#include "DemoDarwin.h"
#include "DemoOwnerBoot.h"
#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <signal.h>
#include <spawn.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>
#ifdef __APPLE__
#include <sys/un.h>
#include <mach/message.h>
extern int proc_pidpath(int, void *, uint32_t);
extern int csops_audittoken(pid_t, unsigned int, void *, size_t, audit_token_t *) __attribute__((weak_import));
#else
#define POSIX_SPAWN_CLOEXEC_DEFAULT 0
#endif

int64_t demo_now(void) {
    struct timespec now;
    return clock_gettime(CLOCK_MONOTONIC, &now) ? -1 : (int64_t)now.tv_sec * 1000 + now.tv_nsec / 1000000;
}

int demo_poll(int fd, short events, int64_t deadline) {
    for (;;) {
        int64_t now = demo_now();
        if (now < 0) return -1;
        struct pollfd item = {fd, events, 0};
        int result = poll(&item, 1, deadline > now ? (int)(deadline - now) : 0);
        if (result < 0 && errno == EINTR) continue;
        if (result == 0) errno = ETIMEDOUT;
        if (result > 0 && (item.revents & POLLNVAL)) { errno = EBADF; return -1; }
        return result;
    }
}

int demo_configure_fd(int fd) {
    int flags = fcntl(fd, F_GETFL);
#ifdef __APPLE__
    int yes = 1;
    if (setsockopt(fd, SOL_SOCKET, SO_NOSIGPIPE, &yes, sizeof(yes))) return -1;
#endif
    if (flags < 0 || fcntl(fd, F_SETFD, FD_CLOEXEC) || fcntl(fd, F_SETFL, flags | O_NONBLOCK)) return -1;
    return 0;
}

int demo_socketpair(int pair[2]) {
    if (socketpair(AF_UNIX, SOCK_STREAM, 0, pair)) return -1;
    if (!demo_configure_fd(pair[0]) && !demo_configure_fd(pair[1])) return 0;
    int error = errno;
    close(pair[0]); close(pair[1]);
    pair[0] = pair[1] = -1;
    errno = error;
    return -1;
}

#ifdef MSG_NOSIGNAL
#define DEMO_SEND_FLAGS MSG_NOSIGNAL
#else
#define DEMO_SEND_FLAGS 0
#endif

int demo_write(int fd, const void *bytes, size_t count, int64_t deadline) {
    const char *next = bytes;
    while (count) {
        if (demo_poll(fd, POLLOUT, deadline) <= 0) return -1;
        ssize_t n = send(fd, next, count, DEMO_SEND_FLAGS);
        if (n < 0 && (errno == EINTR || errno == EAGAIN || errno == EWOULDBLOCK)) continue;
        if (n == 0) {errno=EPIPE;return -1;}
        if (n < 0) return -1;
        next += n;
        count -= (size_t)n;
    }
    return 0;
}

/* Send a single frame-start byte with descriptors. The payload is separately
 * framed so the receiver can always associate ancillary data with a boundary. */
int demo_send_event(int fd, const ohc_demo_event *event, const int fds[2], int64_t deadline) {
    char start = 'D';
    struct iovec bytes = {&start, 1};
    union { struct cmsghdr header; unsigned char bytes[CMSG_SPACE(2 * sizeof(int))]; } ancillary = {0};
    struct msghdr message = {.msg_iov = &bytes, .msg_iovlen = 1};
    if (fds) {
        message.msg_control = ancillary.bytes;
        message.msg_controllen = sizeof(ancillary.bytes);
        struct cmsghdr *header = CMSG_FIRSTHDR(&message);
        header->cmsg_level = SOL_SOCKET;
        header->cmsg_type = SCM_RIGHTS;
        header->cmsg_len = CMSG_LEN(2 * sizeof(int));
        memcpy(CMSG_DATA(header), fds, 2 * sizeof(int));
    }
    for (;;) {
        if (demo_poll(fd, POLLOUT, deadline) <= 0) return -1;
        ssize_t n = sendmsg(fd, &message, DEMO_SEND_FLAGS);
        if (n == 1) break;
        if (n == 0) {errno=EPIPE;return -1;}
        if (errno != EINTR && errno != EAGAIN && errno != EWOULDBLOCK) return -1;
    }
    if (!demo_write(fd, event, sizeof(*event), deadline)) return 0;
    int error = errno;
    shutdown(fd, SHUT_RDWR);
    errno = error;
    return -1;
}

/* Return every received fd or close it, including malformed/truncated frames.
 * A timeout before a frame starts can be retried. A partial frame is terminal. */
static ssize_t receive(int fd, void *buffer, size_t count, int owner_fds[2], int64_t deadline) {
    struct iovec bytes = {buffer, count};
    union { struct cmsghdr header; unsigned char bytes[CMSG_SPACE(16 * sizeof(int))]; } ancillary = {0};
    struct msghdr msg = {.msg_iov = &bytes, .msg_iovlen = 1, .msg_control = ancillary.bytes,
        .msg_controllen = sizeof(ancillary.bytes)};
    ssize_t n;
    do {
        if (demo_poll(fd, POLLIN, deadline) <= 0) return -1;
        msg.msg_controllen = sizeof(ancillary.bytes);
        msg.msg_flags = 0;
        n = recvmsg(fd, &msg, 0);
    } while (n < 0 && (errno == EINTR || errno == EAGAIN || errno == EWOULDBLOCK));
    if (n < 0) return -1;
    bool valid = !(msg.msg_flags & (MSG_CTRUNC | MSG_TRUNC));
    unsigned received = 0;
    for (struct cmsghdr *header = CMSG_FIRSTHDR(&msg); header; header = CMSG_NXTHDR(&msg, header)) {
        if (header->cmsg_level != SOL_SOCKET || header->cmsg_type != SCM_RIGHTS || header->cmsg_len < CMSG_LEN(0)) {
            valid = false;
            continue;
        }
        size_t length = header->cmsg_len - CMSG_LEN(0);
        if (length % sizeof(int)) valid = false;
        for (size_t i = 0; i < length / sizeof(int); i++) {
            int passed;
            memcpy(&passed, CMSG_DATA(header) + i * sizeof(int), sizeof(passed));
            if (owner_fds && received < 2 && !fcntl(passed, F_SETFD, FD_CLOEXEC)) owner_fds[received++] = passed;
            else { close(passed); valid = false; }
        }
    }
    if (!valid || (received && received != 2)) { errno = EPROTO; return -1; }
    return n;
}

int demo_read_event(int fd, ohc_demo_event *event, int fds[2], int64_t deadline) {
    char start;
    fds[0] = fds[1] = -1;
    *event = (ohc_demo_event){0};
    ssize_t n = receive(fd, &start, 1, fds, deadline);
    if (!n) return 0;
    if (n < 0 && errno == ETIMEDOUT) return -1;
    size_t used = 0;
    if (n == 1 && start == 'D') {
        while (used < sizeof(*event)) {
            n = receive(fd, (char *)event + used, sizeof(*event) - used, NULL, deadline);
            if (n <= 0) break;
            used += (size_t)n;
        }
    }
    if (used == sizeof(*event) && !event->reserved &&
        event->stage >= OHC_DEMO_STAGE_CHECKING && event->stage <= OHC_DEMO_STAGE_HOTSPOT_TEST_STATUS &&
        ((event->stage == OHC_DEMO_STAGE_OWNER_CONNECTED) == (fds[0] >= 0 && fds[1] >= 0))) return 1;
    if (fds[0] >= 0) close(fds[0]);
    if (fds[1] >= 0) close(fds[1]);
    fds[0] = fds[1] = -1;
    shutdown(fd, SHUT_RDWR);
    errno = EPROTO;
    return -1;
}

int demo_owner_hotspot_arm(int fd,uint64_t generation,int64_t deadline,bool *borrowed) {
    const char arm=DEMO_OWNER_HOTSPOT_ARM_BYTE;
    *borrowed=false;
    if(!generation || generation>INT64_MAX)return EINVAL;
    if(demo_now()>=deadline)return ETIMEDOUT;
    if(demo_write(fd,&arm,1,deadline) || demo_write(fd,&generation,sizeof(generation),deadline))return errno;
    int32_t result;
    size_t used=0;
    while(used<sizeof(result)) {
        if(demo_now()>=deadline)return ETIMEDOUT;
        ssize_t n=receive(fd,(char *)&result+used,sizeof(result)-used,NULL,deadline);
        if(n<=0)return n?errno:EPIPE;
        used+=(size_t)n;
    }
    if(demo_now()>=deadline)return ETIMEDOUT;
    if(result==DEMO_OWNER_HOTSPOT_BORROWED_ACK) {*borrowed=true;return 0;}
    return result>=0?result:EPROTO;
}

int demo_spawn(const char *path, const char *const argv[], const demo_fd_map *map, size_t count, pid_t *child) {
    posix_spawn_file_actions_t actions;
    posix_spawnattr_t attr;
    struct stat executable;
    if(stat(path,&executable))return errno;
    if(!S_ISREG(executable.st_mode) || executable.st_uid!=0 || (executable.st_mode&0022))return EPERM;
    int error = posix_spawn_file_actions_init(&actions);
    if (error) return error;
    error = posix_spawnattr_init(&attr);
    if (error) { posix_spawn_file_actions_destroy(&actions); return error; }
    int sources[8];
    size_t used = 0;
    if (count > sizeof(sources)/sizeof(sources[0])) error = EINVAL;
    if (!error) error = posix_spawnattr_setflags(&attr, POSIX_SPAWN_CLOEXEC_DEFAULT);
    for (int fd = 0; fd < 3 && !error; fd++) error = posix_spawn_file_actions_adddup2(&actions, fd, fd);
    for (size_t i = 0; i < count && !error; i++) {
        int copy = fcntl(map[i].source, F_DUPFD_CLOEXEC, 10);
        if (copy < 0) { error = errno; break; }
        sources[used++] = copy;
        error = posix_spawn_file_actions_adddup2(&actions, copy, map[i].target);
        if (!error) error = posix_spawn_file_actions_addclose(&actions, copy);
    }
    char *const env[] = {"PATH=/usr/bin:/bin", "LC_ALL=C", NULL};
    if (!error) error = posix_spawn(child, path, &actions, &attr, (char *const *)argv, env);
    while (used) close(sources[--used]);
    posix_spawnattr_destroy(&attr);
    posix_spawn_file_actions_destroy(&actions);
    return error;
}

int demo_wait(pid_t *child, int *status, int64_t deadline) {
    while (*child > 0) {
        pid_t pid = waitpid(*child, status, WNOHANG);
        if (pid == *child) { *child = 0; return 0; }
        if (pid < 0 && errno != EINTR) return errno;
        if (demo_now() >= deadline) return ETIMEDOUT;
        const struct timespec pause = {0, 10000000};
        nanosleep(&pause, NULL);
    }
    return ECHILD;
}

int demo_terminate(pid_t *child, int64_t deadline) {
    if (*child <= 0) return 0;
    if (kill(*child, SIGTERM) && errno != ESRCH) return errno;
    int status;
    int error = demo_wait(child, &status, demo_now() + 500);
    if (error != ETIMEDOUT) return error;
    if (kill(*child, SIGKILL) && errno != ESRCH) return errno;
    return demo_wait(child, &status, deadline);
}

#ifdef __APPLE__
static bool process_path(pid_t pid, const char *fixed) {
    char actual[4096], expected[4096];
    struct stat file;
    return realpath(fixed, expected) && !stat(expected, &file) && S_ISREG(file.st_mode) &&
        file.st_uid == 0 && !(file.st_mode & 0022) && proc_pidpath(pid, actual, sizeof(actual)) > 0 &&
        !strcmp(actual, expected);
}
#endif

void demo_owner_fence_guard_reads(int fd) {
    (void)shutdown(fd,SHUT_RD);
}

bool demo_channel_live(int fd) {
    char byte;
    ssize_t n=recv(fd,&byte,1,MSG_PEEK|MSG_DONTWAIT);
    return n>0 || (n<0 && (errno==EAGAIN || errno==EWOULDBLOCK));
}

bool demo_parent_is(const char *expected) {
#ifdef __APPLE__
    pid_t parent = getppid();
    return geteuid() == 0 && parent > 1 && process_path(parent, expected) && parent == getppid();
#else
    (void)expected;
    return false;
#endif
}

bool demo_app_peer(int fd) {
#if defined(__APPLE__) && defined(LOCAL_PEERTOKEN)
    /* Darwin csops CS_OPS_STATUS=0 and CS_OPS_IDENTITY=11. Authenticate
     * the exact audit-token incarnation and installed App executable. */
    audit_token_t token, again;
    socklen_t length = sizeof(token);
    if (getsockopt(fd, SOL_LOCAL, LOCAL_PEERTOKEN, &token, &length) || length != sizeof(token) ||
        token.val[1] != 501 || !token.val[7] || !csops_audittoken) return false;
    pid_t pid = (pid_t)token.val[5];
    uint32_t flags = 0;
    unsigned char identity[256] = {0};
    if (pid <= 1 || !process_path(pid, OHC_DEMO_APP) ||
        csops_audittoken(pid, 0, &flags, sizeof(flags), &token) || !(flags & 1u) ||
        csops_audittoken(pid, 11, identity, sizeof(identity), &token) ||
        memcmp(identity + 8, OHC_DEMO_APP_ID, sizeof(OHC_DEMO_APP_ID))) return false;
    length = sizeof(again);
    return !getsockopt(fd, SOL_LOCAL, LOCAL_PEERTOKEN, &again, &length) && length == sizeof(again) &&
        !memcmp(&again, &token, sizeof(token)) && process_path(pid, OHC_DEMO_APP);
#else
    (void)fd;
    return false;
#endif
}

int demo_state_directory(void) {
    if (mkdir(OHC_DEMO_STATE, 0700) && errno != EEXIST) return -1;
    int dir = open(OHC_DEMO_STATE, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
    if (dir < 0) return -1;
    struct stat info;
    if (!fstat(dir, &info) && S_ISDIR(info.st_mode) && info.st_uid == 0 && (info.st_mode & 07777) == 0700) return dir;
    close(dir);
    errno = EPERM;
    return -1;
}
