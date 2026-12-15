#ifndef OHC_DEMO_DARWIN_H
#define OHC_DEMO_DARWIN_H
#include "DemoLocal.h"
#include <stdbool.h>
#include <stddef.h>
#include <sys/types.h>

#define OHC_DEMO_START_BYTE 'S'
#define OHC_DEMO_START_NETWORK_BYTE 'N'
#define OHC_DEMO_HOTSPOT_TEST_BYTE 'H'
#define OHC_DEMO_STOP_BYTE 'X'
#define OHC_DEMO_READY_BYTE 'R'
#define OHC_DEMO_OFF_BYTE 'O'
#define OHC_DEMO_GUARD_FD 3
#define OHC_DEMO_OWNER_CONTROL_FD 4
#define OHC_DEMO_OWNER_MEDIA_FD 5
#define OHC_DEMO_OWNER_STACK_FD 6
#define OHC_DEMO_DAEMON_STACK_FD 4
#define OHC_DEMO_TIMEOUT_MS 240000

typedef struct {
    int source;
    int target;
} demo_fd_map;

typedef struct {
    int32_t error;
    int32_t status;
} demo_command_result;

int64_t demo_now(void);
int demo_poll(int fd, short events, int64_t deadline);
int demo_configure_fd(int fd);
int demo_socketpair(int pair[2]);
int demo_write(int fd, const void *bytes, size_t count, int64_t deadline);
int demo_send_event(int fd, const ohc_demo_event *, const int owner_fds[2], int64_t deadline);
int demo_read_event(int fd, ohc_demo_event *, int owner_fds[2], int64_t deadline);
int demo_spawn(const char *path, const char *const argv[], const demo_fd_map *, size_t, pid_t *);
int demo_wait(pid_t *child, int *status, int64_t deadline);
int demo_terminate(pid_t *child, int64_t deadline);
/* Readable ARM ACK bytes are not a revocation; EOF is. Does not consume data. */
bool demo_channel_live(int fd);
void demo_owner_fence_guard_reads(int fd);
bool demo_parent_is(const char *expected);
bool demo_app_peer(int fd);
int demo_state_directory(void);
#endif
