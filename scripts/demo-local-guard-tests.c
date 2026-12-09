/* Compile the actual Guard entry into the fixture. Only installed paths,
 * system identity, and the executables at the spawn boundary are substituted. */
#include "DemoDarwin.h"
#include "DemoOwnerBoot.h"
#include <assert.h>
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#if !defined(__APPLE__)
#include <sys/random.h>
static void fixture_random(void *data, size_t size) {
    assert(getrandom(data, size, 0) == (ssize_t)size);
}
#define arc4random_buf fixture_random
#endif
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <unistd.h>

static int fixture_directory(void);
static int fixture_mkdir(const char *, mode_t);
static int fixture_open(const char *, int);
static char *fixture_realpath(const char *, char *);
static int fixture_fstat(int, struct stat *);
static int fixture_fstatat(int, const char *, struct stat *, int);
static bool fixture_parent(const char *);
static bool fixture_peer(int);
static int fixture_spawn(const char *, const char *const[], const demo_fd_map *, size_t, pid_t *);

#define main guard_entry
#define demo_state_directory fixture_directory
#define demo_parent_is fixture_parent
#define demo_app_peer fixture_peer
#define demo_spawn fixture_spawn
#define mkdir fixture_mkdir
#define open fixture_open
#define realpath fixture_realpath
#define fstat fixture_fstat
#define fstatat fixture_fstatat
#include "../theos/demo-local/DemoGuard.c"
#undef main
#undef demo_state_directory
#undef demo_parent_is
#undef demo_app_peer
#undef demo_spawn
#undef mkdir
#undef open
#undef realpath
#undef fstat
#undef fstatat
#undef arc4random_buf

typedef enum { WAIT_FOR_STOP, EXIT_ABNORMALLY, RESTART_RECOVERY, FENCED_START } scenario;
static scenario mode;
static const char *state_path;
static bool apple_daemon = true, apple_tool = true;
static int crash_trigger = -1;
static unsigned observations;

static int fixture_directory(void) {
    return open(state_path, O_RDONLY | O_DIRECTORY | O_CLOEXEC);
}

static int fixture_mkdir(const char *path, mode_t permissions) {
    assert(!strcmp(path, P1_ROOT));
    int directory = fixture_directory();
    assert(directory >= 0);
    int result = mkdirat(directory, "p1", permissions);
    int error = errno;
    close(directory);
    errno = error;
    return result;
}

static int fixture_open(const char *path, int flags) {
    assert(!strcmp(path, P1_ROOT));
    int directory = fixture_directory();
    assert(directory >= 0);
    int fd = openat(directory, "p1", flags);
    int error = errno;
    close(directory);
    errno = error;
    return fd;
}

static char *fixture_realpath(const char *path, char *output) {
    assert(!strcmp(path, OHC_DEMO_STATE "/stack"));
    char stack[4096];
    int length = snprintf(stack, sizeof(stack), "%s/stack", state_path);
    assert(length > 0 && (size_t)length < sizeof(stack));
    return realpath(stack, output);
}

/* Permit CI to run unprivileged; only test-owned files stand in for root-owned
 * files. Preserve file type, mode, link count, inode and all real I/O errors. */
static int fixture_fstat(int fd, struct stat *st) {
    int result = fstat(fd, st);
    if (!result && st->st_uid == geteuid()) st->st_uid = 0;
    return result;
}

static int fixture_fstatat(int fd, const char *path, struct stat *st, int flags) {
    int result = fstatat(fd, path, st, flags);
    if (!result && st->st_uid == geteuid()) st->st_uid = 0;
    return result;
}

static bool fixture_parent(const char *path) {
    assert(!strcmp(path, OHC_DEMO_LAUNCHER));
    return true;
}

static bool fixture_peer(int fd) {
    assert(fd == 3);
    return true;
}

static int read_journal(demo_journal *journal) {
    demo_guard state = {.directory = fixture_directory()};
    assert(state.directory >= 0);
    int result = journal_read(&state);
    if (!result) *journal = state.journal;
    close(state.directory);
    return result;
}

static void fake_child(const char *path, const demo_fd_map *map, size_t count) {
    /* All fixture and Guard fds are allocated in this low range. Close the
     * inherited peer ends so reads genuinely see EOF when Guard closes. */
    for (size_t i = 0; i < count; ++i) assert(map[i].source < 256);
    assert(crash_trigger < 256);
    for (int fd = 3; fd < 256; ++fd) {
        bool keep = fd == crash_trigger;
        for (size_t i = 0; i < count; ++i) keep |= fd == map[i].source;
        if (!keep) close(fd);
    }
    const int channel = count ? map[0].source : -1;
    const int64_t deadline = demo_now() + 10000;
    if (!strcmp(path, OHC_DEMO_OBSERVER)) {
        ohc_demo_bluetooth_sample sample = {
            .daemon_job = apple_daemon ? OHC_N_PRESENT : OHC_N_ABSENT,
            .tool_job = apple_tool ? OHC_N_PRESENT : OHC_N_ABSENT,
            .le_job = apple_daemon ? OHC_N_PRESENT : OHC_N_ABSENT,
            .apple_processes = apple_daemon ? OHC_N_PRESENT : OHC_N_ABSENT,
            .private_processes = OHC_N_ABSENT,
        };
        const int result = 0;
        assert(!demo_write(channel, &result, sizeof(result), deadline));
        assert(!demo_write(channel, &sample, sizeof(sample), deadline));
    } else if (!strcmp(path, OHC_DEMO_DAEMON)) {
        const char ready = OHC_DEMO_READY_BYTE;
        if (mode == EXIT_ABNORMALLY) {
            assert(!demo_write(channel, &ready, 1, deadline));
            char trigger;
            assert(!read_exact(NULL, crash_trigger, &trigger, 1, deadline, false) && trigger == '!');
            _exit(42);
        }
        assert(mode == WAIT_FOR_STOP);
        char stop;
        assert(!read_exact(NULL, channel, &stop, 1, deadline, false) && stop == OHC_DEMO_STOP_BYTE);
        /* The startup ACK was never read. A separate OFF byte is still required. */
        const char stopped[] = {OHC_DEMO_READY_BYTE, OHC_DEMO_OFF_BYTE};
        assert(!demo_write(channel, stopped, sizeof(stopped), deadline));
    } else if (!strcmp(path, OHC_DEMO_OWNER)) {
        demo_owner_boot boot = {0};
        assert(!read_exact(NULL, channel, &boot.video, sizeof(boot.video), deadline, false));
        assert(!demo_write(channel, &boot, sizeof(boot), deadline));
        char message;
        assert(read_exact(NULL, channel, &message, 1, deadline, false) == EPIPE);
    } else {
        assert(!strcmp(path, SERVICE));
    }
    _exit(0);
}

static int fixture_spawn(const char *path, const char *const argv[], const demo_fd_map *map,
                         size_t count, pid_t *child) {
    assert(mode != FENCED_START);
    assert(!strcmp(path, argv[0]));
    if (!strcmp(path, SERVICE)) {
        assert(mode != RESTART_RECOVERY && count == 2);
        demo_journal journal;
        assert(!read_journal(&journal)); /* The real journal precedes every effect. */
        bool load = !strcmp(argv[1], "load");
        assert(load || !strcmp(argv[1], "unload"));
        assert(!argv[3]);
        bool daemon = !strcmp(argv[2], APPLE_DAEMON);
        assert(daemon || !strcmp(argv[2], APPLE_TOOL));
        bool *job = daemon ? &apple_daemon : &apple_tool;
        assert(*job != load);
        *job = load;
    } else {
        assert(count && map[0].target == 3);
        if (!strcmp(path, OHC_DEMO_OBSERVER)) {
            ++observations;
        } else if (!strcmp(path, OHC_DEMO_DAEMON)) {
            demo_journal journal;
            assert(mode != RESTART_RECOVERY && !apple_daemon && !apple_tool);
            assert(!read_journal(&journal) && journal.daemon_intent == 1 && !journal.private_off);
        } else {
            assert(!strcmp(path, OHC_DEMO_OWNER) && mode == EXIT_ABNORMALLY);
        }
    }
    *child = fork();
    if (*child < 0) return errno;
    if (!*child) fake_child(path, map, count);
    return 0;
}

static pid_t run_guard(scenario test, int control[2], int trigger[2]) {
    pid_t pid = fork();
    assert(pid >= 0);
    if (pid) return pid;
    mode = test;
    if (trigger) {
        close(trigger[1]);
        crash_trigger = trigger[0];
    }
    if (control) {
        close(control[0]);
        assert(dup2(control[1], 3) == 3);
        if (control[1] != 3) close(control[1]);
    }
    char *arguments[] = {"openhc-demo-guard", test == RESTART_RECOVERY ? "--recover" : NULL, NULL};
    int result = guard_entry(arguments[1] ? 2 : 1, arguments);
    if (test == RESTART_RECOVERY) assert(observations == 2);
    _exit(result);
}

static void wait_for_exit(pid_t pid, int expected) {
    int status;
    assert(!demo_wait(&pid, &status, demo_now()+5000));
    assert(WIFEXITED(status) && WEXITSTATUS(status) == expected);
}

static ohc_demo_event expect(int fd, ohc_demo_stage stage, int error) {
    ohc_demo_event event;
    int fds[2];
    assert(demo_read_event(fd, &event, fds, demo_now()+5000) == 1);
    assert(event.stage == (uint32_t)stage && event.error == error);
    for (size_t i = 0; i < 2; ++i) if (fds[i] >= 0) close(fds[i]);
    return event;
}

static int start(pid_t *pid, scenario test, int trigger[2]) {
    int control[2];
    assert(!demo_socketpair(control));
    *pid = run_guard(test, control, trigger);
    close(control[1]);
    const char request = OHC_DEMO_START_BYTE;
    assert(!demo_write(control[0], &request, 1, demo_now()+1000));
    expect(control[0], OHC_DEMO_STAGE_CHECKING, 0);
    if (test != FENCED_START) {
        expect(control[0], OHC_DEMO_STAGE_JOURNAL, 0);
        expect(control[0], OHC_DEMO_STAGE_UNLOAD_DAEMON, 0);
        expect(control[0], OHC_DEMO_STAGE_UNLOAD_TOOL, 0);
        expect(control[0], OHC_DEMO_STAGE_RELEASE_CHECK, 0);
    }
    return control[0];
}

static void expect_apple_restored(int fd) {
    expect(fd, OHC_DEMO_STAGE_LOAD_TOOL, 0);
    expect(fd, OHC_DEMO_STAGE_LOAD_DAEMON, 0);
    expect(fd, OHC_DEMO_STAGE_BASELINE_CHECK, 0);
}

static void stop_during_start(bool disconnect) {
    pid_t pid;
    int fd = start(&pid, WAIT_FOR_STOP, NULL);
    const int64_t deadline = demo_now()+3000;
    demo_journal journal;
    for (;;) {
        int result = read_journal(&journal);
        /* The real atomic update can briefly expose pending.next to this observer. */
        assert(!result || result == EIO);
        if (!result && journal.daemon_intent) break;
        assert(demo_now() < deadline);
        usleep(1000);
    }
    if (disconnect) assert(!shutdown(fd, SHUT_WR));
    else {
        const char stop = OHC_DEMO_STOP_BYTE;
        assert(!demo_write(fd, &stop, 1, deadline));
    }
    expect(fd, OHC_DEMO_STAGE_DAEMON, ECANCELED);
    expect(fd, OHC_DEMO_STAGE_OWNER, ECANCELED);
    expect(fd, OHC_DEMO_STAGE_STOPPING, 0);
    expect(fd, OHC_DEMO_STAGE_PRIVATE_OFF, 0);
    expect_apple_restored(fd);
    expect(fd, OHC_DEMO_STAGE_IDLE, 0);
    close(fd);
    wait_for_exit(pid, 0);
    assert(read_journal(&journal) == ENOENT);
}

static void crash_and_restart(void) {
    int trigger[2];
    assert(!pipe(trigger));
    pid_t pid;
    int fd = start(&pid, EXIT_ABNORMALLY, trigger);
    close(trigger[0]);
    expect(fd, OHC_DEMO_STAGE_DAEMON, 0);
    expect(fd, OHC_DEMO_STAGE_OWNER, 0);
    ohc_demo_event owner = expect(fd, OHC_DEMO_STAGE_OWNER_CONNECTED, 0);
    demo_journal saved;
    assert(!read_journal(&saved) && saved.daemon_intent == 1 && !saved.private_off);
    assert(saved.generation == owner.video.generation);
    assert(write(trigger[1], "!", 1) == 1);
    close(trigger[1]);
    ohc_demo_event dead = expect(fd, OHC_DEMO_STAGE_DAEMON, EPIPE);
    assert(WIFEXITED(dead.child_status) && WEXITSTATUS(dead.child_status) == 42);
    expect(fd, OHC_DEMO_STAGE_STOPPING, 0);
    expect(fd, OHC_DEMO_STAGE_PRIVATE_OFF, EPIPE);
    ohc_demo_event status = expect(fd, OHC_DEMO_STAGE_PRIVATE_OFF, EIO);
    assert(status.child_status == dead.child_status);
    expect_apple_restored(fd);
    expect(fd, OHC_DEMO_STAGE_RECOVERY_REQUIRED, EIO);
    close(fd);
    wait_for_exit(pid, 74);

    /* Each invocation starts in a new process with no copy of Guard state. */
    int directory = fixture_directory();
    assert(directory >= 0);
    struct stat before, after;
    assert(!fstatat(directory, "pending", &before, AT_SYMLINK_NOFOLLOW));
    pid = run_guard(RESTART_RECOVERY, NULL, NULL);
    wait_for_exit(pid, 74);
    fd = start(&pid, FENCED_START, NULL);
    expect(fd, OHC_DEMO_STAGE_RECOVERY_REQUIRED, EOWNERDEAD);
    close(fd);
    wait_for_exit(pid, 74);
    demo_journal kept;
    assert(!read_journal(&kept) && !memcmp(&saved, &kept, sizeof(saved)));
    assert(!fstatat(directory, "pending", &after, AT_SYMLINK_NOFOLLOW));
    assert(before.st_dev == after.st_dev && before.st_ino == after.st_ino);
    close(directory);
}

int main(int argc, char **argv) {
    assert(argc == 2 || argc == 3);
    assert(argc == 2 || !strcmp(argv[2], "stop") || !strcmp(argv[2], "restart"));
    char scratch[4096];
    int length = snprintf(scratch, sizeof(scratch), "%s/demo-guard.XXXXXX", argv[1]);
    assert(length > 0 && (size_t)length < sizeof(scratch));
    state_path = mkdtemp(scratch);
    assert(state_path);
    /* Reserve FD 3 for Guard entry, apart from the fixture trigger and control. */
    int reserved = open("/dev/null", O_RDONLY);
    assert(reserved == 3);
    if (argc == 2 || !strcmp(argv[2], "stop")) {
        stop_during_start(false);
        stop_during_start(true);
        puts("Demo Guard startup Stop and EOF cancellation passed");
    }
    if (argc == 2 || !strcmp(argv[2], "restart")) {
        crash_and_restart();
        puts("Demo Guard daemon exit, restart and durable recovery fence passed");
    }
    close(reserved);
    int directory = fixture_directory();
    assert(directory >= 0);
    if (argc == 2 || !strcmp(argv[2], "restart")) assert(!unlinkat(directory, "pending", 0));
    assert(!unlinkat(directory, "guard.lock", 0));
    assert(!unlinkat(directory, "p1/start.lock", 0));
    assert(!unlinkat(directory, "p1", AT_REMOVEDIR));
    assert(!unlinkat(directory, "stack", AT_REMOVEDIR));
    close(directory);
    assert(!rmdir(state_path));
}
