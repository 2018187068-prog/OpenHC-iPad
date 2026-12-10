/* Compile the actual Guard entry into the fixture. Only installed paths,
 * system identity, and the executables at the spawn boundary are substituted. */
#include "DemoDarwin.h"
#include "DemoOwnerBoot.h"
#include <assert.h>
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdarg.h>
#include <syslog.h>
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
static ssize_t fixture_write(int, const void *, size_t);
static int fixture_fstatat(int, const char *, struct stat *, int);
static bool fixture_parent(const char *);
static bool fixture_peer(int);
static bool fixture_hotspot_custody(void);
static void fixture_syslog(int, const char *, ...);
static int fixture_spawn(const char *, const char *const[], const demo_fd_map *, size_t, pid_t *);

#define main guard_entry
#define demo_state_directory fixture_directory
#define demo_parent_is fixture_parent
#define demo_app_peer fixture_peer
#define demo_spawn fixture_spawn
#define demo_hotspot_effect_custody fixture_hotspot_custody
#define mkdir fixture_mkdir
#define open fixture_open
#define realpath fixture_realpath
#define fstat fixture_fstat
#define write fixture_write
#define fstatat fixture_fstatat
#define syslog fixture_syslog
#include "../theos/demo-local/DemoGuard.c"
#undef main
#undef demo_state_directory
#undef demo_parent_is
#undef demo_app_peer
#undef demo_spawn
#undef demo_hotspot_effect_custody
extern bool demo_hotspot_effect_custody(void);
#undef mkdir
#undef open
#undef realpath
#undef fstat
#undef write
#undef fstatat
#undef syslog
#undef arc4random_buf

typedef enum { WAIT_FOR_STOP, EXIT_ABNORMALLY, RESTART_RECOVERY, FENCED_START,
    RELEASE_LE_PRESENT, RETRY_RELEASE_RECOVERY, STOP_DURING_LE_UNLOAD, FAIL_LE_UNLOAD,
    LE_NOT_RUNNING, RETRY_LE, NETWORK_UNSET, NETWORK_CONFIGURED, HOTSPOT_CLEAN, HOTSPOT_STICKY, HOTSPOT_FRESH, HOTSPOT_CANCEL, HOTSPOT_DENIED, HOTSPOT_PREEXISTING, HOTSPOT_CRASH } scenario;
static scenario mode;
static const char fixture_ssid[]="Fixture Network";
static const char fixture_passphrase[]="fixture-only-123";

static bool hotspot_session(scenario test) {return test==HOTSPOT_CLEAN || test==HOTSPOT_STICKY || test==HOTSPOT_CRASH;}
static bool configured(scenario test) {
    return test==NETWORK_CONFIGURED || hotspot_session(test) || test==HOTSPOT_CANCEL || test==HOTSPOT_DENIED || test==HOTSPOT_PREEXISTING;
}
static bool network_scenario(scenario test) {return test==NETWORK_UNSET || configured(test);}
static bool fixture_hotspot_custody(void) {
    return hotspot_session(mode) || mode==HOTSPOT_FRESH || mode==HOTSPOT_CANCEL || mode==HOTSPOT_PREEXISTING || demo_hotspot_effect_custody();
}
static unsigned hotspot_off_calls, hotspot_samples;
static pid_t hotspot_owner;

static const char *state_path;
static bool apple_daemon = true, apple_tool = true, apple_le = true, apple_le_running = true;
static int crash_trigger = -1;
static unsigned observations;
static bool release_diagnosed, restore_diagnosed;
static bool short_diagnostic_write;

static ssize_t fixture_write(int fd, const void *bytes, size_t size) {
    if (short_diagnostic_write) {
        assert(size > 5 && !memcmp(bytes, "DEMO_", 5));
        size /= 2;
    }
    return write(fd, bytes, size);
}

static void fixture_syslog(int level, const char *format, ...) {
    assert(level == LOG_NOTICE);
    char line[320];
    va_list args;
    va_start(args, format);
    int n = vsnprintf(line, sizeof(line), format, args);
    va_end(args);
    assert(n > 0 && (size_t)n < sizeof(line));
    if (mode == RELEASE_LE_PRESENT) {
        if (strstr(line, "mode=session check=release ")) {
            assert(!release_diagnosed && strstr(line, "probe_errno=0 reason=0") && strstr(line, "blockers=0x0c"));
            release_diagnosed = true;
        } else if (strstr(line, "mode=session check=private-before-restore ")) {
            char expected[64];
            snprintf(expected, sizeof(expected), "probe_errno=%d reason=%u", EAGAIN, (unsigned)OHC_DEMO_OBS_PID_CHURN);
            char timed_out[64];
            snprintf(timed_out, sizeof(timed_out), "probe_errno=%d reason=%u", ETIMEDOUT, (unsigned)OHC_DEMO_OBS_TRANSPORT);
            assert((strstr(line, expected) || strstr(line, timed_out)) && strstr(line, "complete=0 blockers=0x00"));
        } else if (strstr(line, "mode=session outcome=private-absence-unconfirmed ")) {
            restore_diagnosed = true;
        }
    } else if (mode == RETRY_RELEASE_RECOVERY && strstr(line, "mode=launcher-retry outcome=pending-cleared errno=0")) {
        restore_diagnosed = true;
    }
}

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

static void fake_child(const char *path, const char *const argv[], const demo_fd_map *map, size_t count) {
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
        if (argv[1]) {
            demo_journal journal;
            assert(!read_journal(&journal));
            if (mode==HOTSPOT_CANCEL) {
                assert(journal.version==1 && journal.hotspot==DEMO_HOTSPOT_NONE);
                signal(SIGTERM, SIG_DFL);
                assert(write(crash_trigger, "!", 1)==1);
                for (;;) pause(); // Stop can now arrive while ARM waits for the sample.
            }
            const int ok=0;
            assert(!demo_write(channel,&ok,sizeof(ok),deadline));
            if (!strcmp(argv[1],"--hotspot-sample")) {
                ohc_hotspot_facts facts={OHC_HOTSPOT_OFF,OHC_HOTSPOT_BRIDGE_DOWN};
                if (journal.hotspot==DEMO_HOTSPOT_ARMED || mode==HOTSPOT_PREEXISTING)
                    facts=(ohc_hotspot_facts){OHC_HOTSPOT_ON,OHC_HOTSPOT_BRIDGE_UP};
                if (journal.hotspot==DEMO_HOTSPOT_OFF_ATTEMPTED && (mode==HOTSPOT_STICKY || mode==HOTSPOT_CRASH))
                    facts=(ohc_hotspot_facts){OHC_HOTSPOT_OFF,OHC_HOTSPOT_BRIDGE_UP};
                assert(!demo_write(channel,&facts,sizeof(facts),deadline));
            }
            _exit(0);
        }
        ohc_demo_bluetooth_sample sample = {
            .daemon_job = apple_daemon ? OHC_N_PRESENT : OHC_N_ABSENT,
            .tool_job = apple_tool ? OHC_N_PRESENT : OHC_N_ABSENT,
            .le_job = apple_le ? OHC_N_PRESENT : OHC_N_ABSENT,
            .le_running = apple_le_running,
            .apple_processes = (apple_daemon || apple_tool || apple_le_running) ? OHC_N_PRESENT : OHC_N_ABSENT,
            .private_processes = OHC_N_ABSENT,
        };
        int result = 0;
        if (release_diagnosed) {
            result = EAGAIN;
            sample = (ohc_demo_bluetooth_sample){.reason = OHC_DEMO_OBS_PID_CHURN};
        } else if (mode == WAIT_FOR_STOP && observations == 3) {
            result = EAGAIN;
            sample = (ohc_demo_bluetooth_sample){.reason = OHC_DEMO_OBS_JOB_BEFORE, .job = 1, .launch_status = -1};
        }
        /* Pace repeated complete samples while the registered LE job stays stopped. */
        if (mode == LE_NOT_RUNNING && observations > 3) usleep(20000);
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
        assert(mode == WAIT_FOR_STOP || mode == LE_NOT_RUNNING || network_scenario(mode));
        if (network_scenario(mode)) assert(!demo_write(channel, &ready, 1, deadline));
        char stop;
        assert(!read_exact(NULL, channel, &stop, 1, deadline, false) && stop == OHC_DEMO_STOP_BYTE);
        /* The startup ACK was never read. A separate OFF byte is still required. */
        const char stopped[] = {OHC_DEMO_READY_BYTE, OHC_DEMO_OFF_BYTE};
        if (network_scenario(mode)) assert(!demo_write(channel, stopped + 1, 1, deadline));
        else assert(!demo_write(channel, stopped, sizeof(stopped), deadline));
    } else if (!strcmp(path, OHC_DEMO_OWNER)) {
        demo_owner_input input;
        assert(!read_exact(NULL, channel, &input, DEMO_OWNER_INPUT_WIRE_SIZE, deadline, false));
        assert(demo_network_valid(&input.network));
        if (configured(mode)) {
            assert(input.network.state == DEMO_NETWORK_CONFIGURED);
            assert(input.network.name_len == sizeof(fixture_ssid) - 1);
            assert(input.network.passphrase_len == sizeof(fixture_passphrase) - 1);
            assert(!memcmp(input.network.name, fixture_ssid, input.network.name_len));
            assert(!memcmp(input.network.passphrase, fixture_passphrase, input.network.passphrase_len));
        } else assert(input.network.state == DEMO_NETWORK_UNSET);
        demo_owner_boot boot = {.video=input.video};
        assert(!demo_write(channel, &boot, sizeof(boot), deadline));
        if (mode==HOTSPOT_CANCEL) {
            assert(demo_owner_hotspot_arm(channel,boot.video.generation,deadline)==EPIPE);
            _exit(0);
        }
        if (mode==HOTSPOT_DENIED || mode==HOTSPOT_PREEXISTING) {
            int denial=mode==HOTSPOT_DENIED?ENOTSUP:EBUSY;
            assert(demo_owner_hotspot_arm(channel,boot.video.generation,deadline)==denial);
            demo_journal durable;
            assert(!read_journal(&durable) && durable.version==1 && durable.hotspot==DEMO_HOTSPOT_NONE);
        }
        if (hotspot_session(mode)) {
            // Synthetic Owner: tests the private request/ACK, not FE36 authentication.
            assert(!demo_owner_hotspot_arm(channel,boot.video.generation,deadline));
            demo_journal durable;
            assert(!read_journal(&durable) && durable.version==2 && durable.generation==boot.video.generation);
            assert(durable.hotspot==DEMO_HOTSPOT_ARMED);
        }
        if (network_scenario(mode)) {
            const uint8_t denial=configured(mode)?DEMO_NETWORK_DENIED_PLATFORM:DEMO_NETWORK_DENIED_UNSET;
            assert(!demo_write(channel, &denial, sizeof(denial), deadline));
        }
        if (mode==HOTSPOT_CRASH)_exit(42);
        char message;
        assert(read_exact(NULL, channel, &message, 1, deadline, false) == EPIPE);
    } else {
        assert(!strcmp(path, SERVICE));
        bool le_unload = !strcmp(argv[1], "unload") && !strcmp(argv[2], APPLE_LE);
        if (mode == STOP_DURING_LE_UNLOAD && le_unload) {
            signal(SIGTERM, SIG_DFL);
            assert(write(crash_trigger, "!", 1) == 1);
            for (;;) pause();
        }
        if (mode == FAIL_LE_UNLOAD && le_unload) _exit(42);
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
        if (!strcmp(argv[1], "kickstart")) {
            assert(!strcmp(argv[2], "system/com.apple.BTServer.le") && !argv[3]);
            assert(apple_le && !apple_le_running && apple_daemon && apple_tool);
            if (mode != LE_NOT_RUNNING) apple_le_running = true;
        } else {
            bool load = !strcmp(argv[1], "load");
            assert(load || !strcmp(argv[1], "unload"));
            assert(!argv[3]);
            bool *job;
            if (!strcmp(argv[2], "/System/Library/LaunchDaemons/com.apple.bluetoothd.plist")) job = &apple_daemon;
            else if (!strcmp(argv[2], "/System/Library/LaunchDaemons/com.apple.BlueTool.plist")) job = &apple_tool;
            else {
                assert(!strcmp(argv[2], "/System/Library/LaunchDaemons/com.apple.BTServer.le.plist"));
                job = &apple_le;
            }
            assert(*job != load);
            if (load) {
                assert(observations >= (mode == RETRY_RELEASE_RECOVERY ? 1u : 2u));
                if (mode == WAIT_FOR_STOP)
                    assert(observations == 4 && journal.daemon_intent && journal.private_off);
            }
            /* Failure before the effect and success with no effect both leave LE
             * present. Stop below models interruption after LE was removed. */
            if (load || job != &apple_le || (mode != FAIL_LE_UNLOAD && mode != RELEASE_LE_PRESENT)) {
                *job = load;
                if (job == &apple_le) apple_le_running = false;
            }
        }
    } else {
        assert(count && map[0].target == 3);
        if (!strcmp(path, OHC_DEMO_OBSERVER)) {
            if (argv[1]) {
                assert(fixture_hotspot_custody() && count==3 && map[1].target==4 && map[2].target==5 && !argv[2]);
                if (!strcmp(argv[1],"--hotspot-off")) {
                    demo_journal journal;
                    assert(!read_journal(&journal) && journal.hotspot==DEMO_HOTSPOT_OFF_ATTEMPTED);
                    if (hotspot_owner) {
                        int status;
                        assert(waitpid(hotspot_owner,&status,WNOHANG)==-1 && errno==ECHILD);
                    }
                    assert(++hotspot_off_calls==1);
                } else {
                    assert(!strcmp(argv[1],"--hotspot-sample"));
                    ++hotspot_samples;
                }
            } else ++observations;
        } else if (!strcmp(path, OHC_DEMO_DAEMON)) {
            demo_journal journal;
            assert((mode == WAIT_FOR_STOP || mode == EXIT_ABNORMALLY || mode == LE_NOT_RUNNING || network_scenario(mode)) &&
                   !apple_daemon && !apple_tool && !apple_le);
            assert(!read_journal(&journal) && journal.daemon_intent == 1 && !journal.private_off);
        } else {
            assert(!strcmp(path, OHC_DEMO_OWNER) && (mode == EXIT_ABNORMALLY || network_scenario(mode)));
        }
    }
    *child = fork();
    if (*child < 0) return errno;
    if (!*child) fake_child(path, argv, map, count);
    if (hotspot_session(mode) && !strcmp(path,OHC_DEMO_OWNER))hotspot_owner=*child;
    return 0;
}

static pid_t run_guard(scenario test, int control[2], int trigger[2]) {
    pid_t pid = fork();
    assert(pid >= 0);
    if (pid) return pid;
    mode = test;
    /* A delayed unload can finish between the failed release sample and
     * the fresh Guard. Recovery must reconstruct all three from pending. */
    if (test == RETRY_RELEASE_RECOVERY) apple_daemon = apple_tool = apple_le = apple_le_running = false;
    if (test == RETRY_LE) apple_le_running = false;
    demo_hotspot_intent before=DEMO_HOTSPOT_NONE;
    if (test==HOTSPOT_FRESH) {
        demo_journal existing;
        assert(!read_journal(&existing));
        before=existing.hotspot;
    }
    if (trigger) {
        bool signal_started = test == STOP_DURING_LE_UNLOAD || test==HOTSPOT_CANCEL;
        close(trigger[signal_started ? 0 : 1]);
        crash_trigger = trigger[signal_started ? 1 : 0];
    }
    if (control) {
        close(control[0]);
        assert(dup2(control[1], 3) == 3);
        if (control[1] != 3) close(control[1]);
    }
    char *arguments[] = {"openhc-demo-guard",
        (test == RESTART_RECOVERY || test == RETRY_RELEASE_RECOVERY || test == RETRY_LE || test==HOTSPOT_FRESH) ? "--recover" : NULL, NULL};
    int result = guard_entry(arguments[1] ? 2 : 1, arguments);
    if (test == RESTART_RECOVERY) assert(observations == 2);
    if (test == RELEASE_LE_PRESENT) assert(release_diagnosed && restore_diagnosed);
    if (test == RETRY_RELEASE_RECOVERY) assert(observations == 2 && apple_daemon && apple_tool && apple_le && restore_diagnosed);
    if (test == WAIT_FOR_STOP) assert(observations == 5 && apple_daemon && apple_tool && apple_le);
    if (test == RETRY_LE) assert(observations == 2 && apple_le_running);
    if (hotspot_session(test)) assert(hotspot_off_calls==1 && apple_le_running);
    if (test==HOTSPOT_CANCEL || test==HOTSPOT_PREEXISTING)
        assert(hotspot_samples==1 && !hotspot_off_calls && apple_le_running);
    if (!fixture_hotspot_custody())assert(!hotspot_samples && !hotspot_off_calls);
    if (test==HOTSPOT_FRESH)assert(hotspot_off_calls==(before==DEMO_HOTSPOT_ARMED?1u:0u));
    _exit(result);
}

static void wait_for_exit(pid_t pid, int expected) {
    int status;
    assert(!demo_wait(&pid, &status, demo_now()+5000));
    assert(WIFEXITED(status) && WEXITSTATUS(status) == expected);
}

static ohc_demo_event expect_errno(int fd, ohc_demo_stage stage, int error, int alternate_error) {
    ohc_demo_event event;
    int fds[2];
    assert(demo_read_event(fd, &event, fds, demo_now()+12000) == 1);
    assert(event.stage == (uint32_t)stage && (event.error == error || event.error == alternate_error));
    for (size_t i = 0; i < 2; ++i) if (fds[i] >= 0) close(fds[i]);
    return event;
}

static ohc_demo_event expect(int fd, ohc_demo_stage stage, int error) {
    return expect_errno(fd, stage, error, error);
}

static int begin(pid_t *pid, scenario test, int trigger[2]) {
    int control[2];
    assert(!demo_socketpair(control));
    *pid = run_guard(test, control, trigger);
    close(control[1]);
    const char request = configured(test)?OHC_DEMO_START_NETWORK_BYTE:OHC_DEMO_START_BYTE;
    assert(!demo_write(control[0], &request, 1, demo_now()+1000));
    if (configured(test)) {
        demo_network_input input;
        demo_network_pack(&input,fixture_ssid,sizeof(fixture_ssid)-1,fixture_passphrase,sizeof(fixture_passphrase)-1);
        /* One split frame proves the Guard reads settings before interpreting Stop. */
        assert(!demo_write(control[0], &input, 2, demo_now()+1000));
        assert(!demo_write(control[0], (char *)&input+2, sizeof(input)-2, demo_now()+1000));
    }
    expect(control[0], OHC_DEMO_STAGE_CHECKING, 0);
    if (test != FENCED_START) {
        expect(control[0], OHC_DEMO_STAGE_JOURNAL, 0);
        expect(control[0], OHC_DEMO_STAGE_UNLOAD_DAEMON, 0);
        expect(control[0], OHC_DEMO_STAGE_UNLOAD_TOOL, 0);
    }
    return control[0];
}

static int start(pid_t *pid, scenario test, int trigger[2]) {
    int fd = begin(pid, test, trigger);
    if (test != FENCED_START) {
        expect(fd, OHC_DEMO_STAGE_UNLOAD_LE, 0);
        expect(fd, OHC_DEMO_STAGE_RELEASE_CHECK, test == RELEASE_LE_PRESENT ? EAGAIN : 0);
    }
    return fd;
}

static void expect_apple_restored(int fd, bool restore_le, int baseline_error) {
    expect(fd, OHC_DEMO_STAGE_LOAD_TOOL, 0);
    expect(fd, OHC_DEMO_STAGE_LOAD_DAEMON, 0);
    if (restore_le) {
        expect(fd, OHC_DEMO_STAGE_LOAD_LE, 0);
        expect(fd, OHC_DEMO_STAGE_START_LE, 0);
    }
    expect(fd, OHC_DEMO_STAGE_BASELINE_CHECK, baseline_error);
}

static void configured_or_bluetooth_only(scenario test) {
    pid_t pid;
    int fd=start(&pid,test,NULL);
    expect(fd,OHC_DEMO_STAGE_DAEMON,0);
    expect(fd,OHC_DEMO_STAGE_OWNER,0);
    expect(fd,OHC_DEMO_STAGE_OWNER_CONNECTED,0);
    bool with_input=configured(test);
    ohc_demo_event denial=expect(fd,OHC_DEMO_STAGE_NEARBY_CONFIG,with_input?ENOTSUP:ENOENT);
    assert(denial.child_status==(with_input?DEMO_NETWORK_DENIED_PLATFORM:DEMO_NETWORK_DENIED_UNSET));
    const char stop=OHC_DEMO_STOP_BYTE;
    assert(!demo_write(fd,&stop,1,demo_now()+1000));
    expect(fd,OHC_DEMO_STAGE_STOPPING,0);
    expect(fd,OHC_DEMO_STAGE_PRIVATE_OFF,0);
    expect_apple_restored(fd,true,0);
    expect(fd,OHC_DEMO_STAGE_IDLE,0);
    close(fd);
    wait_for_exit(pid,0);
    demo_journal journal;
    assert(read_journal(&journal)==ENOENT);
}

static void hotspot_stop_and_recover(scenario test) {
    pid_t pid;
    int fd=start(&pid,test,NULL);
    expect(fd,OHC_DEMO_STAGE_DAEMON,0);
    expect(fd,OHC_DEMO_STAGE_OWNER,0);
    ohc_demo_event owner=expect(fd,OHC_DEMO_STAGE_OWNER_CONNECTED,0);
    expect(fd,OHC_DEMO_STAGE_NEARBY_CONFIG,ENOTSUP); /* synthetic Owner received ACK */
    if (test==HOTSPOT_CRASH) {
        int status=expect(fd,OHC_DEMO_STAGE_OWNER,EPIPE).child_status;
        assert(WIFEXITED(status) && WEXITSTATUS(status)==42);
    } else {
        const char stop=OHC_DEMO_STOP_BYTE;
        assert(!demo_write(fd,&stop,1,demo_now()+1000));
    }
    expect(fd,OHC_DEMO_STAGE_STOPPING,0);
    expect(fd,OHC_DEMO_STAGE_PRIVATE_OFF,0);
    bool unconfirmed=test!=HOTSPOT_CLEAN;
    expect(fd,OHC_DEMO_STAGE_HOTSPOT_OFF,unconfirmed?ETIMEDOUT:0);
    expect_apple_restored(fd,true,0);
    expect(fd,unconfirmed?OHC_DEMO_STAGE_RECOVERY_REQUIRED:OHC_DEMO_STAGE_IDLE,unconfirmed?ETIMEDOUT:0);
    close(fd);
    wait_for_exit(pid,unconfirmed?74:0);
    demo_journal journal;
    if (unconfirmed) {
        assert(!read_journal(&journal) && journal.generation==owner.video.generation && journal.private_off);
        assert(journal.hotspot==DEMO_HOTSPOT_OFF_ATTEMPTED);
        /* The recovering process observes OFF/down without issuing OFF again. */
        wait_for_exit(run_guard(HOTSPOT_FRESH,NULL,NULL),0);
    }
    assert(read_journal(&journal)==ENOENT);
}

static void hotspot_cancel_during_arm(void) {
    int trigger[2];
    assert(!pipe(trigger));
    pid_t pid;
    int fd=start(&pid,HOTSPOT_CANCEL,trigger);
    close(trigger[1]);
    expect(fd,OHC_DEMO_STAGE_DAEMON,0);
    expect(fd,OHC_DEMO_STAGE_OWNER,0);
    expect(fd,OHC_DEMO_STAGE_OWNER_CONNECTED,0);
    char ready;
    assert(!read_exact(NULL,trigger[0],&ready,1,demo_now()+2000,false) && ready=='!');
    close(trigger[0]);
    const char stop=OHC_DEMO_STOP_BYTE;
    assert(!demo_write(fd,&stop,1,demo_now()+1000));
    expect(fd,OHC_DEMO_STAGE_STOPPING,0);
    expect(fd,OHC_DEMO_STAGE_PRIVATE_OFF,0);
    expect_apple_restored(fd,true,0);
    expect(fd,OHC_DEMO_STAGE_IDLE,0);
    close(fd);
    wait_for_exit(pid,0);
    demo_journal journal;
    assert(read_journal(&journal)==ENOENT);
}

static void hotspot_crash_before_off(void) {
    demo_guard seed={.directory=fixture_directory(),.journal={.magic=0x4f484344,.version=2,
        .daemon_intent=1,.private_off=1,.generation=9,.hotspot=DEMO_HOTSPOT_ARMED}};
    assert(seed.directory>=0 && persist(&seed));
    close(seed.directory);
    wait_for_exit(run_guard(HOTSPOT_FRESH,NULL,NULL),0);
    demo_journal journal;
    assert(read_journal(&journal)==ENOENT);
}

static void malformed_network_input(void) {
    int control[2];
    assert(!demo_socketpair(control));
    pid_t pid=run_guard(FENCED_START,control,NULL);
    close(control[1]);
    const char request=OHC_DEMO_START_NETWORK_BYTE;
    demo_network_input malformed={.state=DEMO_NETWORK_CONFIGURED,.name_len=33,.passphrase_len=1};
    assert(!demo_write(control[0],&request,1,demo_now()+1000));
    assert(!demo_write(control[0],&malformed,sizeof(malformed),demo_now()+1000));
    expect(control[0],OHC_DEMO_STAGE_REJECTED,EPROTO);
    close(control[0]);
    wait_for_exit(pid,77);
}

static void stop_during_start(bool disconnect, scenario test) {
    pid_t pid;
    int fd = start(&pid, test, NULL);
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
    bool le_missing = test == LE_NOT_RUNNING;
    expect_apple_restored(fd, true, le_missing ? EAGAIN : 0);
    expect(fd, le_missing ? OHC_DEMO_STAGE_RECOVERY_REQUIRED : OHC_DEMO_STAGE_IDLE, le_missing ? EAGAIN : 0);
    close(fd);
    wait_for_exit(pid, le_missing ? 74 : 0);
    if (!le_missing) {
        assert(read_journal(&journal) == ENOENT);
    } else {
        assert(!read_journal(&journal) && journal.daemon_intent == 1 && journal.private_off == 1);
    }
}

static void stop_during_le_unload(void) {
    int trigger[2];
    assert(!pipe(trigger));
    pid_t pid;
    int fd = begin(&pid, STOP_DURING_LE_UNLOAD, trigger);
    close(trigger[1]);
    char started;
    int64_t deadline = demo_now()+3000;
    assert(!read_exact(NULL, trigger[0], &started, 1, deadline, false) && started == '!');
    close(trigger[0]);
    const char stop = OHC_DEMO_STOP_BYTE;
    assert(!demo_write(fd, &stop, 1, deadline));
    expect(fd, OHC_DEMO_STAGE_UNLOAD_LE, ETIMEDOUT);
    expect(fd, OHC_DEMO_STAGE_STOPPING, 0);
    expect_apple_restored(fd, true, 0);
    expect(fd, OHC_DEMO_STAGE_IDLE, 0);
    close(fd);
    wait_for_exit(pid, 0);
    demo_journal journal;
    assert(read_journal(&journal) == ENOENT);
}

static void failed_le_unload(void) {
    pid_t pid;
    int fd = begin(&pid, FAIL_LE_UNLOAD, NULL);
    ohc_demo_event failure = expect(fd, OHC_DEMO_STAGE_UNLOAD_LE, EIO);
    assert(WIFEXITED(failure.child_status) && WEXITSTATUS(failure.child_status) == 42);
    expect(fd, OHC_DEMO_STAGE_STOPPING, 0);
    expect_apple_restored(fd, false, 0);
    expect(fd, OHC_DEMO_STAGE_REJECTED, EIO);
    close(fd);
    wait_for_exit(pid, 75);
    demo_journal journal;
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
    expect_apple_restored(fd, true, 0);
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

static size_t read_diagnostic(char *output) {
    int directory = fixture_directory();
    assert(directory >= 0);
    int fd = openat(directory, DIAGNOSTIC_FILE, O_RDONLY | O_NOFOLLOW | O_CLOEXEC);
    assert(fd >= 0);
    struct stat st;
    assert(!fstat(fd, &st) && S_ISREG(st.st_mode) && st.st_uid == geteuid());
    assert((st.st_mode & 07777) == 0600 && st.st_nlink == 1);
    ssize_t n = read(fd, output, DIAGNOSTIC_LIMIT + 1);
    assert(n >= 0 && n <= DIAGNOSTIC_LIMIT && n == st.st_size);
    output[n] = 0;
    close(fd);
    close(directory);
    return (size_t)n;
}

static void le_registered_but_stopped(void) {
    stop_during_start(false, LE_NOT_RUNNING);
    char log[DIAGNOSTIC_LIMIT + 2];
    size_t session_size = read_diagnostic(log);
    const char *baseline = strstr(log, "mode=session check=baseline-after probe_errno=0 reason=0 ");
    assert(baseline && strstr(baseline, "blockers=0x20\n"));

    wait_for_exit(run_guard(RETRY_LE, NULL, NULL), 0);
    demo_journal journal;
    assert(read_journal(&journal) == ENOENT);
    assert(read_diagnostic(log) > session_size);
    baseline = strstr(log + session_size, "mode=launcher-retry check=baseline-after probe_errno=0 reason=0 ");
    assert(baseline && strstr(baseline, "complete=1 blockers=0x00\n"));
    assert(strstr(baseline, "mode=launcher-retry outcome=pending-cleared errno=0\n"));
}

static void release_rejected_then_recovered(bool file_available) {
    pid_t pid;
    int fd = start(&pid, RELEASE_LE_PRESENT, NULL);
    expect(fd, OHC_DEMO_STAGE_STOPPING, 0);
    expect_errno(fd, OHC_DEMO_STAGE_RECOVERY_REQUIRED, EAGAIN, ETIMEDOUT);
    close(fd);
    wait_for_exit(pid, 74);
    demo_journal journal;
    assert(!read_journal(&journal) && !journal.daemon_intent && !journal.private_off);
    char session[DIAGNOSTIC_LIMIT + 2], recovered[DIAGNOSTIC_LIMIT + 2];
    size_t session_size = 0;
    if (file_available) {
        session_size = read_diagnostic(session);
        assert(session_size && session[session_size - 1] == '\n');
        assert(strstr(session, "DEMO_CHECK mode=session check=release ") && strstr(session, "blockers=0x0c\n"));
        assert(strstr(session, "DEMO_RESTORE mode=session outcome=private-absence-unconfirmed "));
        assert(!strstr(session, "mode=launcher-retry"));
    }
    pid = run_guard(RETRY_RELEASE_RECOVERY, NULL, NULL);
    wait_for_exit(pid, 0);
    assert(read_journal(&journal) == ENOENT);
    if (file_available) {
        assert(read_diagnostic(recovered) > session_size && !memcmp(recovered, session, session_size));
        assert(strstr(recovered + session_size, "DEMO_CHECK mode=launcher-retry check=baseline-after "));
        assert(strstr(recovered + session_size, "DEMO_RESTORE mode=launcher-retry outcome=pending-cleared errno=0\n"));
    }
}

static void diagnostic_files(void) {
    int directory = fixture_directory();
    assert(directory >= 0);
    demo_guard g = {.directory = directory};
    assert(!mkdirat(directory, DIAGNOSTIC_FILE, 0700));
    reset_diagnostic(&g);
    assert(!g.diagnostic_ready && !unlinkat(directory, DIAGNOSTIC_FILE, AT_REMOVEDIR));
    char fifo[4096];
    int len = snprintf(fifo, sizeof(fifo), "%s/%s", state_path, DIAGNOSTIC_FILE);
    assert(len > 0 && (size_t)len < sizeof(fifo) && !mkfifo(fifo, 0600));
    reset_diagnostic(&g);
    assert(!g.diagnostic_ready && !unlinkat(directory, DIAGNOSTIC_FILE, 0));

    int target = openat(directory, "sentinel", O_CREAT | O_EXCL | O_RDWR, 0600);
    assert(target >= 0 && write(target, "keep", 4) == 4);
    assert(!linkat(directory, "sentinel", directory, DIAGNOSTIC_FILE, 0));
    reset_diagnostic(&g);
    assert(!g.diagnostic_ready && !unlinkat(directory, DIAGNOSTIC_FILE, 0));
    assert(!renameat(directory, "sentinel", directory, DIAGNOSTIC_FILE));
    assert(!fchmod(target, 0644));
    reset_diagnostic(&g);
    assert(!g.diagnostic_ready);
    assert(!fchmod(target, 0600) && !renameat(directory, DIAGNOSTIC_FILE, directory, "sentinel"));

    /* An unsafe diagnostic path must leave a complete Start failure and
     * successful Launcher recovery trace intact, including pending cleanup. */
    assert(!symlinkat("sentinel", directory, DIAGNOSTIC_FILE));
    release_rejected_then_recovered(false);
    struct stat st;
    assert(!fstatat(directory, DIAGNOSTIC_FILE, &st, AT_SYMLINK_NOFOLLOW) && S_ISLNK(st.st_mode));
    char data[DIAGNOSTIC_LIMIT + 2];
    assert(lseek(target, 0, SEEK_SET) == 0 && read(target, data, sizeof(data)) == 4 && !memcmp(data, "keep", 4));
    close(target);
    assert(!unlinkat(directory, "sentinel", 0) && !unlinkat(directory, DIAGNOSTIC_FILE, 0));

    errno = EAGAIN;
    reset_diagnostic(&g);
    assert(errno == EAGAIN && g.diagnostic_ready);
    demo_guard events = {.app=-1,.directory=directory,.lock=-1,.diagnostic_ready=true};
    assert(event(&events,OHC_DEMO_STAGE_STOPPING,0,0));
    assert(event(&events,OHC_DEMO_STAGE_PRIVATE_OFF,EPIPE,0));
    assert(event(&events,OHC_DEMO_STAGE_BASELINE_CHECK,0,0));
    assert(event(&events,OHC_DEMO_STAGE_IDLE,0,0));
    assert(event(&events,OHC_DEMO_STAGE_RECOVERY_REQUIRED,EOWNERDEAD,42));
    assert(event(&events,OHC_DEMO_STAGE_CHECKING,0,0));
    assert(event(&events,OHC_DEMO_STAGE_REJECTED,EPERM,7));
    size_t before_denial = read_diagnostic(data);
    assert(before_denial > 0);
    int app[2];
    assert(!demo_socketpair(app));
    events.app = app[1];
    assert(event(&events,OHC_DEMO_STAGE_NEARBY_CONFIG,EINVAL,DEMO_NETWORK_DENIED_INVALID));
    assert(expect(app[0],OHC_DEMO_STAGE_NEARBY_CONFIG,EINVAL).child_status==DEMO_NETWORK_DENIED_INVALID);
    assert(events.error==EPERM && events.status==7 && read_diagnostic(data)==before_denial);
    close(app[0]);close(app[1]);events.app=-1;
    assert(strstr(data,"DEMO_STAGE stage=9 errno=0 child_status=0\n"));
    assert(strstr(data,"DEMO_STAGE stage=10 errno=32 child_status=0\n"));
    assert(strstr(data,"DEMO_STAGE stage=13 errno=0 child_status=0\n"));
    assert(strstr(data,"DEMO_STAGE stage=14 errno=0 child_status=0\n"));
    char recovery[96];
    snprintf(recovery,sizeof(recovery),"DEMO_STAGE stage=15 errno=%d child_status=42\n",EOWNERDEAD);
    assert(strstr(data,recovery));
    assert(strstr(data,"DEMO_STAGE stage=16 errno=1 child_status=7\n"));
    assert(!strstr(data,"DEMO_STAGE stage=1 errno=0 child_status=0\n"));
    const ohc_demo_bluetooth_sample sample = {0};
    report_sample(&g, "release", EAGAIN, &sample, 1, BLOCK_LE_JOB);
    size_t written = read_diagnostic(data);
    assert(written > 0);
    /* A diagnostic must never hit the soft file limit and raise SIGXFSZ. */
    struct rlimit original_limit;
    assert(!getrlimit(RLIMIT_FSIZE, &original_limit));
    struct rlimit reduced_limit = original_limit;
    reduced_limit.rlim_cur = written;
    assert(!setrlimit(RLIMIT_FSIZE, &reduced_limit));
    assert(report_restore(&g, "pending-cleared", 0));
    assert(!setrlimit(RLIMIT_FSIZE, &original_limit));
    assert(read_diagnostic(data) == written);

    short_diagnostic_write = true;
    assert(event(&events,OHC_DEMO_STAGE_IDLE,0,0));
    assert(events.diagnostic_ready && read_diagnostic(data) == written);

    errno = EAGAIN;
    assert(report_restore(&g, "pending-cleared", 0));
    short_diagnostic_write = false;
    assert(errno == EAGAIN && !g.diagnostic_ready && read_diagnostic(data) == written);
    assert(!strstr(data, "DEMO_RESTORE"));

    /* Best-effort stage lines cannot consume the space left for summaries. */
    target = openat(directory, DIAGNOSTIC_FILE, O_WRONLY | O_NOFOLLOW);
    off_t stage_cap = SESSION_DIAGNOSTIC_LIMIT - SUMMARY_RESERVE;
    assert(target >= 0 && !ftruncate(target, stage_cap));
    close(target);
    assert(event(&events,OHC_DEMO_STAGE_IDLE,0,0));
    assert(read_diagnostic(data) == (size_t)stage_cap);
    assert(report_restore(&events,"pending-cleared",0));
    assert(read_diagnostic(data) > (size_t)stage_cap);
    assert(strstr(data + stage_cap,"DEMO_RESTORE mode=session outcome=pending-cleared errno=0\n"));

    /* Recovery cannot exceed the cap or truncate an existing session. */
    target = openat(directory, DIAGNOSTIC_FILE, O_WRONLY | O_NOFOLLOW);
    assert(target >= 0 && !ftruncate(target, DIAGNOSTIC_LIMIT - 1));
    close(target);
    g = (demo_guard){.directory = directory, .recovering = true, .diagnostic_ready = true};
    assert(!report_restore(&g, "baseline-unconfirmed", EAGAIN));
    assert(read_diagnostic(data) == DIAGNOSTIC_LIMIT - 1 && strstr(data, "check=release "));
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
        malformed_network_input();
        configured_or_bluetooth_only(NETWORK_CONFIGURED);
        configured_or_bluetooth_only(NETWORK_UNSET);
        puts("Demo Guard forwarded the configured snapshot and preserved unconfigured Bluetooth Start/Stop");
        configured_or_bluetooth_only(HOTSPOT_DENIED);
        configured_or_bluetooth_only(HOTSPOT_PREEXISTING);
        hotspot_cancel_during_arm();
        hotspot_stop_and_recover(HOTSPOT_CLEAN);
        hotspot_stop_and_recover(HOTSPOT_STICKY);
        hotspot_stop_and_recover(HOTSPOT_CRASH);
        hotspot_crash_before_off();
        puts("Demo Guard ARM fence, cancellation, durable hotspot responsibility, Stop and fresh recovery passed");
        stop_during_start(false, WAIT_FOR_STOP);
        stop_during_start(true, WAIT_FOR_STOP);
        stop_during_le_unload();
        failed_le_unload();
        puts("Demo Guard BTServer.le unload, interrupted unload and fixed-baseline rollback passed");
        /* The file safety checks start with an empty diagnostic path. */
        int directory = fixture_directory();
        assert(directory >= 0);
        assert(!unlinkat(directory, DIAGNOSTIC_FILE, 0));
        close(directory);
        puts("Demo Guard startup Stop and EOF cancellation passed");
    }
    if (argc == 2 || !strcmp(argv[2], "restart")) {
        diagnostic_files();
        release_rejected_then_recovered(true);
        le_registered_but_stopped();
        puts("Demo Guard retains pending until BTServer.le is independently observed running");
        puts("Demo Guard diagnostic file permissions, link rejection, cap and short-write isolation passed");
        puts("Demo Guard LE release blocker and subsequent Launcher recovery diagnostics passed");
        crash_and_restart();
        puts("Demo Guard daemon exit, restart and durable recovery fence passed");
    }
    close(reserved);
    int directory = fixture_directory();
    assert(directory >= 0);
    if (argc == 2 || !strcmp(argv[2], "restart")) {
        assert(!unlinkat(directory, "pending", 0));
        assert(!unlinkat(directory, DIAGNOSTIC_FILE, 0));
    }
    assert(!unlinkat(directory, "guard.lock", 0));
    assert(!unlinkat(directory, "p1/start.lock", 0));
    assert(!unlinkat(directory, "p1", AT_REMOVEDIR));
    assert(!unlinkat(directory, "stack", AT_REMOVEDIR));
    close(directory);
    assert(!rmdir(state_path));
}
