/* Compile the actual Guard and Launcher entries into the fixture. Installed
 * paths/identity and external jobs are substituted; use real IPC and journaling. */
#include "DemoDarwin.h"
#include "DemoOwnerBoot.h"
#include <assert.h>
#include <dlfcn.h>
#include <errno.h>
#include <fcntl.h>
#include <ifaddrs.h>
#include <net/if.h>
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
#include <sys/un.h>
#include <sys/wait.h>
#include <unistd.h>

static int fixture_directory(void);
static int fixture_mkdir(const char *, mode_t);
static int fixture_open(const char *, int);
static char *fixture_realpath(const char *, char *);
static int fixture_fstat(int, struct stat *);
static int fixture_fsync(int);
static ssize_t fixture_write(int, const void *, size_t);
static int fixture_fstatat(int, const char *, struct stat *, int);
static bool fixture_parent(const char *);
static bool fixture_peer(int);
static int fixture_poll(int,short,int64_t);
static void fixture_syslog(int, const char *, ...);
static int fixture_spawn(const char *, const char *const[], const demo_fd_map *, size_t, pid_t *);
static int fixture_guard_wait(pid_t *, int *, int64_t);
static int fixture_guard_terminate(pid_t *, int64_t);
static pid_t fixture_guard_waitpid(pid_t, int *, int);

#define main guard_entry
#define demo_state_directory fixture_directory
#define demo_parent_is fixture_parent
#define demo_app_peer fixture_peer
#define demo_poll fixture_poll
#define demo_spawn fixture_spawn
#define demo_wait fixture_guard_wait
#define demo_terminate fixture_guard_terminate
#define waitpid fixture_guard_waitpid
#define mkdir fixture_mkdir
#define open fixture_open
#define realpath fixture_realpath
#define fstat fixture_fstat
#define fsync fixture_fsync
#define write fixture_write
#define fstatat fixture_fstatat
#define syslog fixture_syslog
#include "../theos/demo-local/DemoGuard.c"
#undef main
#undef demo_state_directory
#undef demo_parent_is
#undef demo_app_peer
#undef demo_poll
#undef demo_spawn
#undef demo_wait
#undef demo_terminate
#undef waitpid
#undef mkdir
#undef open
#undef realpath
#undef fstat
#undef fsync
#undef write
#undef fstatat
#undef syslog
#undef arc4random_buf

typedef enum { WAIT_FOR_STOP, EXIT_ABNORMALLY, RESTART_RECOVERY, FENCED_START,
    RELEASE_LE_PRESENT, RETRY_RELEASE_RECOVERY, STOP_DURING_LE_UNLOAD, FAIL_LE_UNLOAD,
    LE_NOT_RUNNING, RETRY_LE, NETWORK_UNSET, NETWORK_CONFIGURED,
    HOTSPOT_CLEAN, HOTSPOT_BRIDGE_DOWN, HOTSPOT_STICKY, HOTSPOT_CRASH, HOTSPOT_NO_BLUETOOTH, HOTSPOT_OFF_CUT,
    HOTSPOT_STOP_BEFORE_ACK, HOTSPOT_CRASH_BEFORE_ACK, HOTSPOT_CANCEL, HOTSPOT_STOP_DURING_PREPARE,
    HOTSPOT_PREEXISTING, HOTSPOT_BORROW_CRASH, HOTSPOT_CONFLICT, HOTSPOT_UNKNOWN, HOTSPOT_BASELINE_TIMEOUT,
    HOTSPOT_FRESH, HOTSPOT_FRESH_ACTIVE, HOTSPOT_FRESH_UNKNOWN,
    HOTSPOT_RECOVER_BT_FAIL, HOTSPOT_PRESTART_RACE_ON, HOTSPOT_PRESTART_RACE_BRIDGE,
    HOTSPOT_PRESTART_RACE_ON_DOWN,
    HOTSPOT_PRESTART_GRANT_RACE, HOTSPOT_PRESTART_GRANT_STOP,
    HOTSPOT_PRESTART_REPLY_HANG, HOTSPOT_PRESTART_REPLY_STOP,
    HOTSPOT_CRASH_PREPARED, HOTSPOT_CRASH_ON_INTENT, HOTSPOT_CRASH_ON_ABORTED,
    INVALID_RECOVERY, LEGACY_RECOVERY,
    BASELINE_TRANSIENT_JOB, BASELINE_UNKNOWN_JOB,
    HOTSPOT_TEST_READY, HOTSPOT_TEST_EXTERNAL, HOTSPOT_TEST_POST_DISASSOCIATE_RACE, HOTSPOT_TEST_MIS_FAIL,
    HOTSPOT_TEST_NO_CURRENT_NETWORK, HOTSPOT_TEST_RADIO_STOP, HOTSPOT_TEST_RECOVER, HOTSPOT_SETTLE_DEADLINE } scenario;
static scenario mode;
static const char fixture_ssid[]="Fixture Network";
static const char fixture_passphrase[]="fixture-only-123";

static bool hotspot_session(scenario test) {return test>=HOTSPOT_CLEAN && test<=HOTSPOT_OFF_CUT;}
static bool before_ack(scenario test) {return test==HOTSPOT_STOP_BEFORE_ACK || test==HOTSPOT_CRASH_BEFORE_ACK;}
static bool hotspot_borrowed(scenario test) {return test==HOTSPOT_PREEXISTING || test==HOTSPOT_BORROW_CRASH;}
static bool hotspot_baseline_denied(scenario test) {return test>=HOTSPOT_CONFLICT && test<=HOTSPOT_BASELINE_TIMEOUT;}
static bool prestart_hotspot(scenario test) {return test>=HOTSPOT_PRESTART_RACE_ON && test<=HOTSPOT_CRASH_ON_ABORTED;}
static bool reply_hang(scenario test) {return test==HOTSPOT_PRESTART_REPLY_HANG || test==HOTSPOT_PRESTART_REPLY_STOP;}
static bool hotspot_settle_interrupted(scenario test) {
    return test==HOTSPOT_STOP_DURING_PREPARE || test==HOTSPOT_SETTLE_DEADLINE;
}
static bool hotspot_test_session(scenario test) {
    return hotspot_settle_interrupted(test) || (test>=HOTSPOT_TEST_READY && test<=HOTSPOT_TEST_RECOVER);
}
static bool configured(scenario test) {
    return !hotspot_test_session(test) &&
        (test==NETWORK_CONFIGURED || prestart_hotspot(test) || (test>=HOTSPOT_CLEAN && test<=HOTSPOT_BASELINE_TIMEOUT));
}
static bool network_scenario(scenario test) {return test==NETWORK_UNSET || test==BASELINE_TRANSIENT_JOB || configured(test);}
static bool fresh_hotspot(scenario test) {return test>=HOTSPOT_FRESH && test<=HOTSPOT_RECOVER_BT_FAIL;}
static unsigned hotspot_off_calls, hotspot_samples, test_radio_children;
static demo_hotspot_intent initial_hotspot;
static pid_t hotspot_owner;
static int fixture_status_fd=-1, fixture_listener=-1;
static size_t read_diagnostic(char *output);

static const char *state_path;
static bool apple_daemon = true, apple_tool = true, apple_le = true, apple_le_running = true;
static int crash_trigger = -1;
static bool stop_seen_in_guard;
static unsigned observations;
static unsigned fixture_child_count;
static bool negative_control;
typedef struct {
    pid_t pid;
    const char *path;
    int exit_code;
    bool may_cancel, hotspot_probe, reply_required;
} fixture_child;
static fixture_child fixture_children[8];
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
    if(mode==HOTSPOT_STOP_DURING_PREPARE && hotspot_samples)stop_seen_in_guard=true;
    return true;
}

static int fixture_poll(int fd,short events,int64_t end) {
    if(stop_seen_in_guard) {
        stop_seen_in_guard=false;
        assert(fd!=3 && write(crash_trigger,"S",1)==1);
    }
    return demo_poll(fd,events,end);
}

static int read_journal(demo_journal *journal) {
    demo_guard state = {.directory = fixture_directory()};
    assert(state.directory >= 0);
    int result = journal_read(&state);
    if (!result) *journal = state.journal;
    close(state.directory);
    return result;
}

/* Crash or wait at the real directory-sync boundary, before the effect. */
static int fixture_fsync(int fd) {
    int result=fsync(fd);
    struct stat st;
    if (result || !(before_ack(mode) || mode==HOTSPOT_OFF_CUT || prestart_hotspot(mode)) || fstat(fd,&st) || !S_ISDIR(st.st_mode))
        return result;
    demo_journal durable;
    int error=read_journal(&durable);
    if(error==ENOENT && (prestart_hotspot(mode) || (before_ack(mode) && hotspot_samples>1 && !hotspot_off_calls)))return result;
    assert(!error);
    if (mode==HOTSPOT_OFF_CUT && durable.hotspot==DEMO_HOTSPOT_OFF_ATTEMPTED) {
        assert(!hotspot_off_calls && durable.private_off && !fixture_child_count);
        _exit(86);
    }
    if(mode==HOTSPOT_CRASH_PREPARED && durable.version==3 && durable.hotspot==DEMO_HOTSPOT_PREPARED && !durable.private_off)_exit(86);
    if(mode==HOTSPOT_CRASH_ON_INTENT && durable.version==3 && durable.hotspot==DEMO_HOTSPOT_ARMED && !hotspot_owner && !durable.private_off)_exit(86);
    if(mode==HOTSPOT_CRASH_ON_ABORTED && durable.hotspot==DEMO_HOTSPOT_ON_ABORTED)_exit(86);
    if (!before_ack(mode) || hotspot_owner || durable.hotspot!=DEMO_HOTSPOT_ARMED || durable.private_off)return result;
    assert(!hotspot_owner && apple_daemon && apple_tool && apple_le_running);
    if (mode==HOTSPOT_STOP_BEFORE_ACK) {
        assert(write(crash_trigger,"!",1)==1);
        assert(demo_poll(3,POLLIN,demo_now()+1500)>0); // Wait for actual App Stop.
    } else {
        // Guard dies after durable custody, before ON or any Owner exists.
        _exit(86);
    }
    return result;
}

/* Run the actual Observer in a fork, replacing only the OS effect backend.
 * Its real IPC, resampling, intent/grant and no-call reply are exercised. */
static unsigned observer_samples, observer_on, observer_discoveries, observer_disassociate_probes;
static bool observer_disassociate_attempted;
static int64_t observer_on_at, observer_discovery_at;
static bool observer_initialized;
static unsigned observer_radio_reads;
static int observer_reply_gate=-1, observer_settle_gate=-1;
static int64_t observer_deadline, observer_clock_floor;
static bool observer_replied;
static int64_t observer_clock(void) {
    const int64_t now=demo_now();
    return now<observer_clock_floor?observer_clock_floor:now;
}
static int64_t observer_now(void *unused) {(void)unused;return observer_clock();}
static int observer_poll(int fd,short events,int64_t end) {
    if(observer_on && !observer_clock_floor && mode==HOTSPOT_STOP_DURING_PREPARE) {
        /* Release the settling Observer only after the Guard reads App Stop.
         * Move the Observer clock past the settle interval without a sleep. */
        assert(write(observer_settle_gate,"W",1)==1);
        char release;
        assert(!read_exact(NULL,observer_settle_gate,&release,1,demo_now()+2000,false) && release=='G');
        observer_clock_floor=observer_on_at+850;
    } else if(observer_on && mode==HOTSPOT_SETTLE_DEADLINE) {
        assert(end>observer_clock_floor && end<=observer_deadline);
        observer_clock_floor=observer_deadline;
        return 0;
    }
    return demo_poll(fd,events,end);
}
static ohc_hotspot_facts observer_sample(void *unused) {
    (void)unused;
    ++observer_samples;
    if(observer_samples==1)return mode==HOTSPOT_TEST_EXTERNAL?
        (ohc_hotspot_facts){OHC_HOTSPOT_ON,OHC_HOTSPOT_BRIDGE_UP}:
        (ohc_hotspot_facts){OHC_HOTSPOT_OFF,OHC_HOTSPOT_BRIDGE_DOWN};
    assert(observer_initialized);
    if(mode==HOTSPOT_PRESTART_RACE_ON)return (ohc_hotspot_facts){OHC_HOTSPOT_ON,OHC_HOTSPOT_BRIDGE_UP};
    if(mode==HOTSPOT_PRESTART_RACE_BRIDGE)return (ohc_hotspot_facts){OHC_HOTSPOT_OFF,OHC_HOTSPOT_BRIDGE_UP};
    if(mode==HOTSPOT_PRESTART_RACE_ON_DOWN)return (ohc_hotspot_facts){OHC_HOTSPOT_ON,OHC_HOTSPOT_BRIDGE_DOWN};
    if((mode==HOTSPOT_PRESTART_GRANT_RACE || mode==HOTSPOT_PRESTART_GRANT_STOP ||
        mode==HOTSPOT_CRASH_ON_ABORTED) && observer_samples>=3)
        return (ohc_hotspot_facts){OHC_HOTSPOT_ON,OHC_HOTSPOT_BRIDGE_UP};
    if(observer_samples==4 && !observer_on) {
        assert(observer_disassociate_probes==1);
        if(mode==HOTSPOT_TEST_POST_DISASSOCIATE_RACE) {
            assert(observer_disassociate_attempted);
            return (ohc_hotspot_facts){OHC_HOTSPOT_OFF,OHC_HOTSPOT_BRIDGE_UP};
        }
    }
    if(observer_on)return (ohc_hotspot_facts){OHC_HOTSPOT_ON,
        mode==HOTSPOT_BRIDGE_DOWN || (hotspot_test_session(mode) && !observer_discoveries)?
        OHC_HOTSPOT_BRIDGE_DOWN:OHC_HOTSPOT_BRIDGE_UP};
    return (ohc_hotspot_facts){OHC_HOTSPOT_OFF,OHC_HOTSPOT_BRIDGE_DOWN};
}
static bool observer_request(void *unused,ohc_hotspot_state wanted) {
    (void)unused;
    assert(wanted==OHC_HOTSPOT_ON && observer_samples==4 && !observer_on);
    assert(observer_disassociate_probes==1);
    if(mode==HOTSPOT_CLEAN)assert(observer_disassociate_attempted);
    if(mode==HOTSPOT_BRIDGE_DOWN)assert(!observer_disassociate_attempted);
    assert(mode!=HOTSPOT_TEST_POST_DISASSOCIATE_RACE);
    demo_journal journal;
    assert(!read_journal(&journal) && journal.hotspot==DEMO_HOTSPOT_ARMED &&
        journal.version==(hotspot_test_session(mode)?HOTSPOT_TEST_JOURNAL_VERSION:3));
    ++observer_on;
    observer_on_at=demo_now();
    if(mode==HOTSPOT_SETTLE_DEADLINE)observer_clock_floor=observer_deadline-100;
    return mode!=HOTSPOT_TEST_MIS_FAIL;
}
static bool observer_platform(ohc_hotspot_platform *platform) {
    *platform=(ohc_hotspot_platform){observer_now,observer_sample,observer_request,NULL};
    return true;
}
static bool observer_available(void) {observer_initialized=true;return true;}
static bool observer_disassociate(bool *attempted) {
    demo_journal journal;
    assert(!read_journal(&journal) && journal.hotspot==DEMO_HOTSPOT_ARMED);
    assert(journal.version==(hotspot_test_session(mode)?HOTSPOT_TEST_JOURNAL_VERSION:3));
    assert(mode!=HOTSPOT_TEST_EXTERNAL);
    assert(observer_initialized && observer_samples==3 && !observer_on && !observer_disassociate_probes);
    ++observer_disassociate_probes;
    if(mode==HOTSPOT_PRESTART_REPLY_HANG) {
        *attempted=false;
        return false;
    }
    *attempted=observer_disassociate_attempted=mode!=HOTSPOT_SETTLE_DEADLINE &&
        mode!=HOTSPOT_TEST_NO_CURRENT_NETWORK && mode!=HOTSPOT_BRIDGE_DOWN;
    return true;
}
static bool observer_discovery(bool enabled) {
    assert(enabled && observer_on==1);
    observer_discovery_at=demo_now();
    ++observer_discoveries;
    return true;
}
static void observer_pump(void) {}
static int observer_ifaddrs(struct ifaddrs **addresses) {
    static struct sockaddr address={.sa_family=AF_INET};
    static struct ifaddrs bridge={.ifa_name="bridge100",.ifa_flags=IFF_UP,.ifa_addr=&address};
    *addresses=(mode==HOTSPOT_TEST_EXTERNAL || observer_discoveries)?&bridge:NULL;
    return 0;
}
static void observer_freeifaddrs(struct ifaddrs *addresses) {(void)addresses;}
static bool observer_parent(const char *path) {assert(!strcmp(path,OHC_DEMO_GUARD));return true;}
static int observer_bluetooth(ohc_demo_bluetooth_sample *sample,int64_t end) {
    (void)sample;(void)end;assert(!"unexpected Bluetooth Observer path");return ENOTSUP;
}
static int observer_demo_write(int fd,const void *bytes,size_t count,int64_t deadline) {
    if(observer_reply_gate>=0 && fd==3 && count==sizeof(uint8_t) &&
       *(const uint8_t *)bytes==0) {
        const char ready='R';
        assert(write(observer_reply_gate,&ready,1)==1);
        char release;
        assert(!read_exact(NULL,observer_reply_gate,&release,1,deadline,false) && release=='G');
    }
    const int error=demo_write(fd,bytes,count,deadline);
    if(!error && hotspot_test_session(mode)) {
        if(!observer_on && count==sizeof(uint8_t) && *(const uint8_t *)bytes==DEMO_HOTSPOT_ON_INTENT_BYTE)
            observer_deadline=deadline;
        if(observer_on && count==sizeof(int)) {
            int result;
            memcpy(&result,bytes,sizeof(result));
            assert(result==(mode==HOTSPOT_TEST_MIS_FAIL?EIO:0));
            observer_replied=true;
        }
    }
    return error;
}
static bool fixture_observer_radio_read_diagnostic(ohc_hotspot_radio *radio,ohc_hotspot_radio_result *result) {
    ++observer_radio_reads;
    *radio=(ohc_hotspot_radio){0};
    *result=mode==HOTSPOT_TEST_NO_CURRENT_NETWORK?OHC_HOTSPOT_RADIO_BSSID_QUERY_FAILED:OHC_HOTSPOT_RADIO_OK;
    return *result==OHC_HOTSPOT_RADIO_OK;
}
#define main observer_entry
#define hotspot observer_hotspot
#define prepare_hotspot observer_prepare_hotspot
#define demo_parent_is observer_parent
#define demo_write observer_demo_write
#define demo_poll observer_poll
#define demo_now observer_clock
#define ohc_hotspot_mis_platform observer_platform
#define ohc_hotspot_radio_read_diagnostic fixture_observer_radio_read_diagnostic
#define demo_hotspot_discovery_available observer_available
#define demo_hotspot_disassociate_current_network observer_disassociate
#define demo_hotspot_discovery observer_discovery
#define demo_hotspot_discovery_pump observer_pump
#define getifaddrs observer_ifaddrs
#define freeifaddrs observer_freeifaddrs
#define ohc_target_demo_sample observer_bluetooth
#include "../theos/demo-local/DemoObserver.c"
#undef main
#undef hotspot
#undef prepare_hotspot
#undef demo_parent_is
#undef demo_write
#undef demo_poll
#undef demo_now
#undef ohc_hotspot_mis_platform
#undef ohc_hotspot_radio_read_diagnostic
#undef demo_hotspot_discovery_available
#undef demo_hotspot_disassociate_current_network
#undef demo_hotspot_discovery
#undef demo_hotspot_discovery_pump
#undef getifaddrs
#undef freeifaddrs
#undef ohc_target_demo_sample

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
    if(!strcmp(path,OHC_DEMO_OBSERVER) && argv[1] &&
       (!strcmp(argv[1],"--hotspot-test") || (!strcmp(argv[1],"--hotspot-prepare") &&
        (prestart_hotspot(mode) || mode==HOTSPOT_CLEAN || mode==HOTSPOT_BRIDGE_DOWN)))) {
        int saved[3];
        assert(count==3);
        int notify=-1;
        if(mode==HOTSPOT_PRESTART_REPLY_STOP) {
            notify=fcntl(crash_trigger,F_DUPFD_CLOEXEC,256);
            assert(notify>=256);
        }
        if(mode==HOTSPOT_STOP_DURING_PREPARE) {
            observer_settle_gate=fcntl(crash_trigger,F_DUPFD_CLOEXEC,256);
            assert(observer_settle_gate>=256);
        }
        if(mode==HOTSPOT_PRESTART_GRANT_STOP) {
            observer_reply_gate=fcntl(crash_trigger,F_DUPFD_CLOEXEC,256);
            assert(observer_reply_gate>=256);
        }
        for(size_t i=0;i<count;i++) {saved[i]=fcntl(map[i].source,F_DUPFD_CLOEXEC,256);assert(saved[i]>=256);}
        for(size_t i=0;i<count;i++) {assert(dup2(saved[i],map[i].target)==map[i].target);close(saved[i]);}
        char *args[]={"observer",(char *)argv[1],NULL};
        int result=observer_entry(2,args);
        if(hotspot_settle_interrupted(mode)) {
            if(observer_discoveries)fprintf(stderr,"Discovery after interruption: %u call(s) after %u ON request(s)\n",
                observer_discoveries,observer_on);
            assert(observer_on==1 && observer_discoveries==0 && observer_samples>=3);
            assert(!result && observer_replied);
            _exit(0);
        }
        if(mode==HOTSPOT_TEST_READY || mode==HOTSPOT_TEST_NO_CURRENT_NETWORK || mode==HOTSPOT_TEST_RADIO_STOP) {
            assert(observer_disassociate_attempted==(mode!=HOTSPOT_TEST_NO_CURRENT_NETWORK));
            assert(!result && observer_replied && observer_on==1 && observer_discoveries==1);
            assert(observer_radio_reads==1);
            assert(observer_on_at>0 && observer_discovery_at-observer_on_at>=800);
            _exit(0);
        }
        if(mode==HOTSPOT_TEST_EXTERNAL) {
            assert(!result && !observer_on && !observer_discoveries && observer_samples==1);
            assert(!observer_disassociate_probes);
            _exit(0);
        }
        if(mode==HOTSPOT_TEST_POST_DISASSOCIATE_RACE || mode==HOTSPOT_TEST_MIS_FAIL) {
            const bool mis_fail=mode==HOTSPOT_TEST_MIS_FAIL;
            assert(result==1 && observer_on==mis_fail && !observer_discoveries && observer_samples==4);
            assert(observer_disassociate_attempted && observer_replied==mis_fail);
            _exit(1);
        }
        if(mode==HOTSPOT_CLEAN || mode==HOTSPOT_BRIDGE_DOWN) {
            assert(!result && observer_on==1 && observer_discoveries==1 && observer_samples==4);
            _exit(0);
        }
        if(reply_hang(mode)) {
            assert(!result && observer_on==1 && observer_discoveries==1 && observer_samples==4);
            assert(fcntl(4,F_GETFD)>=0 && fcntl(5,F_GETFD)>=0);
            signal(SIGTERM,SIG_IGN);
            if(notify>=0) {assert(write(notify,"!",1)==1);close(notify);}
            for(;;)pause();
        }
        assert(!observer_on);
        if(mode<=HOTSPOT_PRESTART_RACE_ON_DOWN)assert(result==1 && observer_samples==2);
        if(mode==HOTSPOT_PRESTART_GRANT_RACE || mode==HOTSPOT_CRASH_ON_ABORTED)assert(result==1 && observer_samples==3);
        _exit(result);
    }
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
            if (mode==HOTSPOT_BASELINE_TIMEOUT) {
                assert(!strcmp(argv[1],"--hotspot-prepare") && journal.version==1 && !journal.hotspot);
                signal(SIGTERM, SIG_DFL);
                for (;;) pause(); // Let the real Guard's Observer read deadline expire.
            }
            if (negative_control && mode==HOTSPOT_UNKNOWN) {
                fputs("negative control: injecting hotspot observer assertion\n",stderr);
                assert(!"injected hotspot observer failure");
            }
            const int ok=0;
            if(!strcmp(argv[1],"--hotspot-prepare")) {
                assert(journal.version==1 && !journal.hotspot && !hotspot_owner);
                assert(apple_daemon && apple_tool && apple_le_running);
                ohc_hotspot_facts facts={OHC_HOTSPOT_OFF,OHC_HOTSPOT_BRIDGE_DOWN};
                if(hotspot_borrowed(mode))facts=(ohc_hotspot_facts){OHC_HOTSPOT_ON,OHC_HOTSPOT_BRIDGE_UP};
                if(mode==HOTSPOT_CONFLICT)facts.state=OHC_HOTSPOT_ON;
                if(mode==HOTSPOT_UNKNOWN)facts.state=OHC_HOTSPOT_UNKNOWN;
                assert(!demo_write(channel,&ok,sizeof(ok),deadline));
                assert(!demo_write(channel,&facts,sizeof(facts),deadline));
                int64_t limit=0;
                int error=read_exact(NULL,channel,&limit,sizeof(limit),deadline,false);
                if(hotspot_borrowed(mode) || hotspot_baseline_denied(mode)) {
                    assert(error==EPIPE);
                    _exit(0);
                }
                assert(!error && limit>demo_now());
                assert(!read_journal(&journal) && journal.version==3 && journal.hotspot==DEMO_HOTSPOT_PREPARED);
                const uint8_t request=DEMO_HOTSPOT_ON_INTENT_BYTE;
                assert(!demo_write(channel,&request,sizeof(request),deadline));
                uint8_t granted=0;
                error=read_exact(NULL,channel,&granted,sizeof(granted),deadline,false);
                if(before_ack(mode) && error==EPIPE)_exit(0);
                assert(!error && granted==1);
                assert(!read_journal(&journal) && journal.version==3 && journal.hotspot==DEMO_HOTSPOT_ARMED);
                const uint8_t attempted=1;
                assert(!demo_write(channel,&attempted,sizeof(attempted),deadline));
                assert(!demo_write(channel,&ok,sizeof(ok),deadline));
                _exit(0);
            }
            bool replied=!demo_write(channel,&ok,sizeof(ok),deadline);
            if (replied && !strcmp(argv[1],"--hotspot-sample")) {
                ohc_hotspot_facts facts={OHC_HOTSPOT_OFF,OHC_HOTSPOT_BRIDGE_DOWN};
                if ((journal.hotspot==DEMO_HOTSPOT_ARMED && (hotspot_session(mode) || mode==NETWORK_CONFIGURED ||
                    mode==HOTSPOT_PRESTART_GRANT_STOP ||
                    reply_hang(mode) ||
                    hotspot_test_session(mode) ||
                    (mode==HOTSPOT_RECOVER_BT_FAIL && initial_hotspot==DEMO_HOTSPOT_ARMED))) ||
                    hotspot_borrowed(mode) || (mode==HOTSPOT_FRESH_ACTIVE && !hotspot_off_calls))
                    facts=(ohc_hotspot_facts){OHC_HOTSPOT_ON,OHC_HOTSPOT_BRIDGE_UP};
                if(mode==HOTSPOT_TEST_POST_DISASSOCIATE_RACE && journal.hotspot==DEMO_HOTSPOT_ON_ABORTED)
                    facts=(ohc_hotspot_facts){OHC_HOTSPOT_OFF,OHC_HOTSPOT_BRIDGE_UP};
                if(mode==HOTSPOT_BRIDGE_DOWN && journal.hotspot==DEMO_HOTSPOT_ARMED)
                    facts=(ohc_hotspot_facts){OHC_HOTSPOT_ON,OHC_HOTSPOT_BRIDGE_DOWN};
                if(mode==HOTSPOT_CLEAN && journal.hotspot==DEMO_HOTSPOT_ARMED)
                    facts=(ohc_hotspot_facts){OHC_HOTSPOT_OFF,OHC_HOTSPOT_BRIDGE_DOWN};
                if (mode==HOTSPOT_FRESH_UNKNOWN)facts=(ohc_hotspot_facts){0};
                if (mode==HOTSPOT_PRESTART_RACE_ON && journal.hotspot==DEMO_HOTSPOT_PREPARED)
                    facts=(ohc_hotspot_facts){OHC_HOTSPOT_ON,OHC_HOTSPOT_BRIDGE_UP};
                if (mode==HOTSPOT_PRESTART_RACE_BRIDGE && journal.hotspot==DEMO_HOTSPOT_PREPARED)
                    facts=(ohc_hotspot_facts){OHC_HOTSPOT_OFF,OHC_HOTSPOT_BRIDGE_UP};
                if (mode==HOTSPOT_PRESTART_RACE_ON_DOWN && journal.hotspot==DEMO_HOTSPOT_PREPARED)
                    facts=(ohc_hotspot_facts){OHC_HOTSPOT_ON,OHC_HOTSPOT_BRIDGE_DOWN};
                if ((mode==HOTSPOT_PRESTART_GRANT_RACE || mode==HOTSPOT_PRESTART_GRANT_STOP || mode==HOTSPOT_CRASH_ON_ABORTED) &&
                    journal.hotspot==DEMO_HOTSPOT_ON_ABORTED)
                    facts=(ohc_hotspot_facts){OHC_HOTSPOT_ON,OHC_HOTSPOT_BRIDGE_UP};
                if(mode==HOTSPOT_PRESTART_GRANT_STOP && journal.hotspot==DEMO_HOTSPOT_OFF_ATTEMPTED)
                    facts=(ohc_hotspot_facts){OHC_HOTSPOT_ON,OHC_HOTSPOT_BRIDGE_UP};
                if (journal.hotspot==DEMO_HOTSPOT_OFF_ATTEMPTED && (mode==HOTSPOT_STICKY || mode==HOTSPOT_CRASH))
                    facts=(ohc_hotspot_facts){OHC_HOTSPOT_OFF,OHC_HOTSPOT_BRIDGE_UP};
                replied=!demo_write(channel,&facts,sizeof(facts),deadline);
            }
            // The real Guard can close the probe socket at its cleanup deadline.
            if (!replied)assert(errno==EPIPE || errno==ECONNRESET);
            _exit(replied?0:74);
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
        if ((mode==HOTSPOT_NO_BLUETOOTH && observations>2) || mode==HOTSPOT_RECOVER_BT_FAIL) {
            // Observer transport failed after handoff; Apple loads stay forbidden.
            _exit(42);
        } else if (release_diagnosed) {
            result = EAGAIN;
            sample = (ohc_demo_bluetooth_sample){.reason = OHC_DEMO_OBS_PID_CHURN};
        } else if ((mode == WAIT_FOR_STOP && observations == 3) ||
                   (mode == BASELINE_TRANSIENT_JOB && observations == 1) || mode == BASELINE_UNKNOWN_JOB) {
            result = EAGAIN;
            sample = (ohc_demo_bluetooth_sample){.reason = OHC_DEMO_OBS_JOB_BEFORE, .job = 1, .launch_status = -1};
        }
        /* Pace repeated complete samples while the registered LE job stays stopped. */
        if (mode == LE_NOT_RUNNING && observations > 3) usleep(20000);
        assert(!demo_write(channel, &result, sizeof(result), deadline));
        assert(!demo_write(channel, &sample, sizeof(sample), deadline));
        _exit(result?1:0);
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
        if(hotspot_test_session(mode)) {
            demo_journal durable;
            assert(!read_journal(&durable) && durable.version==HOTSPOT_TEST_JOURNAL_VERSION &&
                durable.hotspot==DEMO_HOTSPOT_ARMED && durable.generation==input.video.generation);
            assert(input.hotspot_next_discovery==DEMO_OWNER_TEST_RADIO && input.network.state==DEMO_NETWORK_UNSET);
            assert(input.video.deadline>demo_now() && input.video.deadline<=demo_now()+750);
            if(mode==HOTSPOT_TEST_RADIO_STOP) {
                signal(SIGTERM,SIG_DFL);
                assert(write(crash_trigger,"R",1)==1);
                for(;;)pause();
            }
            const demo_owner_test_radio reply=mode==HOTSPOT_TEST_READY?(demo_owner_test_radio){0}:
                (demo_owner_test_radio){OHC_HOTSPOT_RADIO_MODE_QUERY_FAILED,1,-1,EIO,8};
            assert(!demo_write(channel,&reply,sizeof(reply),deadline));
            _exit(0);
        }
        if (configured(mode)) {
            assert(input.network.state == DEMO_NETWORK_CONFIGURED);
            assert(input.network.name_len == sizeof(fixture_ssid) - 1);
            assert(input.network.passphrase_len == sizeof(fixture_passphrase) - 1);
            assert(!memcmp(input.network.name, fixture_ssid, input.network.name_len));
            assert(!memcmp(input.network.passphrase, fixture_passphrase, input.network.passphrase_len));
        } else assert(input.network.state == DEMO_NETWORK_UNSET);
        /* Inspect the actual private boot frame before the synthetic Owner
         * sends the FE36 ARM. The long-lived Owner needs the slot here. */
        if (mode==NETWORK_CONFIGURED || hotspot_session(mode)) {
            assert(input.hotspot_next_discovery>0 &&
                input.hotspot_next_discovery<=demo_now()+DEMO_HOTSPOT_DISCOVERY_FIRST_MS);
            demo_journal durable;
            assert(!read_journal(&durable) && durable.version==3 && durable.hotspot==DEMO_HOTSPOT_ARMED &&
                durable.generation==input.video.generation);
        } else assert(!input.hotspot_next_discovery);
        demo_owner_boot boot = {.video=input.video};
        assert(!demo_write(channel, &boot, sizeof(boot), deadline));
        bool borrowed=false;
        if (hotspot_borrowed(mode)) {
            assert(!demo_owner_hotspot_arm(channel,boot.video.generation,deadline,&borrowed) && borrowed);
            demo_journal durable;
            assert(!read_journal(&durable) && durable.version==1 && durable.hotspot==DEMO_HOTSPOT_NONE);
            if (mode==HOTSPOT_BORROW_CRASH)_exit(42);
        }
        if (mode==NETWORK_CONFIGURED || hotspot_session(mode)) {
            // Synthetic Owner: tests the private request/ACK, not FE36 authentication.
            assert(!demo_owner_hotspot_arm(channel,boot.video.generation,deadline,&borrowed) && !borrowed);
            demo_journal durable;
            assert(!read_journal(&durable) && durable.version==3 && durable.generation==boot.video.generation);
            assert(durable.hotspot==DEMO_HOTSPOT_ARMED);
        }
        if (network_scenario(mode)) {
            const uint8_t denial=configured(mode)?DEMO_NETWORK_DENIED_PLATFORM:DEMO_NETWORK_DENIED_UNSET;
            assert(!demo_write(channel, &denial, sizeof(denial), deadline));
        }
        if (mode==HOTSPOT_CRASH) {
            const uint8_t stage=OHC_FE35_STAGE_TAG+ohc_fe35_inbound_stage_code("INCOMING_OPEN");
            assert(!demo_write(channel,&stage,sizeof(stage),deadline));
            _exit(42);
        }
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

/* A failed probe read bypasses Guard's normal wait and goes to termination. */
static void fixture_check_child(pid_t pid,int status,bool terminating) {
    for (unsigned i=0;i<fixture_child_count;i++) if (fixture_children[i].pid==pid) {
        fixture_child child=fixture_children[i];
        fixture_children[i]=fixture_children[--fixture_child_count];
        if(child.reply_required)assert(!terminating && WIFEXITED(status) && WEXITSTATUS(status)==0);
        if (WIFEXITED(status) && (WEXITSTATUS(status)==child.exit_code ||
            (terminating && child.hotspot_probe && WEXITSTATUS(status)==74)))return;
        if (terminating && child.may_cancel && WIFSIGNALED(status) &&
            (WTERMSIG(status)==SIGTERM || (reply_hang(mode) && WTERMSIG(status)==SIGKILL)))return;
        fprintf(stderr,"unexpected fixture child status: %s pid=%ld status=0x%x\n",child.path,(long)pid,status);
        abort();
    }
    assert(!"untracked fixture child");
}

static pid_t fixture_guard_waitpid(pid_t pid,int *status,int options) {
    pid_t result=waitpid(pid,status,options);
    if (result>0)fixture_check_child(result,*status,false);
    return result;
}

static int fixture_guard_wait(pid_t *child,int *status,int64_t deadline) {
    pid_t pid=*child;
    int result=demo_wait(child,status,deadline);
    if (!result)fixture_check_child(pid,*status,false);
    return result;
}

static int fixture_guard_terminate(pid_t *child, int64_t deadline) {
    if (*child<=0)return 0;
    if (kill(*child,SIGTERM) && errno!=ESRCH)return errno;
    int status=0;
    pid_t pid=*child;
    int error=demo_wait(child,&status,demo_now()+500);
    if (error==ETIMEDOUT) {
        if (kill(*child,SIGKILL) && errno!=ESRCH)return errno;
        error=demo_wait(child,&status,deadline);
    }
    if (!error)fixture_check_child(pid,status,true);
    return error;
}

static int fixture_spawn(const char *path, const char *const argv[], const demo_fd_map *map,
                         size_t count, pid_t *child) {
    assert(mode != FENCED_START && mode != INVALID_RECOVERY);
    assert(!strcmp(path, argv[0]));
    if(hotspot_test_session(mode))assert(!strcmp(path,OHC_DEMO_OWNER) || (!strcmp(path,OHC_DEMO_OBSERVER) && argv[1]));
    if (!strcmp(path, SERVICE)) {
        assert(mode != RESTART_RECOVERY && mode!=HOTSPOT_RECOVER_BT_FAIL && mode!=BASELINE_UNKNOWN_JOB && count == 2);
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
                assert(mode != HOTSPOT_NO_BLUETOOTH);
                assert(observations >= (mode == RETRY_RELEASE_RECOVERY || mode == LEGACY_RECOVERY ? 1u : 2u));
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
                assert(count==3 && map[1].target==4 && map[2].target==5 && !argv[2]);
                if (!strcmp(argv[1],"--hotspot-off")) {
                    demo_journal journal;
                    assert(!read_journal(&journal) && journal.hotspot==DEMO_HOTSPOT_OFF_ATTEMPTED);
                    if (hotspot_owner) {
                        int status;
                        assert(waitpid(hotspot_owner,&status,WNOHANG)==-1 && errno==ECHILD);
                    }
                    assert(++hotspot_off_calls==1);
                } else {
                    assert(!strcmp(argv[1],"--hotspot-sample") || !strcmp(argv[1],"--hotspot-prepare") ||
                        (hotspot_test_session(mode) && !strcmp(argv[1],"--hotspot-test")));
                    if(strcmp(argv[1],"--hotspot-sample")) {
                        assert(apple_daemon && apple_tool && apple_le_running && !hotspot_owner);
                        ++hotspot_samples;
                    } else {
                        if (mode==HOTSPOT_RECOVER_BT_FAIL) {
                            demo_journal journal;
                            assert(!read_journal(&journal));
                            assert(journal.hotspot==(hotspot_off_calls?DEMO_HOTSPOT_OFF_ATTEMPTED:initial_hotspot));
                        }
                        ++hotspot_samples;
                    }
                }
            } else {
                ++observations;
                if (mode==BASELINE_UNKNOWN_JOB || (mode==BASELINE_TRANSIENT_JOB && observations<=2)) {
                    demo_journal journal;
                    assert(read_journal(&journal)==ENOENT && apple_daemon && apple_tool && apple_le_running);
                }
            }
        } else if (!strcmp(path, OHC_DEMO_DAEMON)) {
            demo_journal journal;
            assert((mode == WAIT_FOR_STOP || mode == EXIT_ABNORMALLY || mode == LE_NOT_RUNNING || network_scenario(mode)) &&
                   !apple_daemon && !apple_tool && !apple_le);
            assert(!read_journal(&journal) && journal.daemon_intent == 1 && !journal.private_off);
        } else {
            assert(!strcmp(path,OHC_DEMO_OWNER));
            if(hotspot_test_session(mode)) {
                assert(mode==HOTSPOT_TEST_READY || mode==HOTSPOT_TEST_NO_CURRENT_NETWORK || mode==HOTSPOT_TEST_RADIO_STOP);
                assert(!argv[1] && count==3 && map[1].target==7 && map[2].target==8 && ++test_radio_children==1);
            } else assert(mode==EXIT_ABNORMALLY || network_scenario(mode));
        }
    }
    *child = fork();
    if (*child < 0) return errno;
    if (!*child) fake_child(path, argv, map, count);
    assert(fixture_child_count < sizeof(fixture_children)/sizeof(fixture_children[0]));
    fixture_child tracked={.pid=*child,.path=path};
    if (!strcmp(path,SERVICE) && !strcmp(argv[1],"unload") && !strcmp(argv[2],APPLE_LE)) {
        if (mode==FAIL_LE_UNLOAD)tracked.exit_code=42;
        if (mode==STOP_DURING_LE_UNLOAD)tracked.may_cancel=true;
    }
    if (!strcmp(path,OHC_DEMO_DAEMON) && mode==EXIT_ABNORMALLY)tracked.exit_code=42;
    if (!strcmp(path,OHC_DEMO_OWNER) && (mode==HOTSPOT_CRASH || mode==HOTSPOT_BORROW_CRASH))tracked.exit_code=42;
    if (!strcmp(path,OHC_DEMO_OBSERVER) && !argv[1] &&
        ((mode==HOTSPOT_NO_BLUETOOTH && observations>2) || mode==HOTSPOT_RECOVER_BT_FAIL))tracked.exit_code=42;
    else if (!strcmp(path,OHC_DEMO_OBSERVER) && !argv[1] &&
             (release_diagnosed || (mode==WAIT_FOR_STOP && observations==3) ||
              (mode==BASELINE_TRANSIENT_JOB && observations==1) || mode==BASELINE_UNKNOWN_JOB))tracked.exit_code=1;
    if (!strcmp(path,OHC_DEMO_OBSERVER) && argv[1]) {
        tracked.hotspot_probe=true;
        tracked.may_cancel=mode==HOTSPOT_CANCEL || hotspot_baseline_denied(mode) ||
            before_ack(mode) || reply_hang(mode);
        if(!strcmp(argv[1],"--hotspot-test")) {
            if(mode==HOTSPOT_TEST_POST_DISASSOCIATE_RACE || mode==HOTSPOT_TEST_MIS_FAIL)tracked.exit_code=1;
            else tracked.reply_required=mode!=HOTSPOT_TEST_EXTERNAL;
        }
        if(!strcmp(argv[1],"--hotspot-prepare") &&
            ((mode>=HOTSPOT_PRESTART_RACE_ON && mode<=HOTSPOT_PRESTART_GRANT_STOP) || mode==HOTSPOT_CRASH_ON_ABORTED))
            tracked.exit_code=1;
    }
    if(mode==HOTSPOT_TEST_RADIO_STOP && !strcmp(path,OHC_DEMO_OWNER))tracked.may_cancel=true;
    fixture_children[fixture_child_count++]=tracked;
    if (!strcmp(path,OHC_DEMO_OWNER) && (hotspot_session(mode) || hotspot_test_session(mode)))hotspot_owner=*child;
    return 0;
}

static pid_t run_guard(scenario test, int control[2], int trigger[2]) {
    pid_t pid = fork();
    assert(pid >= 0);
    if (pid) return pid;
    mode = test;
    if (fixture_status_fd>=0)close(fixture_status_fd);
    if (fixture_listener>=0)close(fixture_listener);
    /* A delayed unload can finish between the failed release sample and
     * the fresh Guard. Recovery must reconstruct all three from pending. */
    if (test == RETRY_RELEASE_RECOVERY || test==LEGACY_RECOVERY) apple_daemon = apple_tool = apple_le = apple_le_running = false;
    if (test == RETRY_LE) apple_le_running = false;
    if (test==HOTSPOT_FRESH || test==HOTSPOT_FRESH_ACTIVE || test==HOTSPOT_RECOVER_BT_FAIL ||
        test==HOTSPOT_TEST_RECOVER) {
        demo_journal existing;
        assert(!read_journal(&existing));
        initial_hotspot=existing.hotspot;
    }
    if (test==HOTSPOT_RECOVER_BT_FAIL) {
        assert(trigger);
        close(trigger[0]);
        assert(dup2(trigger[1],STDERR_FILENO)==STDERR_FILENO);
        close(trigger[1]);
    } else if (trigger) {
        bool signal_started = test == STOP_DURING_LE_UNLOAD || test==HOTSPOT_CANCEL ||
            test==HOTSPOT_STOP_BEFORE_ACK || test==HOTSPOT_STOP_DURING_PREPARE ||
            test==HOTSPOT_PRESTART_REPLY_STOP || test==HOTSPOT_PRESTART_GRANT_STOP ||
            test==HOTSPOT_TEST_RADIO_STOP;
        close(trigger[signal_started ? 0 : 1]);
        crash_trigger = trigger[signal_started ? 1 : 0];
    }
    if (control) {
        if (control[0]>=0)close(control[0]);
        assert(dup2(control[1], 3) == 3);
        if (control[1] != 3) close(control[1]);
    }
    char *arguments[] = {"openhc-demo-guard",
        (test == RESTART_RECOVERY || test == RETRY_RELEASE_RECOVERY || test == RETRY_LE || fresh_hotspot(test) || test==HOTSPOT_TEST_RECOVER || test==INVALID_RECOVERY || test==LEGACY_RECOVERY) ? "--recover" : NULL, NULL};
    int result = guard_entry(arguments[1] ? 2 : 1, arguments);
    assert(!fixture_child_count);
    if (test == RESTART_RECOVERY) assert(observations == 2);
    if (test == RELEASE_LE_PRESENT) assert(release_diagnosed && restore_diagnosed);
    if (test == RETRY_RELEASE_RECOVERY) assert(observations == 2 && apple_daemon && apple_tool && apple_le && restore_diagnosed);
    if (test == WAIT_FOR_STOP) assert(observations == 5 && apple_daemon && apple_tool && apple_le);
    if (test == RETRY_LE) assert(observations == 2 && apple_le_running);
    if (test==HOTSPOT_NO_BLUETOOTH)
        assert(hotspot_samples>=3 && hotspot_off_calls==1 && !apple_le_running);
    else if (test==HOTSPOT_RECOVER_BT_FAIL) {
        unsigned off=initial_hotspot==DEMO_HOTSPOT_ARMED?1u:0u;
        assert(hotspot_samples>=2+off && hotspot_off_calls==off && observations==1);
    }
    else if (before_ack(test)) assert(hotspot_samples>=3 && !hotspot_off_calls && apple_le_running);
    else if (hotspot_session(test)) assert(hotspot_off_calls==(test!=HOTSPOT_CLEAN) && apple_le_running);
    if (test==HOTSPOT_CANCEL || hotspot_baseline_denied(test) || hotspot_borrowed(test))
        assert(hotspot_samples==1 && !hotspot_off_calls && apple_le_running);
    if(test==NETWORK_CONFIGURED || (hotspot_test_session(test) && test!=HOTSPOT_TEST_EXTERNAL &&
                                  test!=HOTSPOT_TEST_POST_DISASSOCIATE_RACE))
        assert(hotspot_samples>=3 && hotspot_off_calls==(initial_hotspot!=DEMO_HOTSPOT_ON_ABORTED));
    if(test==HOTSPOT_TEST_EXTERNAL)assert(hotspot_samples==1 && !hotspot_off_calls);
    if(test==HOTSPOT_TEST_POST_DISASSOCIATE_RACE)assert(hotspot_samples==2 && !hotspot_off_calls);
    if(hotspot_test_session(test)) {
        assert(!observations && apple_daemon && apple_tool && apple_le && apple_le_running);
        assert(test_radio_children==(unsigned)(test==HOTSPOT_TEST_READY || test==HOTSPOT_TEST_NO_CURRENT_NETWORK ||
            test==HOTSPOT_TEST_RADIO_STOP));
    }
    if (test==NETWORK_UNSET || test==LEGACY_RECOVERY || test==BASELINE_TRANSIENT_JOB || test==BASELINE_UNKNOWN_JOB)
        assert(!hotspot_samples && !hotspot_off_calls);
    if (test==BASELINE_TRANSIENT_JOB)assert(observations==5);
    if (test==BASELINE_UNKNOWN_JOB)assert(observations>1 && apple_daemon && apple_tool && apple_le_running);
    if (test==HOTSPOT_FRESH)assert(hotspot_samples && !hotspot_off_calls);
    if (test==HOTSPOT_FRESH_ACTIVE)assert(hotspot_samples>=3 && hotspot_off_calls==1);
    if (test==HOTSPOT_FRESH_UNKNOWN)assert(hotspot_samples && !hotspot_off_calls);
    if(test==HOTSPOT_PRESTART_GRANT_STOP)assert(observer_on==0 && hotspot_off_calls==0);
    if (test>=HOTSPOT_PRESTART_RACE_ON && test<=HOTSPOT_PRESTART_GRANT_RACE)
        assert(hotspot_samples>=2 && !hotspot_off_calls && apple_le_running);
    if (reply_hang(test))
        assert(hotspot_samples>=3 && hotspot_off_calls==1 && apple_le_running);
    if (test==LEGACY_RECOVERY)assert(observations==2 && apple_le_running);
    _exit(result);
}

/* The real Launcher loop boots and retries the real Guard entry. Replace
 * launchd activation, root/peer identity, and exec into the fixture Guard. */
static scenario fixture_recovery_mode;
static int fixture_activate(const char *name,int **fds,size_t *count) {
    assert(!strcmp(name,OHC_DEMO_SOCKET_NAME));
    *fds=malloc(sizeof(**fds));
    assert(*fds);
    (*fds)[0]=fixture_listener;
    *count=1;
    return 0;
}
static void *fixture_launcher_symbol(void *handle,const char *name) {
    return !strcmp(name,"launch_activate_socket")?(void *)fixture_activate:dlsym(handle,name);
}
static int fixture_launcher_lstat(const char *path,struct stat *st) {
    int result=lstat(path,st);
    if (!result && st->st_uid==geteuid())st->st_uid=0;
    return result;
}
static uid_t fixture_root(void) {return 0;}
static bool fixture_launcher_peer(int fd) {return fd>=0;}
static int fixture_launcher_spawn(const char *path,const char *const argv[],const demo_fd_map *map,
    size_t count,pid_t *child) {
    assert(!strcmp(path,OHC_DEMO_GUARD) && !strcmp(argv[0],path));
    if (argv[1]) {
        assert(!strcmp(argv[1],"--recover") && !argv[2] && !count && !map);
        *child=run_guard(fixture_recovery_mode,NULL,NULL);
    } else {
        assert(count==1 && map[0].target==3);
        int control[]={-1,map[0].source};
        *child=run_guard(FENCED_START,control,NULL);
    }
    return 0;
}
static int fixture_launcher_wait(pid_t *pid,int *status,int64_t deadline) {
    int result=demo_wait(pid,status,deadline);
    assert(!result && WIFEXITED(*status));
    int code=WEXITSTATUS(*status);
    assert(write(fixture_status_fd,&code,sizeof(code))==sizeof(code));
    return result;
}
#undef OHC_DEMO_SOCKET
#define OHC_DEMO_SOCKET "launcher-fixture.sock"
#define main launcher_entry
#define geteuid fixture_root
#define fstat fixture_fstat
#define lstat fixture_launcher_lstat
#define dlsym fixture_launcher_symbol
#define demo_state_directory fixture_directory
#define demo_app_peer fixture_launcher_peer
#define demo_spawn fixture_launcher_spawn
#define demo_wait fixture_launcher_wait
#include "../theos/demo-local/DemoLauncher.c"
#undef main
#undef geteuid
#undef fstat
#undef lstat
#undef dlsym
#undef demo_state_directory
#undef demo_app_peer
#undef demo_spawn
#undef demo_wait

static void wait_for_exit(pid_t pid, int expected) {
    int status;
    assert(!demo_wait(&pid, &status, demo_now()+10000));
    assert(WIFEXITED(status) && WEXITSTATUS(status) == expected);
}

static ohc_demo_event expect_errno(int fd, ohc_demo_stage stage, int error, int alternate_error) {
    ohc_demo_event event;
    int fds[2];
    assert(demo_read_event(fd, &event, fds, demo_now()+12000) == 1);
    if(event.stage!=(uint32_t)stage || (event.error!=error && event.error!=alternate_error))
        fprintf(stderr,"Expected stage=%u errno=%d or %d, got stage=%u errno=%d\n",
            (unsigned)stage,error,alternate_error,(unsigned)event.stage,event.error);
    assert(event.stage == (uint32_t)stage && (event.error == error || event.error == alternate_error));
    for (size_t i = 0; i < 2; ++i) if (fds[i] >= 0) close(fds[i]);
    return event;
}

static ohc_demo_event expect(int fd, ohc_demo_stage stage, int error) {
    return expect_errno(fd, stage, error, error);
}

/* Check both startup recovery and the recovery auto-spawned after the
 * refused Start. A nonzero recovery exit must never become new admission. */
static void launcher_recovery(scenario recovery,int recover_exit,int start_error) {
    int cwd=open(".",O_RDONLY|O_DIRECTORY);
    assert(cwd>=0 && !chdir(state_path));
    struct sockaddr_un address={.sun_family=AF_UNIX,.sun_path=OHC_DEMO_SOCKET};
    socklen_t size=(socklen_t)(offsetof(struct sockaddr_un,sun_path)+sizeof(OHC_DEMO_SOCKET));
    int listener=socket(AF_UNIX,SOCK_STREAM,0), statuses[2];
    assert(listener>=0 && !pipe(statuses));
    assert(!bind(listener,(struct sockaddr *)&address,size));
    assert(!chmod(OHC_DEMO_SOCKET,0666) && !listen(listener,4));
    pid_t launcher=fork();
    assert(launcher>=0);
    if (!launcher) {
        close(cwd);
        close(statuses[0]);
        fixture_recovery_mode=recovery;
        fixture_status_fd=statuses[1];
        fixture_listener=listener;
        char *argv[]={"openhc-demo-launcher",NULL};
        _exit(launcher_entry(1,argv));
    }
    close(listener);
    close(statuses[1]);
    int code=-1;
    assert(!read_exact(NULL,statuses[0],&code,sizeof(code),demo_now()+8000,false) && code==recover_exit);
    if (start_error) {
        int client=socket(AF_UNIX,SOCK_STREAM,0);
        assert(client>=0 && !connect(client,(struct sockaddr *)&address,size) && !demo_configure_fd(client));
        const char request=OHC_DEMO_START_BYTE;
        assert(!demo_write(client,&request,1,demo_now()+1000));
        expect(client,OHC_DEMO_STAGE_CHECKING,0);
        expect(client,OHC_DEMO_STAGE_RECOVERY_REQUIRED,start_error);
        close(client);
        assert(!read_exact(NULL,statuses[0],&code,sizeof(code),demo_now()+8000,false) && code==recover_exit);
    }
    assert(!kill(launcher,SIGTERM));
    int status;
    assert(!demo_wait(&launcher,&status,demo_now()+2000) && WIFSIGNALED(status) && WTERMSIG(status)==SIGTERM);
    close(statuses[0]);
    assert(!unlink(OHC_DEMO_SOCKET) && !unlink("launcher.lock"));
    assert(!fchdir(cwd));
    close(cwd);
}

static bool before_handoff_failure(scenario test) {
    return hotspot_baseline_denied(test) || test==HOTSPOT_CANCEL || hotspot_settle_interrupted(test) || before_ack(test) ||
        prestart_hotspot(test);
}

static int begin(pid_t *pid, scenario test, int trigger[2]) {
    int control[2];
    assert(!demo_socketpair(control));
    *pid = run_guard(test, control, trigger);
    close(control[1]);
    const char request = hotspot_test_session(test)?OHC_DEMO_HOTSPOT_TEST_BYTE:
        configured(test)?OHC_DEMO_START_NETWORK_BYTE:OHC_DEMO_START_BYTE;
    assert(!demo_write(control[0], &request, 1, demo_now()+1000));
    if (configured(test)) {
        demo_network_input input;
        demo_network_pack(&input,fixture_ssid,sizeof(fixture_ssid)-1,fixture_passphrase,sizeof(fixture_passphrase)-1);
        /* One split frame proves the Guard reads settings before interpreting Stop. */
        assert(!demo_write(control[0], &input, 2, demo_now()+1000));
        assert(!demo_write(control[0], (char *)&input+2, sizeof(input)-2, demo_now()+1000));
    }
    expect(control[0], OHC_DEMO_STAGE_CHECKING, 0);
    if (test != FENCED_START && !hotspot_test_session(test)) {
        expect(control[0], OHC_DEMO_STAGE_JOURNAL, 0);
        if(before_handoff_failure(test))return control[0];
        expect(control[0], OHC_DEMO_STAGE_UNLOAD_DAEMON, 0);
        expect(control[0], OHC_DEMO_STAGE_UNLOAD_TOOL, 0);
    }
    return control[0];
}

static int start(pid_t *pid, scenario test, int trigger[2]) {
    int fd = begin(pid, test, trigger);
    if (test != FENCED_START && !before_handoff_failure(test) && !hotspot_test_session(test)) {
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
    if(hotspot_baseline_denied(test)) {
        expect(fd,OHC_DEMO_STAGE_OWNER,test==HOTSPOT_CONFLICT?EBUSY:EAGAIN);
        expect(fd,OHC_DEMO_STAGE_STOPPING,0);
        expect(fd,OHC_DEMO_STAGE_BASELINE_CHECK,0);
        expect(fd,OHC_DEMO_STAGE_REJECTED,test==HOTSPOT_CONFLICT?EBUSY:EAGAIN);
        close(fd);
        wait_for_exit(pid,75);
        demo_journal removed;
        assert(read_journal(&removed)==ENOENT);
    } else {
        expect(fd,OHC_DEMO_STAGE_DAEMON,0);
        expect(fd,OHC_DEMO_STAGE_OWNER,0);
        expect(fd,OHC_DEMO_STAGE_OWNER_CONNECTED,0);
        if (test==HOTSPOT_BORROW_CRASH) {
            int status=expect(fd,OHC_DEMO_STAGE_OWNER,EPIPE).child_status;
            assert(WIFEXITED(status) && WEXITSTATUS(status)==42);
        } else {
            const bool with_input=configured(test);
            ohc_demo_event denial=expect(fd,OHC_DEMO_STAGE_NEARBY_CONFIG,with_input?ENOTSUP:ENOENT);
            assert(denial.child_status==(with_input?DEMO_NETWORK_DENIED_PLATFORM:DEMO_NETWORK_DENIED_UNSET));
            const char stop=OHC_DEMO_STOP_BYTE;
            assert(!demo_write(fd,&stop,1,demo_now()+1000));
        }
        expect(fd,OHC_DEMO_STAGE_STOPPING,0);
        expect(fd,OHC_DEMO_STAGE_PRIVATE_OFF,0);
        if(test==NETWORK_CONFIGURED)expect(fd,OHC_DEMO_STAGE_HOTSPOT_OFF,0);
        expect_apple_restored(fd,true,0);
        expect(fd,OHC_DEMO_STAGE_IDLE,0);
        close(fd);
        wait_for_exit(pid,0);
    }
    demo_journal journal;
    assert(read_journal(&journal)==ENOENT);
    char log[DIAGNOSTIC_LIMIT+2], stage[48];
    assert(read_diagnostic(log)>0);
    snprintf(stage,sizeof(stage),"DEMO_STAGE stage=%u ",(unsigned)OHC_DEMO_STAGE_NEARBY_CONFIG);
    assert(strstr(log,"outcome=pending-cleared") && !strstr(log,stage));
    assert(!strstr(log,fixture_ssid) && !strstr(log,fixture_passphrase));
    const char *baseline=strstr(log,"DEMO_HOTSPOT_BASELINE ");
    if (hotspot_baseline_denied(test)) {
        assert(baseline && "missing hotspot baseline failure facts");
        int arm_error=0, probe_error=0, used=0;
        unsigned mis=0, bridge=0;
        long long elapsed=-1;
        assert(sscanf(baseline,"DEMO_HOTSPOT_BASELINE arm_errno=%d observer_errno=%d mis=%u bridge=%u elapsed_ms=%lld%n",
            &arm_error,&probe_error,&mis,&bridge,&elapsed,&used)==5 && baseline[used]=='\n');
        assert(arm_error==(test==HOTSPOT_CONFLICT?EBUSY:EAGAIN));
        assert(probe_error==(test==HOTSPOT_BASELINE_TIMEOUT?ETIMEDOUT:0));
        assert(mis==(test==HOTSPOT_CONFLICT?OHC_HOTSPOT_ON:OHC_HOTSPOT_UNKNOWN));
        assert(bridge==(test==HOTSPOT_BASELINE_TIMEOUT?OHC_HOTSPOT_BRIDGE_UNKNOWN:OHC_HOTSPOT_BRIDGE_DOWN));
        assert(elapsed>=(test==HOTSPOT_BASELINE_TIMEOUT?750:0));
        assert(!strstr(baseline+used,"DEMO_HOTSPOT_BASELINE "));
    } else assert(!baseline);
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
        char log[DIAGNOSTIC_LIMIT+2];
        assert(read_diagnostic(log)>0 && strstr(log,"DEMO_OWNER_INBOUND stage=INCOMING_OPEN\n"));
        // App Stop can follow the crash notification while Guard is restoring.
    }
    const char stop=OHC_DEMO_STOP_BYTE;
    assert(!demo_write(fd,&stop,1,demo_now()+1000));
    expect(fd,OHC_DEMO_STAGE_STOPPING,0);
    expect(fd,OHC_DEMO_STAGE_PRIVATE_OFF,0);
    if (test==HOTSPOT_OFF_CUT) {
        ohc_demo_event event;
        int fds[2];
        assert(demo_read_event(fd,&event,fds,demo_now()+5000)==0);
        wait_for_exit(pid,86);
        close(fd);
        demo_journal kept;
        assert(!read_journal(&kept) && kept.generation==owner.video.generation && kept.private_off);
        assert(kept.version==3 && kept.hotspot==DEMO_HOTSPOT_OFF_ATTEMPTED);
        /* Crash after the durable marker but before OFF: recover without
         * requiring manual OFF or forgetting the recorded baseline. */
        launcher_recovery(HOTSPOT_FRESH_ACTIVE,0,0);
        assert(read_journal(&kept)==ENOENT);
        return;
    }
    if (test==HOTSPOT_NO_BLUETOOTH) {
        expect(fd,OHC_DEMO_STAGE_HOTSPOT_OFF,0);
        expect(fd,OHC_DEMO_STAGE_RECOVERY_REQUIRED,EPIPE);
        expect(fd,OHC_DEMO_STAGE_RECOVERY_REQUIRED,EPIPE);
        close(fd);
        wait_for_exit(pid,74);
        demo_journal kept;
        assert(!read_journal(&kept) && kept.private_off && kept.hotspot==DEMO_HOTSPOT_OFF_ATTEMPTED);
        wait_for_exit(run_guard(HOTSPOT_FRESH,NULL,NULL),0);
        assert(read_journal(&kept)==ENOENT);
        return;
    }
    bool unconfirmed=test!=HOTSPOT_CLEAN && test!=HOTSPOT_BRIDGE_DOWN;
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
    char log[DIAGNOSTIC_LIMIT+2];
    assert(read_diagnostic(log)>0 && !strstr(log,"DEMO_HOTSPOT_BASELINE "));
    if(test==HOTSPOT_CLEAN || test==HOTSPOT_BRIDGE_DOWN) {
        const char *start=strstr(log,"DEMO_HOTSPOT_START observer_local_ok=1 first_due_ms=");
        long long slot=0;
        assert(start && sscanf(start,"DEMO_HOTSPOT_START observer_local_ok=1 first_due_ms=%lld",&slot)==1 && slot>0);
        /* Same local Observer result, different real sample before Guard OFF.
         * The synthetic Owner sent no completion snapshot. */
        assert(strstr(log,test==HOTSPOT_CLEAN?"DEMO_HOTSPOT_RECOVERY pre_off_mis_mask=2\n":
            "DEMO_HOTSPOT_RECOVERY pre_off_mis_mask=4\n"));
        assert(!strstr(log,"DEMO_HOTSPOT_OWNER "));
    }
}

static void hotspot_cancel_startup(scenario test) {
    const bool settling=test==HOTSPOT_STOP_DURING_PREPARE;
    int trigger[2];
    assert(!(settling?demo_socketpair(trigger):pipe(trigger)));
    pid_t pid;
    int fd=start(&pid,test,trigger);
    close(trigger[1]);
    if(settling) {
        expect(fd,OHC_DEMO_STAGE_HOTSPOT_TEST_STATUS,0);
        expect(fd,OHC_DEMO_STAGE_HOTSPOT_TEST_REQUESTED,0);
        expect(fd,OHC_DEMO_STAGE_HOTSPOT_TEST_STATUS,0);
    }
    char ready;
    assert(!read_exact(NULL,trigger[0],&ready,1,demo_now()+2000,false) && ready==(settling?'W':'!'));
    const char stop=OHC_DEMO_STOP_BYTE;
    assert(!demo_write(fd,&stop,1,demo_now()+1000));
    if(settling) {
        assert(!read_exact(NULL,trigger[0],&ready,1,demo_now()+2000,false) && ready=='S');
        assert(write(trigger[0],"G",1)==1);
    }
    close(trigger[0]);
    if(!settling)expect(fd,OHC_DEMO_STAGE_OWNER,ECANCELED);
    expect(fd,OHC_DEMO_STAGE_STOPPING,0);
    if(settling)expect(fd,OHC_DEMO_STAGE_HOTSPOT_OFF,0);
    else expect(fd,OHC_DEMO_STAGE_BASELINE_CHECK,0);
    assert(expect(fd,OHC_DEMO_STAGE_IDLE,0).child_status==settling);
    close(fd);
    wait_for_exit(pid,0);
    demo_journal journal;
    assert(read_journal(&journal)==ENOENT);
}

static void hotspot_settle_deadline(void) {
    pid_t pid;
    int fd=start(&pid,HOTSPOT_SETTLE_DEADLINE,NULL);
    expect(fd,OHC_DEMO_STAGE_HOTSPOT_TEST_STATUS,0);
    assert(expect(fd,OHC_DEMO_STAGE_HOTSPOT_TEST_REQUESTED,0).child_status==0);
    expect(fd,OHC_DEMO_STAGE_HOTSPOT_TEST_STATUS,0);
    expect(fd,OHC_DEMO_STAGE_STOPPING,0);
    expect(fd,OHC_DEMO_STAGE_HOTSPOT_OFF,0);
    /* Only the fixture Observer clock advanced to the deadline; Guard sees EOF. */
    assert(expect(fd,OHC_DEMO_STAGE_REJECTED,EPIPE).child_status==0);
    close(fd);
    wait_for_exit(pid,75);
    demo_journal journal;
    assert(read_journal(&journal)==ENOENT);
}

static void hotspot_test_ready_and_disconnect(scenario test) {
    pid_t pid;
    int fd=start(&pid,test,NULL);
    assert(expect(fd,OHC_DEMO_STAGE_HOTSPOT_TEST_STATUS,0).child_status==
        (OHC_HOTSPOT_OFF<<8 | DEMO_TEST_BRIDGE_MISSING));
    assert(expect(fd,OHC_DEMO_STAGE_HOTSPOT_TEST_REQUESTED,0).child_status==(test==HOTSPOT_TEST_READY));
    assert(expect(fd,OHC_DEMO_STAGE_HOTSPOT_TEST_STATUS,0).child_status==
        (OHC_HOTSPOT_ON<<8 | DEMO_TEST_BRIDGE_MISSING));
    assert(expect(fd,OHC_DEMO_STAGE_HOTSPOT_TEST_STATUS,0).child_status==
        (OHC_HOTSPOT_ON<<8 | DEMO_TEST_BRIDGE_READY));
    const unsigned radio=test==HOTSPOT_TEST_READY?DEMO_TEST_RADIO_READY:DEMO_TEST_RADIO_FAILED;
    assert(expect(fd,OHC_DEMO_STAGE_HOTSPOT_TEST_STATUS,0).child_status==
        ((int)(radio<<DEMO_TEST_STATUS_RADIO_SHIFT) | OHC_HOTSPOT_ON<<8 | DEMO_TEST_BRIDGE_READY));
    close(fd);
    wait_for_exit(pid,0);
    demo_journal journal;
    assert(read_journal(&journal)==ENOENT);
    char output[DIAGNOSTIC_LIMIT+1];
    assert(read_diagnostic(output)>0);
    const char *sample=strstr(output,"DEMO_HOTSPOT_TEST_RADIO ");
    assert(sample && !strstr(sample+1,"DEMO_HOTSPOT_TEST_RADIO "));
    if(test==HOTSPOT_TEST_READY)assert(strstr(sample,"stage=0 sample=0 rc=0 errno=0 length=0\n"));
    else {
        char expected[80];
        snprintf(expected,sizeof(expected),"stage=%u sample=1 rc=-1 errno=%d length=8\n",
            OHC_HOTSPOT_RADIO_MODE_QUERY_FAILED,EIO);
        assert(strstr(sample,expected));
    }
    const char *observer=strstr(output,"DEMO_HOTSPOT_TEST_OBSERVER_RADIO ");
    assert(observer && !strstr(observer+1,"DEMO_HOTSPOT_TEST_OBSERVER_RADIO "));
    assert(strstr(observer,test==HOTSPOT_TEST_READY?"stage=0\n":"stage=5\n"));
}

static void hotspot_test_stop_during_radio(void) {
    pid_t pid;
    int trigger[2];
    assert(!pipe(trigger));
    int fd=start(&pid,HOTSPOT_TEST_RADIO_STOP,trigger);
    close(trigger[1]);
    expect(fd,OHC_DEMO_STAGE_HOTSPOT_TEST_STATUS,0);
    expect(fd,OHC_DEMO_STAGE_HOTSPOT_TEST_REQUESTED,0);
    expect(fd,OHC_DEMO_STAGE_HOTSPOT_TEST_STATUS,0);
    assert(expect(fd,OHC_DEMO_STAGE_HOTSPOT_TEST_STATUS,0).child_status==(OHC_HOTSPOT_ON<<8 | DEMO_TEST_BRIDGE_READY));
    char ready;
    assert(!read_exact(NULL,trigger[0],&ready,1,demo_now()+2000,false) && ready=='R');
    close(trigger[0]);
    const char stop=OHC_DEMO_STOP_BYTE;
    assert(!demo_write(fd,&stop,1,demo_now()+1000));
    expect(fd,OHC_DEMO_STAGE_STOPPING,0);
    expect(fd,OHC_DEMO_STAGE_HOTSPOT_OFF,0);
    expect(fd,OHC_DEMO_STAGE_IDLE,0);
    close(fd);
    wait_for_exit(pid,0);
    demo_journal journal;
    assert(read_journal(&journal)==ENOENT);
    char output[DIAGNOSTIC_LIMIT+1];
    assert(read_diagnostic(output)>0 && !strstr(output,"DEMO_HOTSPOT_TEST_RADIO "));
}

static void hotspot_test_post_disassociate_failure(scenario test) {
    const bool mis_fail=test==HOTSPOT_TEST_MIS_FAIL;
    pid_t pid;
    int fd=start(&pid,test,NULL);
    expect(fd,OHC_DEMO_STAGE_HOTSPOT_TEST_STATUS,0);
    expect(fd,OHC_DEMO_STAGE_STOPPING,0);
    expect(fd,OHC_DEMO_STAGE_HOTSPOT_OFF,mis_fail?0:EOWNERDEAD);
    assert(expect(fd,mis_fail?OHC_DEMO_STAGE_REJECTED:OHC_DEMO_STAGE_RECOVERY_REQUIRED,
        mis_fail?EIO:EOWNERDEAD).child_status==1);
    close(fd);
    wait_for_exit(pid,mis_fail?75:74);
    demo_journal journal;
    if(mis_fail)assert(read_journal(&journal)==ENOENT);
    else {
        assert(!read_journal(&journal) && journal.hotspot==DEMO_HOTSPOT_ON_ABORTED);
        wait_for_exit(run_guard(HOTSPOT_TEST_RECOVER,NULL,NULL),0);
        assert(read_journal(&journal)==ENOENT);
    }
}

static void hotspot_test_external_and_recover(void) {
    pid_t pid;
    int fd=start(&pid,HOTSPOT_TEST_EXTERNAL,NULL);
    assert(expect(fd,OHC_DEMO_STAGE_HOTSPOT_TEST_STATUS,0).child_status==
        (OHC_HOTSPOT_ON<<8 | DEMO_TEST_BRIDGE_READY));
    assert(expect(fd,OHC_DEMO_STAGE_REJECTED,EBUSY).child_status==0);
    close(fd);
    wait_for_exit(pid,75);
    demo_journal journal;
    assert(read_journal(&journal)==ENOENT);

    demo_guard state={.directory=fixture_directory(),.journal={.magic=0x4f484344,
        .version=HOTSPOT_TEST_JOURNAL_VERSION,.generation=1,.hotspot=DEMO_HOTSPOT_ARMED}};
    assert(state.directory>=0 && persist(&state));
    close(state.directory);
    wait_for_exit(run_guard(HOTSPOT_TEST_RECOVER,NULL,NULL),0);
    assert(read_journal(&journal)==ENOENT);
}

static void hotspot_ack_race(scenario test) {
    bool stop=test==HOTSPOT_STOP_BEFORE_ACK;
    int trigger[2];
    if(stop)assert(!pipe(trigger));
    pid_t pid;
    int fd=start(&pid,test,stop?trigger:NULL);
    if (stop) {
        close(trigger[1]);
        char committed;
        assert(!read_exact(NULL,trigger[0],&committed,1,demo_now()+2000,false) && committed=='!');
        close(trigger[0]);
        demo_journal armed;
        assert(!read_journal(&armed) && armed.version==3 && armed.hotspot==DEMO_HOTSPOT_ARMED);
        assert(armed.generation && !armed.private_off);
        const char request=OHC_DEMO_STOP_BYTE;
        assert(!demo_write(fd,&request,1,demo_now()+1000));
    }
    if(!stop) {
        wait_for_exit(pid,86);
        close(fd);
        /* The crash happened before ON; recover the observed OFF baseline. */
        wait_for_exit(run_guard(HOTSPOT_FRESH,NULL,NULL),0);
        demo_journal removed;
        assert(read_journal(&removed)==ENOENT);
        return;
    }
    expect(fd,OHC_DEMO_STAGE_OWNER,ECANCELED);
    expect(fd,OHC_DEMO_STAGE_STOPPING,0);
    expect(fd,OHC_DEMO_STAGE_HOTSPOT_OFF,0);
    expect(fd,OHC_DEMO_STAGE_BASELINE_CHECK,0);
    expect(fd,OHC_DEMO_STAGE_IDLE,0);
    close(fd);
    wait_for_exit(pid,0);
    demo_journal kept;
    assert(read_journal(&kept)==ENOENT);
}

static void hotspot_prestart_races(void) {
    for(scenario test=HOTSPOT_PRESTART_RACE_ON;test<=HOTSPOT_PRESTART_GRANT_RACE;test++) {
        pid_t pid;
        int fd=begin(&pid,test,NULL);
        expect(fd,OHC_DEMO_STAGE_OWNER,EBUSY);
        expect(fd,OHC_DEMO_STAGE_STOPPING,0);
        expect(fd,OHC_DEMO_STAGE_HOTSPOT_OFF,EOWNERDEAD);
        expect(fd,OHC_DEMO_STAGE_BASELINE_CHECK,0);
        expect(fd,OHC_DEMO_STAGE_RECOVERY_REQUIRED,EOWNERDEAD);
        close(fd);
        wait_for_exit(pid,74);
        demo_journal journal;
        assert(!read_journal(&journal) && journal.version==3 &&
            journal.hotspot==(test==HOTSPOT_PRESTART_GRANT_RACE?DEMO_HOTSPOT_ON_ABORTED:DEMO_HOTSPOT_PREPARED));
        /* Only an independently restored OFF/DOWN sample can clear this fence. */
        wait_for_exit(run_guard(HOTSPOT_FRESH,NULL,NULL),0);
        assert(read_journal(&journal)==ENOENT);
    }
}

/* Make the real forked Observer stop between its no-ON decision and reply.
 * Stop reaches Guard before the gated reply becomes readable. */
static void hotspot_stop_before_no_on_reply(void) {
    int gate[2];
    assert(!demo_socketpair(gate));
    pid_t pid;
    int fd=begin(&pid,HOTSPOT_PRESTART_GRANT_STOP,gate);
    close(gate[1]);
    char ready;
    assert(!read_exact(NULL,gate[0],&ready,1,demo_now()+2000,false) && ready=='R');
    const char stop=OHC_DEMO_STOP_BYTE;
    assert(!demo_write(fd,&stop,1,demo_now()+1000));
    const char release='G';
    assert(!demo_write(gate[0],&release,1,demo_now()+1000));
    expect(fd,OHC_DEMO_STAGE_OWNER,ECANCELED);
    expect(fd,OHC_DEMO_STAGE_STOPPING,0);
    expect(fd,OHC_DEMO_STAGE_HOTSPOT_OFF,EOWNERDEAD);
    expect(fd,OHC_DEMO_STAGE_BASELINE_CHECK,0);
    expect(fd,OHC_DEMO_STAGE_RECOVERY_REQUIRED,EOWNERDEAD);
    close(gate[0]);close(fd);
    wait_for_exit(pid,74);
    demo_journal journal;
    assert(!read_journal(&journal) && journal.hotspot==DEMO_HOTSPOT_ON_ABORTED);
    wait_for_exit(run_guard(HOTSPOT_FRESH,NULL,NULL),0);
    assert(read_journal(&journal)==ENOENT);
}

static void hotspot_reply_hang_is_bounded(bool stop) {
    const int64_t begin_at=demo_now();
    pid_t pid;
    int trigger[2];
    if(stop)assert(!pipe(trigger));
    int fd=start(&pid,stop?HOTSPOT_PRESTART_REPLY_STOP:HOTSPOT_PRESTART_REPLY_HANG,stop?trigger:NULL);
    if(stop) {
        close(trigger[1]);
        char replied;
        assert(!read_exact(NULL,trigger[0],&replied,1,demo_now()+2000,false) && replied=='!');
        close(trigger[0]);
        int directory=fixture_directory();
        assert(directory>=0);
        const char *const locks[]={"guard.lock","p1/start.lock"};
        for(size_t i=0;i<sizeof(locks)/sizeof(locks[0]);i++) {
            int lock=openat(directory,locks[i],O_RDWR);
            assert(lock>=0 && flock(lock,LOCK_EX|LOCK_NB)==-1 && errno==EWOULDBLOCK);
            close(lock);
        }
        close(directory);
        const char request=OHC_DEMO_STOP_BYTE;
        assert(!demo_write(fd,&request,1,demo_now()+1000));
    }
    expect(fd,OHC_DEMO_STAGE_OWNER,stop?ECANCELED:ETIMEDOUT);
    expect(fd,OHC_DEMO_STAGE_STOPPING,0);
    expect(fd,OHC_DEMO_STAGE_HOTSPOT_OFF,0);
    expect(fd,OHC_DEMO_STAGE_BASELINE_CHECK,0);
    expect(fd,stop?OHC_DEMO_STAGE_IDLE:OHC_DEMO_STAGE_REJECTED,stop?0:ETIMEDOUT);
    close(fd);
    wait_for_exit(pid,stop?0:75);
    assert(demo_now()-begin_at<5000);
    demo_journal journal;
    assert(read_journal(&journal)==ENOENT);
    int directory=fixture_directory();
    assert(directory>=0);
    int guard_lock=secure_lock(directory,"guard.lock"), p1_lock=secure_lock(directory,"p1/start.lock");
    assert(guard_lock>=0 && p1_lock>=0);
    close(p1_lock);close(guard_lock);close(directory);
}

static void hotspot_crash_journal_boundaries(void) {
    for(scenario test=HOTSPOT_CRASH_PREPARED;test<=HOTSPOT_CRASH_ON_ABORTED;test++) {
        pid_t pid;
        int fd=begin(&pid,test,NULL);
        wait_for_exit(pid,86);
        close(fd);
        demo_journal journal;
        assert(!read_journal(&journal) && journal.version==3);
        if(test==HOTSPOT_CRASH_PREPARED) {
            assert(journal.hotspot==DEMO_HOTSPOT_PREPARED);
            launcher_recovery(HOTSPOT_FRESH,0,0);
            assert(read_journal(&journal)==ENOENT);
        } else if(test==HOTSPOT_CRASH_ON_INTENT) {
            assert(journal.hotspot==DEMO_HOTSPOT_ARMED);
            launcher_recovery(HOTSPOT_FRESH_ACTIVE,0,0);
            assert(read_journal(&journal)==ENOENT);
        } else {
            assert(journal.hotspot==DEMO_HOTSPOT_ON_ABORTED);
            launcher_recovery(HOTSPOT_FRESH,0,0);
            assert(read_journal(&journal)==ENOENT);
        }
    }
}

static void recover_with_failed_bluetooth_probe(void) {
    int trace[2];
    assert(!pipe(trace));
    pid_t pid=run_guard(HOTSPOT_RECOVER_BT_FAIL,NULL,trace);
    close(trace[1]);
    wait_for_exit(pid,74);
    char output[1024], stage[96];
    ssize_t size=read(trace[0],output,sizeof(output)-1);
    assert(size>0);
    output[size]='\0';
    assert(read(trace[0],stage,1)==0);
    close(trace[0]);
    snprintf(stage,sizeof(stage),"DEMO_STAGE stage=%u errno=0 child_status=0\n",(unsigned)OHC_DEMO_STAGE_HOTSPOT_OFF);
    assert(strstr(output,stage));
    snprintf(stage,sizeof(stage),"DEMO_STAGE stage=%u errno=%d child_status=0\n",(unsigned)OHC_DEMO_STAGE_RECOVERY_REQUIRED,EPIPE);
    assert(strstr(output,stage));
    fputs(output,stderr);
}

static void recover_hotspot_despite_bluetooth_failure(void) {
    /* Start a new Guard with only a durable record, not a live session or Stop. */
    const demo_journal seed={.magic=0x4f484344,.version=2,.daemon_intent=1,.private_off=1,
        .generation=19,.hotspot=1};
    demo_guard state={.directory=fixture_directory(),.journal=seed};
    assert(state.directory>=0 && persist(&state));
    close(state.directory);
    recover_with_failed_bluetooth_probe();
    demo_journal kept;
    assert(!read_journal(&kept) && kept.version==3 && kept.generation==seed.generation);
    assert(kept.hotspot==DEMO_HOTSPOT_OFF_ATTEMPTED && kept.private_off && kept.daemon_intent);

    char diagnostic[DIAGNOSTIC_LIMIT+2];
    assert(read_diagnostic(diagnostic)>0);
    assert(strstr(diagnostic,"DEMO_RESTORE mode=launcher-retry outcome=private-absence-unconfirmed "));
    /* A second fresh Guard still fails Bluetooth and must only observe OFF/down. */
    recover_with_failed_bluetooth_probe();
    pid_t pid;
    int fd=start(&pid,FENCED_START,NULL);
    expect(fd,OHC_DEMO_STAGE_RECOVERY_REQUIRED,EOWNERDEAD);
    close(fd);
    wait_for_exit(pid,74);
    demo_journal refused;
    assert(!read_journal(&refused) && !memcmp(&kept,&refused,sizeof(kept)));
    wait_for_exit(run_guard(HOTSPOT_FRESH,NULL,NULL),0);
    assert(read_journal(&kept)==ENOENT);
    puts("Demo Guard --recover: OFF/down recaptured despite Bluetooth failure; pending fenced Start");
}

static void journal_launch_recovery(void) {
    demo_journal record={.magic=0x4f484344,.version=2,.daemon_intent=1,.private_off=1,
        .generation=9,.hotspot=1};
    int directory=fixture_directory();
    assert(directory>=0);
    /* Truncated v2, invalid v2 fields, and unknown version. None may be
     * rewritten as an empty/legacy record or touch either observer. */
    for (unsigned i=0;i<5;i++) {
        demo_journal invalid=record, kept={0};
        size_t length=i==0?DEMO_JOURNAL_V1_SIZE:sizeof(invalid);
        if (i==1)invalid.reserved=1;
        if (i==2)invalid.version=4;
        if (i==3)invalid.daemon_intent=0; /* Cannot acknowledge OFF without daemon intent. */
        if (i==4) {invalid.version=3;invalid.private_off=1;invalid.daemon_intent=0;}
        int pending=openat(directory,"pending",O_WRONLY|O_CREAT|O_EXCL|O_CLOEXEC,0600);
        assert(pending>=0 && write(pending,&invalid,length)==(ssize_t)length && !fsync(pending));
        close(pending);
        assert(!fsync(directory));
        struct stat before,after;
        assert(!fstatat(directory,"pending",&before,AT_SYMLINK_NOFOLLOW));
        launcher_recovery(INVALID_RECOVERY,74,EIO);
        pending=openat(directory,"pending",O_RDONLY|O_NOFOLLOW|O_CLOEXEC);
        assert(pending>=0 && !fstat(pending,&after));
        assert(before.st_dev==after.st_dev && before.st_ino==after.st_ino && after.st_size==(off_t)length);
        assert(read(pending,&kept,sizeof(kept))==(ssize_t)length && !memcmp(&invalid,&kept,length));
        close(pending);
        assert(!unlinkat(directory,"pending",0));
    }
    demo_guard seed={.directory=directory,.journal=record};
    seed.journal.daemon_intent=seed.journal.private_off=0;
    assert(persist(&seed));
    /* Guard crashed after pre-start ON but before the private daemon launch. */
    launcher_recovery(HOTSPOT_FRESH_ACTIVE,0,0);
    demo_journal kept;
    assert(read_journal(&kept)==ENOENT);
    seed.journal=record;
    seed.journal.hotspot=2;
    assert(persist(&seed));
    launcher_recovery(HOTSPOT_FRESH_UNKNOWN,74,EOWNERDEAD);
    assert(!read_journal(&kept) && kept.version==3 && kept.hotspot==DEMO_HOTSPOT_OFF_ATTEMPTED &&
        kept.generation==seed.journal.generation && kept.private_off==seed.journal.private_off);
    wait_for_exit(run_guard(HOTSPOT_FRESH,NULL,NULL),0);
    seed.journal.version=1;
    seed.journal.hotspot=DEMO_HOTSPOT_NONE;
    assert(persist(&seed));
    launcher_recovery(LEGACY_RECOVERY,0,0);
    assert(read_journal(&kept)==ENOENT);
    close(directory);
}

static void baseline_job_remains_unknown(void) {
    int control[2];
    assert(!demo_socketpair(control));
    pid_t pid=run_guard(BASELINE_UNKNOWN_JOB,control,NULL);
    close(control[1]);
    const char request=OHC_DEMO_START_BYTE;
    assert(!demo_write(control[0],&request,1,demo_now()+1000));
    expect(control[0],OHC_DEMO_STAGE_CHECKING,0);
    expect_errno(control[0],OHC_DEMO_STAGE_REJECTED,EAGAIN,ETIMEDOUT);
    close(control[0]);
    wait_for_exit(pid,75);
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
    assert(st.st_size >= 0 && st.st_size <= DIAGNOSTIC_LIMIT);
    size_t n = 0;
    while (n < (size_t)st.st_size) {
        ssize_t count = read(fd, output + n, (size_t)st.st_size - n);
        if (count < 0 && errno == EINTR) continue;
        assert(count > 0);
        n += (size_t)count;
    }
    output[n] = 0;
    close(fd);
    close(directory);
    return n;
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

    /* At the self-start stage cap, both a new diagnostic and a regular
     * stage line yield to the original completion and the restore summary. */
    off_t owner_cap=stage_cap-OWNER_RESULT_RESERVE;
    target=openat(directory,DIAGNOSTIC_FILE,O_WRONLY|O_NOFOLLOW);
    assert(target>=0 && !ftruncate(target,owner_cap));
    close(target);
    events.hotspot_next_discovery=1;
    char extra[]="optional\0";
    report_hotspot_diagnostic(&events,extra,8,sizeof(extra));
    assert(event(&events,OHC_DEMO_STAGE_IDLE,0,0));
    assert(read_diagnostic(data)==(size_t)owner_cap);
    events.owner_result_reported=true;
    char result[]="DEMO_OWNER_RESULT returned=1 cleanup_confirmed=0 status=-37\0";
    report_diagnostic(&events,result,(int)strlen(result),sizeof(result),false);
    assert(report_restore(&events,"pending-cleared",0));
    assert(read_diagnostic(data)>(size_t)owner_cap &&
        strstr(data+owner_cap,"DEMO_OWNER_RESULT returned=1 cleanup_confirmed=0 status=-37\nDEMO_RESTORE "));

    /* Recovery cannot exceed the cap or truncate an existing session. */
    target = openat(directory, DIAGNOSTIC_FILE, O_WRONLY | O_NOFOLLOW);
    assert(target >= 0 && !ftruncate(target, DIAGNOSTIC_LIMIT - 1));
    close(target);
    g = (demo_guard){.directory = directory, .recovering = true, .diagnostic_ready = true};
    assert(!report_restore(&g, "baseline-unconfirmed", EAGAIN));
    assert(read_diagnostic(data) == DIAGNOSTIC_LIMIT - 1 && strstr(data, "check=release "));
    close(directory);
}

static void owner_completion_diagnostic(unsigned progress,unsigned bridge,const char *expected_snapshot,
    unsigned sample,int32_t rc,int32_t query_errno,uint32_t reply_length,const char *expected_radio) {
    int pair[2];
    assert(!demo_socketpair(pair));
    int directory=fixture_directory();
    assert(directory>=0);
    demo_guard g={.app=-1,.lock=directory,.owner_channel=pair[0],.directory=directory,
        .diagnostic_ready=true,.recovering=true,.hotspot_next_discovery=expected_snapshot?1:0,
        .network_configured=sample!=0};
    reset_diagnostic(&g);
    assert(g.diagnostic_ready);
    bool reported=false,arm_seen=false;
    assert(owner_network_report(&g,&reported,&arm_seen)); /* No bytes at the last live poll. */
    assert(demo_channel_live(pair[1]));
    demo_owner_fence_guard_reads(pair[1]);
    assert(!demo_channel_live(pair[1]));
    const int32_t expected=-37;
    const uint32_t bits=(uint32_t)expected;
    uint8_t wire[DEMO_OWNER_RESULT_WIRE_SIZE]={
        DEMO_OWNER_RESULT_BYTE,(uint8_t)((progress<<1)|1),(uint8_t)(bridge<<1),
        (uint8_t)(bits>>24),(uint8_t)(bits>>16),(uint8_t)(bits>>8),(uint8_t)bits
    };
    uint8_t *radio=wire+DEMO_OWNER_RESULT_PREFIX_SIZE;
    radio[0]=(uint8_t)sample;
    demo_owner_result_put32(radio+1,(uint32_t)rc);
    demo_owner_result_put32(radio+5,(uint32_t)query_errno);
    demo_owner_result_put32(radio+9,reply_length);
    const uint8_t stage[]={
        OHC_FE35_STAGE_TAG+ohc_fe35_inbound_stage_code("INCOMING_EVENT_CODE_REJECTED"),
        0x99, 3, 4, 0, 5, 0, 0x99, 0
    };
    const uint8_t denial=DEMO_NETWORK_DENIED_UNSET;
    assert(!demo_write(pair[1],&denial,sizeof(denial),demo_now()+250));
    assert(!demo_write(pair[1],&stage,sizeof(stage),demo_now()+250));
    assert(!demo_write(pair[1],wire,sizeof(wire),demo_now()+250));
    close(pair[1]);
    owner_exit_reports(&g,&reported,&arm_seen);
    assert(reported && g.inbound_reported && g.owner_result_reported);
    assert(report_restore(&g,"pending-cleared",0));
    char output[1024];
    assert(read_diagnostic(output)>0);
    assert(strstr(output,"DEMO_OWNER_INBOUND stage=INCOMING_EVENT_CODE_REJECTED code=153 param_length=3 type=4 size=5 event=153\n"));
    assert(strstr(output,"DEMO_OWNER_RESULT returned=1 cleanup_confirmed=0 status=-37\n"));
    assert(strstr(output,"DEMO_RESTORE mode=launcher-retry outcome=pending-cleared errno=0\n"));
    const char *snapshot=strstr(output,"DEMO_HOTSPOT_OWNER ");
    assert(expected_snapshot?snapshot && strstr(snapshot,expected_snapshot):!snapshot);
    const char *mode=strstr(output,"DEMO_OWNER_RADIO_MODE ");
    const char *channel=strstr(output,"DEMO_OWNER_RADIO_CHANNEL ");
    const char *record=sample&DEMO_OWNER_RADIO_CHANNEL_FLAG?channel:mode;
    assert(!(mode && channel));
    assert(expected_radio?record && strstr(record,expected_radio) && !strstr(record+1,"DEMO_OWNER_RADIO_"):
        !mode && !channel);
    close(pair[0]);
    assert(!unlinkat(directory,DIAGNOSTIC_FILE,0));
    close(directory);
}

int main(int argc, char **argv) {
    assert(argc == 2 || argc == 3);
    negative_control=argc==3 && !strcmp(argv[2],"negative-control");
    bool race_only=argc==3 && !strcmp(argv[2],"stop-race");
    bool bridge_down_only=argc==3 && !strcmp(argv[2],"bridge-down");
    assert(argc == 2 || negative_control || race_only || bridge_down_only || !strcmp(argv[2], "stop") || !strcmp(argv[2], "restart"));
    char scratch[4096];
    int length = snprintf(scratch, sizeof(scratch), "%s/demo-guard.XXXXXX", argv[1]);
    assert(length > 0 && (size_t)length < sizeof(scratch));
    assert(mkdtemp(scratch));
    char absolute[4096];
    state_path=realpath(scratch,absolute);
    assert(state_path);
    /* Reserve FD 3 for Guard entry, apart from the fixture trigger and control. */
    int reserved = open("/dev/null", O_RDONLY);
    assert(reserved == 3);
    if(race_only) {
        hotspot_stop_before_no_on_reply();
        return 0;
    }
    if(bridge_down_only) {
        hotspot_stop_and_recover(HOTSPOT_BRIDGE_DOWN);
        return 0;
    }
    if (argc == 2 || negative_control || !strcmp(argv[2], "stop")) {
        malformed_network_input();
        configured_or_bluetooth_only(NETWORK_CONFIGURED);
        configured_or_bluetooth_only(NETWORK_UNSET);
        configured_or_bluetooth_only(BASELINE_TRANSIENT_JOB);
        baseline_job_remains_unknown();
        if (!negative_control) puts("Demo Guard forwarded the configured snapshot and preserved unconfigured Bluetooth Start/Stop");
        configured_or_bluetooth_only(HOTSPOT_PREEXISTING);
        configured_or_bluetooth_only(HOTSPOT_BORROW_CRASH);
        configured_or_bluetooth_only(HOTSPOT_CONFLICT);
        configured_or_bluetooth_only(HOTSPOT_UNKNOWN);
        configured_or_bluetooth_only(HOTSPOT_BASELINE_TIMEOUT);
        hotspot_cancel_startup(HOTSPOT_CANCEL);
        hotspot_cancel_startup(HOTSPOT_STOP_DURING_PREPARE);
        hotspot_settle_deadline();
        hotspot_test_ready_and_disconnect(HOTSPOT_TEST_READY);
        hotspot_test_stop_during_radio();
        hotspot_test_external_and_recover();
        hotspot_test_post_disassociate_failure(HOTSPOT_TEST_MIS_FAIL);
        hotspot_test_post_disassociate_failure(HOTSPOT_TEST_POST_DISASSOCIATE_RACE);
        hotspot_test_ready_and_disconnect(HOTSPOT_TEST_NO_CURRENT_NETWORK);
        puts("Demo hotspot test: disassociation order, Stop, deadline, readiness, outside hotspot, disconnect and recovery passed without Bluetooth actions");
        hotspot_stop_and_recover(HOTSPOT_CLEAN);
        hotspot_stop_and_recover(HOTSPOT_BRIDGE_DOWN);
        hotspot_stop_and_recover(HOTSPOT_STICKY);
        hotspot_stop_and_recover(HOTSPOT_CRASH);
        hotspot_stop_and_recover(HOTSPOT_NO_BLUETOOTH);
        hotspot_stop_and_recover(HOTSPOT_OFF_CUT);
        hotspot_ack_race(HOTSPOT_STOP_BEFORE_ACK);
        hotspot_ack_race(HOTSPOT_CRASH_BEFORE_ACK);
        hotspot_prestart_races();
        hotspot_stop_before_no_on_reply();
        hotspot_reply_hang_is_bounded(false);
        hotspot_reply_hang_is_bounded(true);
        hotspot_crash_journal_boundaries();
        journal_launch_recovery();
        recover_hotspot_despite_bluetooth_failure();
        puts("Demo Guard/Launcher: forked Observer races and reap, independent hotspot cleanup, v1/v2/v3 recovery and Start refusal passed");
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
        owner_completion_diagnostic(0,0,NULL,0,0,0,0,NULL);
        owner_completion_diagnostic(0,0,NULL,1,-1,1,8,"sample=1 rc=-1 errno=1 length=8\n");
        owner_completion_diagnostic(0,0,NULL,DEMO_OWNER_RADIO_CHANNEL_FLAG|1,-1,13,16,
            "sample=1 rc=-1 errno=13 length=16\n");
        owner_completion_diagnostic(0,0,NULL,DEMO_OWNER_RADIO_CHANNEL_FLAG|2,0,0,17,
            "sample=2 rc=0 errno=0 length=17\n");
        owner_completion_diagnostic(0,DEMO_DISCOVERY_BRIDGE_READY,
            "first_source=0 first_phase=0 last_poll_bridge=ready\n",
            2,0,0,257,"sample=2 rc=0 errno=0 length=257\n");
        owner_completion_diagnostic(0,0,"first_source=0 first_phase=0 last_poll_bridge=unsampled\n",0,0,0,0,NULL);
        owner_completion_diagnostic(demo_discovery_progress(DEMO_DISCOVERY_WAITING,DEMO_DISCOVERY_ENTERED),0,
            "first_source=1 first_phase=4 last_poll_bridge=unsampled\n",0,0,0,0,NULL);
        owner_completion_diagnostic(demo_discovery_progress(DEMO_DISCOVERY_AUTH_POLL,DEMO_DISCOVERY_RETURNED_TRUE),
            DEMO_DISCOVERY_BRIDGE_STAGE_OFFSET+ohc_fe35_inbound_stage_code("WIFI_BRIDGE_INTERFACE_MISSING"),
            "first_source=2 first_phase=6 last_poll_bridge=WIFI_BRIDGE_INTERFACE_MISSING\n",0,0,0,0,NULL);
        owner_completion_diagnostic(127,127,"first_source=0 first_phase=0 last_poll_bridge=unsampled\n",0,0,0,0,NULL);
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
    puts("DEMO_GUARD_FIXTURES_PASSED");
}
