#include "DemoUISession.h"
#include "../theos/demo-local/DemoStartAdmission.h"
#include <assert.h>
#include <errno.h>
#include <stdio.h>

#ifdef _WIN32
#include <io.h>
#include <windows.h>
typedef HANDLE fd_probe;
static fd_probe probe(int fd) { return (HANDLE)_get_osfhandle(fd); }
static bool is_closed(fd_probe handle) {
    DWORD flags;
    return !GetHandleInformation(handle, &flags) && GetLastError() == ERROR_INVALID_HANDLE;
}
static int copy_fd(FILE *file) { return _dup(_fileno(file)); }
#else
#include <fcntl.h>
#include <pthread.h>
typedef int fd_probe;
static fd_probe probe(int fd) { return fd; }
static bool is_closed(fd_probe fd) { return fcntl(fd, F_GETFD) == -1 && errno == EBADF; }
static int copy_fd(FILE *file) { return dup(fileno(file)); }
#endif

typedef struct {
    demo_start_admission admission;
    atomic_bool ready, release;
    bool transmitted;
} slow_start;

static void await(atomic_bool *gate) {
    for (unsigned i = 0; i < 1000 && !atomic_load(gate); ++i) {
#ifdef _WIN32
        Sleep(1);
#else
        usleep(1000);
#endif
    }
    assert(atomic_load(gate));
}

#ifdef _WIN32
static DWORD WINAPI slow_settings(void *argument) {
#else
static void *slow_settings(void *argument) {
#endif
    slow_start *start = argument;
    atomic_store(&start->ready, true);
    await(&start->release); // Fake Keychain read, held until after Stop.
    start->transmitted = demo_start_claim(&start->admission);
    return 0;
}

static void test_stop_while_settings_block(void) {
    slow_start old = {0};
    ohc_demo_ui_session ui = {0};
    uint64_t generation = demo_ui_begin(&ui);
    assert(generation);
#ifdef _WIN32
    HANDLE worker = CreateThread(NULL, 0, slow_settings, &old, 0, NULL);
    assert(worker);
#else
    pthread_t worker;
    assert(!pthread_create(&worker, NULL, slow_settings, &old));
#endif
    await(&old.ready);
    assert(demo_ui_stop(&ui) && demo_start_cancel(&old.admission));
    assert(demo_ui_finish(&ui, generation) && !atomic_load(&old.release));
    uint64_t next = demo_ui_begin(&ui);
    assert(next && next != generation);
    // An already admitted session uses normal socket Stop without awaiting settings.
    demo_start_admission active = DEMO_START_AWAITING;
    assert(demo_start_claim(&active) && !demo_start_cancel(&active));
    assert(!demo_start_claim(&active) && !demo_start_cancelled(&active));
    atomic_store(&old.release, true);
#ifdef _WIN32
    assert(WaitForSingleObject(worker, 5000) == WAIT_OBJECT_0);
    CloseHandle(worker);
#else
    assert(!pthread_join(worker, NULL));
#endif
    assert(!old.transmitted && demo_start_cancelled(&old.admission));
    assert(demo_ui_matches(&ui, next) && !demo_ui_finish(&ui, generation));
    demo_start_admission queued = DEMO_START_AWAITING;
    assert(demo_start_cancel(&queued) && !demo_start_claim(&queued)); // Stop wins after snapshot.
}

static void test_hotspot_test_marker(void) {
    ohc_demo_ui_session ui = {0};
    struct stat marker = {
        .st_mode = S_IFREG | 0644,
        .st_uid = 0,
        .st_nlink = 1,
        .st_size = 0,
        .st_mtime = 100,
    };
    assert(!demo_ui_take_hotspot_test_marker(&ui, NULL, 100));
    assert(!ui.running && !ui.generation && !ui.hotspot_test_marker_consumed);
    assert(!demo_ui_take_hotspot_test_marker(&ui, &marker, 99));
    assert(!demo_ui_take_hotspot_test_marker(&ui, &marker, 160));
    marker.st_uid = 501;
    assert(!demo_ui_take_hotspot_test_marker(&ui, &marker, 100));
    marker.st_uid = 0;
    marker.st_mode = S_IFREG | 0664;
    assert(!demo_ui_take_hotspot_test_marker(&ui, &marker, 100));
    marker.st_mode = S_IFDIR | 0644;
    assert(!demo_ui_take_hotspot_test_marker(&ui, &marker, 100));
    marker.st_mode = S_IFREG | 0644;
    marker.st_nlink = 2;
    assert(!demo_ui_take_hotspot_test_marker(&ui, &marker, 100));
    marker.st_nlink = 1;
    marker.st_size = 1;
    assert(!demo_ui_take_hotspot_test_marker(&ui, &marker, 100));
    marker.st_size = 0;

    uint64_t manual = demo_ui_begin(&ui);
    assert(manual && !demo_ui_take_hotspot_test_marker(&ui, &marker, 100));
    assert(demo_ui_stop(&ui) && demo_ui_finish(&ui, manual));
    assert(demo_ui_take_hotspot_test_marker(&ui, &marker, 100));
    uint64_t automatic = demo_ui_begin(&ui);
    assert(automatic && demo_ui_can_auto_stop_hotspot_test(&ui, automatic));
    assert(demo_ui_stop(&ui) && !demo_ui_can_auto_stop_hotspot_test(&ui, automatic));
    assert(demo_ui_finish(&ui, automatic));
    assert(!demo_ui_can_auto_stop_hotspot_test(&ui, automatic));
    assert(!demo_ui_take_hotspot_test_marker(&ui, &marker, 101));
}

static void test_hotspot_test_timer_after_manual_stop(void) {
    ohc_demo_ui_session ui = {0};
    uint64_t automatic = demo_ui_begin(&ui);
    assert(automatic && demo_ui_stop(&ui));
    assert(!demo_ui_can_auto_stop_hotspot_test(&ui, automatic));
    assert(demo_ui_finish(&ui, automatic));
    uint64_t manual = demo_ui_begin(&ui);
    assert(manual && manual != automatic);
    assert(!demo_ui_can_auto_stop_hotspot_test(&ui, automatic));
    assert(demo_ui_matches(&ui, manual) && !ui.stopping);
}

struct pairing_callback { uint64_t session, owner; };

static void publish(const ohc_demo_ui_session *session, struct pairing_callback pending, bool *visible) {
    if (demo_ui_can_publish(session, pending.session, pending.owner)) *visible = true;
}

static void check_owner_delivery(const ohc_demo_ui_session *session, uint64_t generation,
                                 uint64_t owner, FILE *fixture, bool expected) {
    int control = copy_fd(fixture), media = copy_fd(fixture);
    assert(control >= 0 && media >= 0 && control != media);
    fd_probe control_probe = probe(control), media_probe = probe(media);
    assert(!is_closed(control_probe) && !is_closed(media_probe));
    assert(demo_ui_deliver_owner(session, generation, owner, control, media) == expected);
    if (expected) {
        assert(!is_closed(control_probe) && !is_closed(media_probe));
        // The foreground adopter owns the pair on the successful path.
        demo_ui_close_owner_fds(control, media);
    }
    assert(is_closed(control_probe) && is_closed(media_probe));
}

int main(void) {
    test_stop_while_settings_block();
    test_hotspot_test_marker();
    test_hotspot_test_timer_after_manual_stop();
    FILE *fixture = tmpfile();
    assert(fixture);
    ohc_demo_ui_session session = {0};
    const uint64_t owner = 91;
    uint64_t first = demo_ui_begin(&session);
    assert(first && !demo_ui_begin(&session));
    assert(demo_ui_record_error(&session, EPERM) == EPERM);
    assert(demo_ui_record_error(&session, 0) == EPERM);
    assert(demo_ui_record_error(&session, EIO) == EIO);
    assert(!demo_ui_can_publish(&session, first, owner));
    check_owner_delivery(&session, first, owner, fixture, true);
    session.owner_generation = owner;
    struct pairing_callback queued = {first, owner};
    bool visible = false;
    assert(demo_ui_can_publish(&session, queued.session, queued.owner));
    assert(demo_ui_stop(&session));
    publish(&session, queued, &visible);
    assert(!visible);
    check_owner_delivery(&session, first, owner, fixture, false);
    assert(demo_ui_finish(&session, first));
    assert(session.last_error == EIO);

    uint64_t second = demo_ui_begin(&session);
    assert(second && second != first);
    assert(demo_ui_record_error(&session, 0) == 0);
    check_owner_delivery(&session, first, owner, fixture, false);
    check_owner_delivery(&session, second, 0, fixture, false);
    check_owner_delivery(&session, second, owner, fixture, true);
    session.owner_generation = owner; // Even when the protocol generation repeats.
    check_owner_delivery(&session, second, owner, fixture, false);
    assert(!demo_ui_finish(&session, first));
    publish(&session, queued, &visible);
    assert(!visible);
    publish(&session, (struct pairing_callback){second, 0}, &visible);
    publish(&session, (struct pairing_callback){second, owner + 1}, &visible);
    assert(!visible);
    publish(&session, (struct pairing_callback){second, owner}, &visible);
    assert(visible);
    assert(demo_ui_finish(&session, second));
    fclose(fixture);
    puts("Demo UI slow settings/Stop, delayed callbacks, descriptor ownership and error retention passed");
    puts("Demo UI one-time hotspot marker and generation-scoped automatic Stop passed");
    return 0;
}
