#include "DemoUISession.h"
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
typedef int fd_probe;
static fd_probe probe(int fd) { return fd; }
static bool is_closed(fd_probe fd) { return fcntl(fd, F_GETFD) == -1 && errno == EBADF; }
static int copy_fd(FILE *file) { return dup(fileno(file)); }
#endif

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
    puts("Demo UI delayed callbacks and descriptor ownership fixtures passed (including error retention)");
    return 0;
}
