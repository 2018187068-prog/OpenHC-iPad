#include "OwnerSessionReply.h"
#include <assert.h>
#include <errno.h>
#include <fcntl.h>
#include <signal.h>
#include <stdio.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

/* Inert fixture only: a forked client and its original unreaped parent pin
 * one another by PID/UID in kernel audit tokens. This fixture policy is NOT
 * the installed code-identity policy and must never be linked there. No
 * sockets are inherited except the ordinary synchronization pipe; the two
 * role endpoints can reach the client only via the real Mach reply. */
enum mode { GRANT, DENY, WRONG_ISSUER, WRONG_GUARD, CANCEL, EXPIRE, WRONG_ATTEMPT, WRONG_REPLY_ATTEMPT, WRONG_REPLY_DEADLINE, BACKGROUND, RECEIPT };
static const uint8_t guard[16] = {1, 0x87}, other_guard[16] = {1, 0x78};
static const uint64_t attempt = UINT64_C(0x44332211);
typedef struct {
    enum mode mode;
    pid_t peer;
    uint64_t deadline;
    bool called;
    int ends[2];
} fixture;
static uint64_t now(void) {
    struct timespec t;
    assert(!clock_gettime(CLOCK_MONOTONIC, &t));
    return (uint64_t)t.tv_sec * UINT64_C(1000000000) + (uint64_t)t.tv_nsec;
}
static void pause_poll(void) {
    const struct timespec t = {.tv_nsec = 1000000};
    nanosleep(&t, NULL);
}
static bool audit_peer(const audit_token_t *token, void *ctx) {
    fixture *f = ctx;
    return token->val[5] == (uint32_t)f->peer && token->val[1] == (uint32_t)geteuid();
}
static bool admits(const audit_token_t *token, uint64_t a, uint64_t d,
    const uint8_t incarnation[16], void *ctx) {
    fixture *f = ctx;
    const uint8_t *pin = f->mode == WRONG_GUARD ? other_guard : guard;
    return audit_peer(token, ctx) && a == attempt && d == f->deadline &&
        !memcmp(pin, incarnation, sizeof(guard));
}
static bool gate(const audit_token_t *token, mach_port_t reply, uint64_t a, uint64_t d, void *ctx) {
    fixture *f = ctx;
    mach_port_type_t type = 0;
    bool ok = !f->called && audit_peer(token, ctx) && a == attempt && d == f->deadline &&
        !mach_port_type(mach_task_self(), reply, &type) && (type & MACH_PORT_TYPE_SEND_ONCE);
    if (!ok) fprintf(stderr, "Mach gate rejected mode=%d expected-pid=%d observed-pid=%u expected-uid=%u observed-uid=%u attempt-match=%d deadline-match=%d right=%#x\n",
        f->mode, (int)f->peer, token->val[5], (unsigned)geteuid(), token->val[1], a==attempt, d==f->deadline, type);
    if (ok && (f->mode == RECEIPT || f->mode == DENY)) f->called = true;
    return ok;
}
static bool grant(const audit_token_t *token, uint64_t a, uint64_t d, ohc_owner_session *out, void *ctx) {
    fixture *f = ctx;
    assert(!f->called && audit_peer(token, ctx) && a == attempt && d == f->deadline);
    f->called = true;
    memcpy(out->guard, guard, sizeof(guard));
    for (unsigned i = 0; i < 2; ++i) {
        int pair[2];
        assert(!socketpair(AF_UNIX, SOCK_STREAM, 0, pair));
        f->ends[i] = pair[0];
        if (i == 0) out->control = pair[1];
        else out->media = pair[1];
        char byte = (char)('A' + i);
        assert(write(pair[0], &byte, 1) == 1);
    }
    return true;
}
static void child(fixture *f, int ready, int finish) {
    mach_port_array_t ports = NULL;
    mach_msg_type_number_t count = 0;
    assert(!mach_ports_lookup(mach_task_self(), &ports, &count) && count >= 1 && MACH_PORT_VALID(ports[0]));
    mach_port_t service = ports[0];
    for (mach_msg_type_number_t i = 1; i < count; ++i)
        if (MACH_PORT_VALID(ports[i])) assert(!mach_port_deallocate(mach_task_self(), ports[i]));
    assert(!vm_deallocate(mach_task_self(), (vm_address_t)ports, count * sizeof(*ports)));
    assert(!mach_ports_register(mach_task_self(), NULL, 0));
    f->peer = f->mode == WRONG_ISSUER ? getpid() : getppid();
    ohc_owner_attempt state = {0};
    bool began = f->mode == RECEIPT ?
        ohc_receipt_begin(&state.request, service, attempt, f->deadline, true, audit_peer, f) :
        ohc_owner_begin(&state, service, attempt, f->deadline, true, audit_peer, admits, f);
    assert(began);
    if (f->mode == RECEIPT) state.admits = admits;
    ohc_owner_session out = OHC_OWNER_SESSION_EMPTY;
    char signal_byte;
    assert(read(ready, &signal_byte, 1) == 1);
    if (f->mode == CANCEL) ohc_owner_cancel(&state);
    if (f->mode == EXPIRE) while (now() < f->deadline) pause_poll();
    /* Inject expected-state disagreement while leaving the real encoded
     * response untouched. The live foreground check alone must not accept. */
    if (f->mode == WRONG_REPLY_ATTEMPT) ++state.request.attempt;
    if (f->mode == WRONG_REPLY_DEADLINE) ++state.request.deadline_ns;
    ohc_owner_result result = ohc_owner_poll(&state,
        f->mode == WRONG_ATTEMPT ? attempt + 1 : state.request.attempt, f->mode != BACKGROUND, &out);
    if (f->mode == GRANT) {
        assert(result == OHC_OWNER_GRANTED && !memcmp(out.guard, guard, sizeof(guard)));
        assert(out.control >= 0 && out.media >= 0 && out.control != out.media);
        assert(fcntl(out.control, F_GETFD) == FD_CLOEXEC && fcntl(out.media, F_GETFD) == FD_CLOEXEC);
        char byte;
        assert(read(out.control, &byte, 1) == 1 && byte == 'A');
        assert(read(out.media, &byte, 1) == 1 && byte == 'B');
    } else {
        assert(result == (f->mode == DENY ? OHC_OWNER_DENIED : OHC_OWNER_REJECTED));
        assert(out.control == -1 && out.media == -1);
    }
    ohc_owner_session_close(&out);
    assert(ohc_owner_poll(&state, attempt, true, &out) == OHC_OWNER_REJECTED);
    assert(!state.request.reply_receive && !state.admits);
    assert(write(finish, "X", 1) == 1);
    /* Prove rights are gone before process exit could clean them up. */
    assert(read(ready, &signal_byte, 1) == 1);
    assert(!mach_port_deallocate(mach_task_self(), service));
    _exit(0);
}
static void run(mach_port_t service, enum mode mode) {
    int ready[2], finish[2];
    assert(!pipe(ready) && !pipe(finish));
    fixture f = {.mode = mode, .deadline = now() + UINT64_C(2000000000), .ends = {-1, -1}};
    pid_t pid = fork();
    assert(pid >= 0);
    if (!pid) {
        close(ready[1]); close(finish[0]);
        child(&f, ready[0], finish[1]);
    }
    close(ready[0]); close(finish[1]);
    f.peer = pid;
    bool diagnostic = false;
    while (!f.called && now() < f.deadline) {
        diagnostic = ohc_receipt_receive_with_owner(service, gate, gate,
            mode == DENY ? NULL : grant, &f);
        if (!f.called) pause_poll();
    }
    if (!f.called || diagnostic != (mode == RECEIPT)) fprintf(stderr,"Mach fixture mode=%d expected-peer=%d accepted=%d diagnostic=%d\n", mode, (int)f.peer, f.called, diagnostic);
    assert(f.called && diagnostic == (mode == RECEIPT));
    assert(write(ready[1], "R", 1) == 1);
    char byte;
    assert(read(finish[0], &byte, 1) == 1);
    for (unsigned i = 0; i < 2; ++i) {
        if (f.ends[i] < 0) continue;
        assert(fcntl(f.ends[i], F_SETFL, O_NONBLOCK) == 0);
        /* Port/fileglob destruction may finish asynchronously in the kernel. */
        uint64_t cutoff = now() + UINT64_C(1000000000);
        ssize_t n;
        do {
            n = read(f.ends[i], &byte, 1);
            if (n < 0 && (errno == EAGAIN || errno == EWOULDBLOCK)) pause_poll();
            else break;
        } while (now() < cutoff);
        assert(n == 0);
        close(f.ends[i]);
    }
    assert(write(ready[1], "Q", 1) == 1);
    close(ready[1]); close(finish[0]);
    int status;
    assert(waitpid(pid, &status, 0) == pid && WIFEXITED(status) && WEXITSTATUS(status) == 0);
}
int main(void) {
    alarm(30);
    mach_port_t service = MACH_PORT_NULL;
    assert(!mach_port_allocate(mach_task_self(), MACH_PORT_RIGHT_RECEIVE, &service));
    assert(!mach_port_insert_right(mach_task_self(), service, service, MACH_MSG_TYPE_MAKE_SEND));
    assert(!mach_ports_register(mach_task_self(), &service, 1));
    for (enum mode mode = GRANT; mode <= RECEIPT; ++mode) run(service, mode);
    assert(!mach_ports_register(mach_task_self(), NULL, 0));
    assert(!mach_port_deallocate(mach_task_self(), service));
    assert(!mach_port_mod_refs(mach_task_self(), service, MACH_PORT_RIGHT_RECEIVE, -1));
    return 0;
}
