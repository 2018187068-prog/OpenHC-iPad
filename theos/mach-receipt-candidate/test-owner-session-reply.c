#include "OwnerSessionReply.h"
#include "Rendezvous.h"
#include <assert.h>
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <poll.h>
#include <signal.h>
#include <spawn.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

/* Inert fixture only: a freshly spawned client and its original unreaped parent pin
 * one another by full kernel audit token. The two role endpoints are created
 * after spawn, so the client can acquire them only through the Mach reply. */
extern char **environ;
enum { PROBE_ID = 0x4f484300 };
enum mode { GRANT, DENY, WRONG_ISSUER, WRONG_GUARD, CANCEL, EXPIRE, WRONG_ATTEMPT,
    WRONG_REPLY_ATTEMPT, WRONG_REPLY_DEADLINE, BACKGROUND, RECEIPT, RECEIPT_AS_OWNER,
    WRONG_SENDER, WRONG_VIDEO_PIN, MALFORMED };
static const char *const names[] = {"grant/replay", "deny", "wrong issuer", "wrong guard",
    "cancel", "expire", "wrong attempt", "wrong reply attempt", "wrong reply deadline",
    "background", "receipt", "receipt as owner", "wrong sender", "wrong video pin", "malformed request"};
_Static_assert(sizeof(names) / sizeof(names[0]) == MALFORMED + 1, "missing fixture mode name");
static bool diagnostic_mode(enum mode mode) { return mode == RECEIPT || mode == RECEIPT_AS_OWNER; }
static const uint8_t guard[16] = {1, 0x87}, other_guard[16] = {1, 0x78};
static const uint64_t attempt = UINT64_C(0x44332211);
typedef struct {
    enum mode mode;
    pid_t peer;
    audit_token_t expected, observed;
    unsigned diagnostic_calls, owner_calls, peer_calls, admission_calls;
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
static audit_token_t self_token(void) {
    audit_token_t token = {0};
    mach_msg_type_number_t count = TASK_AUDIT_TOKEN_COUNT;
    assert(task_info(mach_task_self(), TASK_AUDIT_TOKEN, (task_info_t)&token, &count) == KERN_SUCCESS);
    assert(count == TASK_AUDIT_TOKEN_COUNT && token.val[5] == (uint32_t)getpid() && token.val[7]);
    return token;
}
static void read_step(int fd, void *out, size_t size, const fixture *f, const char *step) {
    struct pollfd p = {.fd = fd, .events = POLLIN};
    int result = poll(&p, 1, 6000);
    ssize_t bytes = result > 0 ? read(fd, out, size) : -1;
    if (bytes != (ssize_t)size) {
        fprintf(stderr, "Mach fixture mode=%s pid=%d peer=%d step=%s poll=%d events=%#x bytes=%zd errno=%d\n",
            names[f->mode], (int)getpid(), (int)f->peer, step, result, (unsigned)p.revents, bytes, errno);
        _exit(1);
    }
}
static unsigned queued(mach_port_t port, const fixture *f) {
    mach_port_status_t status = {0};
    mach_msg_type_number_t count = MACH_PORT_RECEIVE_STATUS_COUNT;
    kern_return_t kr = mach_port_get_attributes(mach_task_self(), port,
        MACH_PORT_RECEIVE_STATUS, (mach_port_info_t)&status, &count);
    fprintf(stderr, "Mach fixture mode=%s pid=%d port=%u receive-status=%#x queued=%u\n",
        names[f->mode], (int)getpid(), port, (unsigned)kr, status.mps_msgcount);
    assert(kr == KERN_SUCCESS && count == MACH_PORT_RECEIVE_STATUS_COUNT);
    return status.mps_msgcount;
}
static bool pinned_peer(const audit_token_t *token, const fixture *f) {
    return token->val[5] == (uint32_t)f->peer && token->val[1] == (uint32_t)geteuid() &&
        !memcmp(token->val, f->expected.val, sizeof(token->val));
}
static bool audit_peer(const audit_token_t *token, void *ctx) {
    fixture *f = ctx;
    ++f->peer_calls;
    return pinned_peer(token, f);
}
static ohc_video_binding video_pin(uint64_t deadline) {
    return (ohc_video_binding){.instance={0x12},.peer={0x34},.profile={0x56},
        .generation=21,.deadline=(int64_t)(deadline/UINT64_C(1000000))};
}
static bool admits(const audit_token_t *token, uint64_t a, uint64_t d,
    const uint8_t incarnation[16], const ohc_video_binding *video, void *ctx) {
    fixture *f = ctx;
    const uint8_t *pin = f->mode == WRONG_GUARD ? other_guard : guard;
    ++f->admission_calls;
    ohc_video_binding expected=video_pin(f->deadline);
    if(f->mode==WRONG_VIDEO_PIN)expected.profile[0]^=1;
    return pinned_peer(token, f) && a == attempt && d == f->deadline &&
        !memcmp(pin, incarnation, sizeof(guard)) && !memcmp(video,&expected,sizeof(expected));
}
static bool gate(const audit_token_t *token, mach_port_t reply, uint64_t a, uint64_t d, void *ctx) {
    fixture *f = ctx;
    f->observed = *token;
    mach_port_type_t type = 0;
    bool ok = !f->called && pinned_peer(token, f) && a == attempt && d == f->deadline &&
        !mach_port_type(mach_task_self(), reply, &type) && (type & MACH_PORT_TYPE_SEND_ONCE);
    fprintf(stderr, "Mach gate mode=%s accepted=%d expected-pid=%d observed-pid=%u token-match=%d attempt-match=%d deadline-match=%d right=%#x\n",
        names[f->mode], ok, (int)f->peer, token->val[5], pinned_peer(token, f), a == attempt, d == f->deadline, type);
    if (ok && (diagnostic_mode(f->mode) || f->mode == DENY)) f->called = true;
    return ok;
}
static bool diagnostic_gate(const audit_token_t *token, mach_port_t reply, uint64_t a, uint64_t d, void *ctx) {
    fixture *f = ctx;
    ++f->diagnostic_calls;
    return gate(token, reply, a, d, ctx);
}
static bool owner_gate(const audit_token_t *token, mach_port_t reply, uint64_t a, uint64_t d, void *ctx) {
    fixture *f = ctx;
    ++f->owner_calls;
    return gate(token, reply, a, d, ctx);
}
static bool grant(const audit_token_t *token, uint64_t a, uint64_t d, ohc_owner_session *out, void *ctx) {
    fixture *f = ctx;
    assert(!f->called && pinned_peer(token, f) && a == attempt && d == f->deadline);
    f->called = true;
    memcpy(out->guard, guard, sizeof(guard));
    out->video=video_pin(d);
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
static mach_port_t malformed_request(mach_port_t service) {
    mach_port_t reply = MACH_PORT_NULL;
    assert(!mach_port_allocate(mach_task_self(), MACH_PORT_RIGHT_RECEIVE, &reply));
    mach_msg_header_t short_frame = {
        .msgh_bits = MACH_MSGH_BITS(MACH_MSG_TYPE_COPY_SEND, MACH_MSG_TYPE_MAKE_SEND_ONCE),
        .msgh_size = sizeof(short_frame), .msgh_remote_port = service, .msgh_local_port = reply,
        .msgh_id = OHC_OWNER_REQUEST_ID,
    };
    assert(!mach_msg(&short_frame, MACH_SEND_MSG | MACH_SEND_TIMEOUT, sizeof(short_frame),
        0, MACH_PORT_NULL, 0, MACH_PORT_NULL));
    return reply;
}
static void send_probe(mach_port_t service) {
    mach_msg_header_t probe = {
        .msgh_bits = MACH_MSGH_BITS(MACH_MSG_TYPE_COPY_SEND, 0),
        .msgh_size = sizeof(probe), .msgh_remote_port = service, .msgh_id = PROBE_ID,
    };
    mach_msg_return_t kr = mach_msg(&probe, MACH_SEND_MSG | MACH_SEND_TIMEOUT,
        sizeof(probe), 0, MACH_PORT_NULL, 0, MACH_PORT_NULL);
    fprintf(stderr, "Mach bootstrap probe send child=%d service=%u result=%#x\n",
        (int)getpid(), service, (unsigned)kr);
    assert(kr == MACH_MSG_SUCCESS);
}
static void receive_probe(mach_port_t service, pid_t pid, const audit_token_t *expected) {
    struct {
        mach_msg_header_t header;
        mach_msg_audit_trailer_t audit;
    } probe = {0};
    mach_msg_return_t kr = mach_msg(&probe.header, MACH_RCV_MSG | MACH_RCV_TIMEOUT |
        MACH_RCV_TRAILER_TYPE(MACH_MSG_TRAILER_FORMAT_0) | MACH_RCV_TRAILER_ELEMENTS(MACH_RCV_TRAILER_AUDIT),
        0, sizeof(probe), service, 1000, MACH_PORT_NULL);
    bool matched = !memcmp(probe.audit.msgh_audit.val, expected->val, sizeof(expected->val));
    fprintf(stderr, "Mach bootstrap probe receive service=%u result=%#x id=%#x bits=%#x size=%u local=%u audit=%u/%u expected-pid=%d observed-pid=%u token-match=%d\n",
        service, (unsigned)kr, (unsigned)probe.header.msgh_id, probe.header.msgh_bits,
        probe.header.msgh_size, probe.header.msgh_local_port, probe.audit.msgh_trailer_type,
        probe.audit.msgh_trailer_size, (int)pid, probe.audit.msgh_audit.val[5], matched);
    assert(kr == MACH_MSG_SUCCESS && probe.header.msgh_id == PROBE_ID);
    assert(probe.header.msgh_size == sizeof(probe.header) &&
        probe.header.msgh_bits == MACH_MSGH_BITS(0, MACH_MSG_TYPE_PORT_SEND));
    assert(probe.header.msgh_local_port == service && !probe.header.msgh_remote_port && !probe.header.msgh_voucher_port);
    assert(probe.audit.msgh_trailer_type == MACH_MSG_TRAILER_FORMAT_0 &&
        probe.audit.msgh_trailer_size == sizeof(probe.audit) && matched);
}
static _Noreturn void child(fixture *f, const char *name, int ready, int finish) {
    mach_port_t service = MACH_PORT_NULL;
    kern_return_t kr = bootstrap_look_up(bootstrap_port, name, &service);
    fprintf(stderr, "Mach bootstrap lookup mode=%s child=%d service=%u result=%#x name=%s\n",
        names[f->mode], (int)getpid(), service, (unsigned)kr, name);
    assert(kr == KERN_SUCCESS && ohc_rendezvous_has_right(service, MACH_PORT_TYPE_SEND));
    f->peer = f->mode == WRONG_ISSUER ? getpid() : getppid();
    read_step(ready, &f->expected, sizeof(f->expected), f, "await parent audit token");
    assert(f->expected.val[5] == (uint32_t)getppid());
    audit_token_t token = self_token();
    send_probe(service);
    assert(write(finish, &token, sizeof(token)) == sizeof(token));
    read_step(ready, &f->deadline, sizeof(f->deadline), f, "await verified Mach bootstrap");
    ohc_owner_attempt state = {0};
    mach_port_t malformed_reply = MACH_PORT_NULL;
    if (f->mode == MALFORMED) malformed_reply = malformed_request(service);
    else if (diagnostic_mode(f->mode)) {
        assert(ohc_receipt_begin(&state.request, service, attempt, f->deadline, true, audit_peer, f));
        if (f->mode == RECEIPT_AS_OWNER) state.admits = admits;
    } else assert(ohc_owner_begin(&state, service, attempt, f->deadline, true, audit_peer, admits, f));
    /* Let the parent inspect the queue after the send returns. */
    assert(write(finish, "S", 1) == 1);
    ohc_owner_session out = OHC_OWNER_SESSION_EMPTY;
    char signal_byte;
    read_step(ready, &signal_byte, 1, f, "await server response");
    assert(signal_byte == 'R');
    if (f->mode != MALFORMED && f->mode != WRONG_SENDER)
        assert(queued(state.request.reply_receive, f) == 1);
    if (f->mode == MALFORMED) {
        assert(!mach_port_mod_refs(mach_task_self(), malformed_reply, MACH_PORT_RIGHT_RECEIVE, -1));
        goto finished;
    }
    if (f->mode == RECEIPT) {
        assert(ohc_receipt_poll(&state.request, attempt, true) == OHC_RECEIPT_OBSERVED);
        assert(f->peer_calls == 1 && f->admission_calls == 0);
        goto finished;
    }
    if (f->mode == WRONG_SENDER) {
        ohc_owner_result rejected = ohc_owner_poll(&state, attempt, true, &out);
        assert(rejected == OHC_OWNER_REJECTED || rejected == OHC_OWNER_PENDING);
        ohc_owner_cancel(&state);
        goto finished;
    }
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
        const ohc_video_binding expected=video_pin(f->deadline);
        assert(!memcmp(&out.video,&expected,sizeof(expected)));
        assert(out.control >= 0 && out.media >= 0 && out.control != out.media);
        assert(fcntl(out.control, F_GETFD) == FD_CLOEXEC && fcntl(out.media, F_GETFD) == FD_CLOEXEC);
        char byte;
        assert(read(out.control, &byte, 1) == 1 && byte == 'A');
        assert(read(out.media, &byte, 1) == 1 && byte == 'B');
    } else {
        assert(result == (f->mode == DENY ? OHC_OWNER_DENIED : OHC_OWNER_REJECTED));
        assert(out.control == -1 && out.media == -1);
    }
    bool validated = f->mode == GRANT || f->mode == DENY || f->mode == WRONG_ISSUER || f->mode == WRONG_GUARD ||
        f->mode == WRONG_VIDEO_PIN;
    assert(f->peer_calls == (unsigned)validated);
    assert(f->admission_calls == (unsigned)(f->mode == GRANT || f->mode == WRONG_GUARD || f->mode == WRONG_VIDEO_PIN));
    ohc_owner_session_close(&out);
    assert(ohc_owner_poll(&state, attempt, true, &out) == OHC_OWNER_REJECTED);
    assert(!state.request.reply_receive && !state.admits);
    if (f->mode == GRANT) {
        assert(ohc_owner_begin(&state, service, attempt, f->deadline, true, audit_peer, admits, f));
        assert(write(finish, "P", 1) == 1);
        read_step(ready, &signal_byte, 1, f, "await replay rejection");
        assert(signal_byte == 'P');
        ohc_owner_result replay = ohc_owner_poll(&state, attempt, true, &out);
        assert(replay == OHC_OWNER_REJECTED || replay == OHC_OWNER_PENDING);
        assert(out.control == -1 && out.media == -1);
        ohc_owner_cancel(&state);
    }
finished:
    assert(!state.request.reply_receive && !state.admits);
    assert(write(finish, "X", 1) == 1);
    /* Prove rights are gone before process exit could clean them up. */
    read_step(ready, &signal_byte, 1, f, "await role EOF check");
    assert(signal_byte == 'Q');
    assert(!mach_port_deallocate(mach_task_self(), service));
    _exit(0);
}
static void run(char *executable, char *name, mach_port_t service, enum mode mode) {
    int ready[2], finish[2];
    assert(!pipe(ready) && !pipe(finish));
    fixture f = {.mode = mode, .expected = self_token(), .ends = {-1, -1}};
    char mode_arg[16], ready_arg[16], finish_arg[16];
    snprintf(mode_arg, sizeof(mode_arg), "%d", mode);
    snprintf(ready_arg, sizeof(ready_arg), "%d", ready[0]);
    snprintf(finish_arg, sizeof(finish_arg), "%d", finish[1]);
    char *const args[] = {executable, "--child", name, mode_arg, ready_arg, finish_arg, NULL};
    posix_spawn_file_actions_t actions;
    assert(!posix_spawn_file_actions_init(&actions));
    assert(!posix_spawn_file_actions_addclose(&actions, ready[1]));
    assert(!posix_spawn_file_actions_addclose(&actions, finish[0]));
    pid_t pid;
    int error = posix_spawn(&pid, executable, &actions, NULL, args, environ);
    assert(!posix_spawn_file_actions_destroy(&actions));
    if (error) fprintf(stderr, "Mach fixture spawn failed (%s)\n", strerror(error));
    assert(!error);
    close(ready[0]);
    close(finish[1]);
    f.peer = mode == WRONG_SENDER ? getpid() : pid;
    assert(write(ready[1], &f.expected, sizeof(f.expected)) == sizeof(f.expected));
    audit_token_t child_token;
    read_step(finish[0], &child_token, sizeof(child_token), &f, "await child bootstrap probe");
    assert(child_token.val[5] == (uint32_t)pid && child_token.val[7]);
    /* A successful send and a valid local port name do not establish delivery.
     * Require the probe from this child on the exact service receive right. */
    receive_probe(service, pid, &child_token);
    if (mode != WRONG_SENDER) f.expected = child_token;
    f.deadline = now() + UINT64_C(5000000000);
    assert(write(ready[1], &f.deadline, sizeof(f.deadline)) == sizeof(f.deadline));
    char byte;
    read_step(finish[0], &byte, 1, &f, "await child request send");
    assert(byte == 'S');
    unsigned before = queued(service, &f);
    bool diagnostic = ohc_receipt_receive_with_owner(service, diagnostic_gate, owner_gate,
        mode == DENY ? NULL : grant, &f);
    unsigned after = queued(service, &f);
    if (before != 1 || after != 0 || f.called != (mode != MALFORMED && mode != WRONG_SENDER) ||
        diagnostic != diagnostic_mode(mode)) {
        fprintf(stderr, "Mach fixture mode=%s parent=%d child=%d service=%u queue=%u->%u accepted=%d diagnostic=%d owner-gate=%u diagnostic-gate=%u\n",
            names[mode], (int)getpid(), (int)pid, service, before, after, f.called, diagnostic,
            f.owner_calls, f.diagnostic_calls);
        close(ready[1]);
        close(finish[0]);
        assert(waitpid(pid, NULL, 0) == pid);
        _exit(1);
    }
    assert(f.diagnostic_calls == (unsigned)diagnostic_mode(mode));
    assert(f.owner_calls == (unsigned)(mode != MALFORMED && !diagnostic_mode(mode)));
    if (mode != MALFORMED) assert(!memcmp(f.observed.val, child_token.val, sizeof(child_token.val)));
    assert(write(ready[1], "R", 1) == 1);
    if (mode == GRANT) {
        read_step(finish[0], &byte, 1, &f, "await replay request");
        assert(byte == 'P' && queued(service, &f) == 1);
        assert(!ohc_receipt_receive_with_owner(service, diagnostic_gate, owner_gate, grant, &f));
        assert(queued(service, &f) == 0 && f.owner_calls == 2 && f.diagnostic_calls == 0);
        assert(write(ready[1], "P", 1) == 1);
    }
    read_step(finish[0], &byte, 1, &f, "await client result");
    assert(byte == 'X');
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
    fprintf(stderr, "PASS Mach owner-session %s\n", names[mode]);
}
static long parse_arg(const char *arg, long max) {
    char *end;
    long value = strtol(arg, &end, 10);
    assert(end != arg && !*end && value >= 0 && value <= max);
    return value;
}
int main(int argc, char **argv) {
    setvbuf(stderr, NULL, _IONBF, 0);
    if (argc == 6 && !strcmp(argv[1], "--child")) {
        fixture f = {.mode = (enum mode)parse_arg(argv[3], MALFORMED)};
        child(&f, argv[2], (int)parse_arg(argv[4], INT_MAX), (int)parse_arg(argv[5], INT_MAX));
    }
    assert(argc == 1);
    alarm(40);
    /* Launchd supplies the receive and send rights to their respective tasks.
     * The client receives only the service label as text across exec. */
    char name[96];
    snprintf(name, sizeof(name), "com.gcbond.openhc.fixture.mach-reply.%d.%08x",
        (int)getpid(), arc4random());
    mach_port_t service = MACH_PORT_NULL;
    kern_return_t kr = bootstrap_check_in(bootstrap_port, name, &service);
    fprintf(stderr, "Mach bootstrap check-in parent=%d service=%u result=%#x name=%s\n",
        (int)getpid(), service, (unsigned)kr, name);
    assert(kr == KERN_SUCCESS && ohc_rendezvous_has_right(service, MACH_PORT_TYPE_RECEIVE));
    for (enum mode mode = GRANT; mode <= MALFORMED; ++mode) run(argv[0], name, service, mode);
    assert(!mach_port_mod_refs(mach_task_self(), service, MACH_PORT_RIGHT_RECEIVE, -1));
    return 0;
}
