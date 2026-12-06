#if defined(__linux__) && !defined(_POSIX_C_SOURCE)
#define _POSIX_C_SOURCE 200809L
#endif
#include "OwnerSessionGrant.h"
#include <assert.h>
#include <poll.h>
#include <stdio.h>
#include <string.h>
#include <sys/socket.h>
#include <time.h>
#include <unistd.h>

/* These two sealed inputs and the collector are strictly fixture-only. Run
 * the real adapter, role custody, grant and (on Darwin) Mach transport. No
 * effect, installation, bootstrap registration, or production policy override. */
struct ohc_native_authority { ohc_start_role_pin pin; };
static audit_token_t sender;
static bool identity_live = true;
static const ohc_receipt_identity policy = {.hash = {42}, .configured = true};
bool ohc_identity_check(const audit_token_t *token, void *context) {
    const ohc_receipt_identity *identity = context;
    return identity_live && identity->configured && identity->hash[0] == 42 &&
        !memcmp(token->val, sender.val, sizeof(sender.val));
}
bool ohc_native_authority_binding(ohc_native_authority *a, ohc_native_binding *b) {
    *b = a->pin.binding;
    return true;
}
bool ohc_native_authority_recovery(ohc_native_authority *a, int *dir, uint8_t guard[16]) {
    *dir = 0; /* Inert: role custody compares this identifier, never uses it. */
    memcpy(guard, a->pin.guard, 16);
    return true;
}
bool ohc_native_authority_sample(ohc_native_authority *a, uint64_t query, ohc_native_sample *out) {
    (void)a; (void)query; (void)out;
    return false; /* The test must obtain evidence through the real adapter. */
}
bool ohc_native_fixed_apply(ohc_native_authority *a, ohc_native_effect e) {
    (void)a; (void)e;
    assert(!"fixture must not perform effects");
    return false;
}
ohc_native_child ohc_native_fixed_original_state(ohc_native_authority *a) {
    (void)a;
    return a ? OHC_N_CHILD_RUNNING : OHC_N_CHILD_UNKNOWN;
}

typedef struct { ohc_start_role_pin pin; int64_t offset; bool live; } collector;
typedef struct {
    ohc_native_authority authority;
    ohc_start_role_issuer *issuer;
    ohc_start_owner_roles owner;
    int guard_lease;
    uint64_t deadline;
    collector source;
    ohc_recovery_observer observer;
    ohc_owner_grant_context grant;
} transaction;

static int64_t observe_clock(void *context) {
    return ohc_lease_now() + ((collector *)context)->offset;
}
static bool matches(void *context, const ohc_native_binding *b, const uint8_t guard[16]) {
    collector *c = context;
    return c->live && !memcmp(c->pin.guard, guard, 16) && ohc_native_bindings_equal(&c->pin.binding, b);
}
static bool collect(void *context, uint64_t query, ohc_observer_phase phase, int64_t limit,
    ohc_observer_reply *out) {
    collector *c = context;
    int64_t t = observe_clock(c);
    if (phase != OHC_OBSERVE_PREARM || t >= limit) return false;
    *out = (ohc_observer_reply){.sampled_at = t, .sample = {.binding = c->pin.binding, .query = query,
        .original = OHC_N_NOT_STARTED, .fence = OHC_N_FENCE_PREARM, .apple_jobs = OHC_N_PRESENT,
        .apple_processes = OHC_N_PRESENT, .apple_btserver_le_job = OHC_N_PRESENT,
        .stack_job = OHC_N_PRESENT, .stack_process = OHC_N_PRESENT, .recovery_helpers = OHC_N_ABSENT,
        .off = OHC_N_OFF_OBSERVED}};
    memcpy(out->sample.guard_incarnation, c->pin.guard, 16);
    return true;
}
static void begin_for(transaction *t, int64_t lifetime_ms) {
    int64_t deadline = ohc_lease_now() + lifetime_ms;
    t->deadline = (uint64_t)deadline * 1000000 + 1234;
    t->authority.pin = (ohc_start_role_pin){.attempt = 57, .guard = {9}, .binding = {
        .launch = {.instance = {1}, .caller_token = {2}, .guard_token = {3}, .generation = 4,
            .policy_epoch = 5, .connection = 6, .deadline = deadline},
        .video = {.instance = {1}, .peer = {7}, .profile = {8}, .generation = 4, .deadline = deadline}}};
    int fd[2];
    assert(!socketpair(AF_UNIX, SOCK_STREAM, 0, fd));
    t->guard_lease = fd[1];
    ohc_lease_channel lease = {.fd = fd[0], .generation = 4, .deadline = deadline};
    t->issuer = ohc_start_role_issuer_create(&t->authority, &t->authority.pin, &lease);
    assert(t->issuer && lease.fd == -1);
    t->owner = ohc_start_role_take_owner(t->issuer, &t->authority, &t->authority.pin);
    assert(t->owner.control >= 0 && t->owner.media >= 0 && t->owner.lease >= 0);
    t->source = (collector){.pin = t->authority.pin, .live = true};
}
static void begin(transaction *t) { begin_for(t, 5000); }
static void observe(transaction *t, bool baseline) {
    ohc_recovery_source provider = {.context = &t->source, .matches = matches, .collect = collect};
    assert(ohc_recovery_observer_init(&t->observer, &provider, &t->source.pin.binding,
        t->source.pin.guard, observe_clock, &t->source));
    if (baseline) {
        ohc_native_sample sample;
        assert(ohc_recovery_observer_sample(&t->observer, 1, OHC_OBSERVE_PREARM, &sample));
    }
}
static void seal(transaction *t) {
    assert(ohc_owner_grant_init(&t->grant, &t->authority, t->issuer, &t->authority.pin,
        &t->observer, &policy, &sender, t->deadline));
}
static void end(transaction *t) {
    ohc_owner_grant_cancel(&t->grant);
    if (t->issuer) ohc_start_role_issuer_destroy(t->issuer);
    close(t->owner.control); close(t->owner.media); close(t->owner.lease); close(t->guard_lease);
}
static bool take(transaction *t, const audit_token_t *s, uint64_t a, uint64_t d, ohc_owner_session *out) {
    ohc_owner_grant callback = ohc_owner_grant_foreground;
    return callback(s, a, d, out, &t->grant);
}
static void deny(transaction *t, const audit_token_t *s, uint64_t a, uint64_t d) {
    ohc_owner_session out = OHC_OWNER_SESSION_EMPTY;
    assert(!take(t, s, a, d, &out));
    assert(out.control == -1 && out.media == -1);
}
static char receive_byte(int fd) {
    struct pollfd p = {.fd = fd, .events = POLLIN};
    assert(poll(&p, 1, 1000) == 1);
    char byte;
    assert(read(fd, &byte, 1) == 1);
    return byte;
}
static void data_flow(transaction *t, int control, int media) {
    assert(write(t->owner.control, "C", 1) == 1 && write(t->owner.media, "M", 1) == 1);
    assert(receive_byte(control) == 'C' && receive_byte(media) == 'M');
    assert(write(control, "c", 1) == 1 && write(media, "m", 1) == 1);
    assert(receive_byte(t->owner.control) == 'c' && receive_byte(t->owner.media) == 'm');
}
static void assert_eof(int fd) {
    char c;
    struct pollfd p = {.fd = fd, .events = POLLIN};
    assert(poll(&p, 1, 1000) == 1 && read(fd, &c, 1) == 0);
}
static void blocked_requests(void) {
    transaction t = {0};
    begin(&t); observe(&t, false);
    ohc_start_role_pin wrong = t.authority.pin;
    wrong.attempt++;
    assert(!ohc_owner_grant_init(&t.grant, &t.authority, t.issuer, &wrong,
        &t.observer, &policy, &sender, t.deadline));
    assert(!ohc_owner_grant_init(&t.grant, &t.authority, t.issuer, &t.authority.pin,
        &t.observer, &policy, &sender, t.deadline + 1000000));
    seal(&t);
    const uint64_t a = t.authority.pin.attempt;
    deny(&t, &sender, a, t.deadline); /* No baseline. */
    ohc_native_sample s;
    assert(ohc_recovery_observer_sample(&t.observer, 1, OHC_OBSERVE_PREARM, &s));
    audit_token_t wrong_sender = sender;
    wrong_sender.val[7] ^= 2; /* Exact same PID, different PID incarnation. */
    deny(&t, &wrong_sender, a, t.deadline);
    wrong_sender = sender;
    wrong_sender.val[5] ^= 2;
    deny(&t, &wrong_sender, a, t.deadline);
    wrong_sender = sender;
    wrong_sender.val[0] ^= 2;
    deny(&t, &wrong_sender, a, t.deadline); /* All token words are pinned. */
    identity_live = false;
    deny(&t, &sender, a, t.deadline);
    identity_live = true;
    deny(&t, &sender, a+1, t.deadline);
    deny(&t, &sender, a, t.deadline+1); /* Same native ms; not same original ns. */
    deny(&t, &sender, a, t.deadline-1);
    t.source.live = false;
    deny(&t, &sender, a, t.deadline);
    t.source.live = true;
    ohc_owner_session out = OHC_OWNER_SESSION_EMPTY;
    assert(take(&t, &sender, a, t.deadline, &out) && !memcmp(out.guard, t.authority.pin.guard, 16));
    assert(!memcmp(&out.video,&t.authority.pin.binding.video,sizeof(out.video)));
    data_flow(&t, out.control, out.media);
    deny(&t, &sender, a, t.deadline);
    close(out.control); close(out.media);
    assert_eof(t.owner.control); assert_eof(t.owner.media);
    end(&t);
}
static void blocked_observer(unsigned mode) {
    transaction t = {0};
    begin(&t);
    if (mode == 0) t.source.offset = -2 * OHC_OBSERVER_WINDOW_MS;
    if (mode == 1) ++t.source.pin.guard[0];
    if (mode == 2) ++t.source.pin.binding.video.profile[0];
    observe(&t, true); seal(&t);
    deny(&t, &sender, t.authority.pin.attempt, t.deadline);
    /* Stale, wrong Guard and wrong native binding must NOT call the take. */
    ohc_start_foreground_roles untouched = ohc_start_role_take_foreground(t.issuer, &t.authority, &t.authority.pin);
    assert(untouched.control >= 0 && untouched.media >= 0);
    data_flow(&t, untouched.control, untouched.media);
    close(untouched.control); close(untouched.media);
    end(&t);
}
static void expired(void) {
    transaction t = {0};
    begin_for(&t, 500); observe(&t, true); seal(&t);
    const struct timespec delay = {.tv_nsec = 510000000};
    assert(!nanosleep(&delay, NULL));
    deny(&t, &sender, t.authority.pin.attempt, t.deadline);
    assert(!t.grant.spent);
    assert(!ohc_start_role_issuer_refresh(t.issuer));
    assert_eof(t.owner.control); assert_eof(t.owner.media);
    end(&t);
}
static void cancellation(bool provider_drops_reference) {
    transaction t = {0};
    begin(&t); observe(&t, true); seal(&t);
    if (provider_drops_reference) {
        ohc_start_role_issuer_destroy(t.issuer);
        t.issuer = NULL;
    } else {
        ohc_owner_grant_cancel(&t.grant);
    }
    deny(&t, &sender, t.authority.pin.attempt, t.deadline);
    assert_eof(t.owner.control); assert_eof(t.owner.media);
    end(&t);
}

#ifdef __APPLE__
static mach_port_t receive_port(void) {
    mach_port_t p;
    assert(!mach_port_allocate(mach_task_self(), MACH_PORT_RIGHT_RECEIVE, &p));
    return p;
}
static void destroy_receive(mach_port_t p) {
    assert(!mach_port_mod_refs(mach_task_self(), p, MACH_PORT_RIGHT_RECEIVE, -1));
}
static void make_send(mach_port_t p) {
    assert(!mach_port_insert_right(mach_task_self(), p, p, MACH_MSG_TYPE_MAKE_SEND));
}
/* Independently capture the exact kernel audit token before building a
 * transaction; the Start request cannot seed the trusted pin. */
static void capture_sender(void) {
    mach_port_t p = receive_port();
    make_send(p);
    struct {
        mach_msg_header_t header;
        mach_msg_audit_trailer_t audit;
    } msg = {.header = {.msgh_bits = MACH_MSGH_BITS(MACH_MSG_TYPE_COPY_SEND, 0),
        .msgh_size = sizeof(mach_msg_header_t), .msgh_remote_port = p, .msgh_id = 1}};
    assert(!mach_msg(&msg.header, MACH_SEND_MSG, msg.header.msgh_size, 0, MACH_PORT_NULL, 0, MACH_PORT_NULL));
    assert(!mach_msg(&msg.header, MACH_RCV_MSG | MACH_RCV_TIMEOUT |
        MACH_RCV_TRAILER_TYPE(MACH_MSG_TRAILER_FORMAT_0) | MACH_RCV_TRAILER_ELEMENTS(MACH_RCV_TRAILER_AUDIT),
        0, sizeof(msg), p, 1000, MACH_PORT_NULL));
    assert(msg.audit.msgh_trailer_size >= sizeof(msg.audit));
    sender = msg.audit.msgh_audit;
    assert(sender.val[5] == (uint32_t)getpid() && sender.val[7]);
    assert(!mach_port_deallocate(mach_task_self(), p));
    destroy_receive(p);
}
static bool verify_issuer(const audit_token_t *token, void *context) {
    (void)context;
    return !memcmp(token->val, sender.val, sizeof(sender.val));
}
static bool verify_guard(const audit_token_t *token, uint64_t a, uint64_t d, const uint8_t guard[16],
    const ohc_video_binding *video, void *ctx) {
    transaction *t = ctx;
    return verify_issuer(token, ctx) && a == t->authority.pin.attempt && d == t->deadline &&
        !memcmp(guard, t->authority.pin.guard, 16) &&
        !memcmp(video, &t->authority.pin.binding.video, sizeof(*video));
}
static void mach_round_trip(bool cancel_queued, bool reject_observer) {
    transaction t = {0};
    begin(&t); observe(&t, true); seal(&t);
    mach_port_t service = receive_port();
    make_send(service);
    ohc_owner_attempt client = {0};
    assert(ohc_owner_begin(&client, service, t.authority.pin.attempt, t.deadline, true, verify_issuer, verify_guard, &t));
    if (reject_observer) t.source.live = false;
    ohc_owner_grant_receive(service, &t.grant);
    assert(t.grant.spent != reject_observer);
    if (reject_observer) {
        ohc_owner_session ignored = OHC_OWNER_SESSION_EMPTY;
        assert(ohc_owner_poll(&client, t.authority.pin.attempt, true, &ignored) == OHC_OWNER_DENIED);
        ohc_start_foreground_roles untouched = ohc_start_role_take_foreground(t.issuer,
            &t.authority, &t.authority.pin);
        assert(untouched.control >= 0 && untouched.media >= 0);
        data_flow(&t, untouched.control, untouched.media);
        close(untouched.control); close(untouched.media);
    } else if (cancel_queued) {
        ohc_owner_cancel(&client); /* Queued fileports must not retain either role. */
    } else {
        ohc_owner_session out = OHC_OWNER_SESSION_EMPTY;
        assert(ohc_owner_poll(&client, t.authority.pin.attempt, true, &out) == OHC_OWNER_GRANTED);
        data_flow(&t, out.control, out.media);
        ohc_owner_session_close(&out);
        assert(ohc_owner_begin(&client, service, t.authority.pin.attempt, t.deadline, true,
            verify_issuer, verify_guard, &t));
        ohc_owner_grant_receive(service, &t.grant);
        assert(ohc_owner_poll(&client, t.authority.pin.attempt, true, &out) != OHC_OWNER_GRANTED);
        ohc_owner_cancel(&client);
    }
    assert_eof(t.owner.control); assert_eof(t.owner.media);
    assert(!mach_port_deallocate(mach_task_self(), service));
    destroy_receive(service);
    end(&t);
}

typedef struct { transaction *state; mach_port_t receiver; } break_send;
static bool destroy_after_take(const audit_token_t *audit, uint64_t a, uint64_t d,
    ohc_owner_session *out, void *context) {
    break_send *f = context;
    assert(take(f->state, audit, a, d, out));
    /* Kill the receive right strictly between role take and the real send. */
    destroy_receive(f->receiver);
    return true;
}
static void mach_receiver_disappears(void) {
    transaction t = {0};
    begin(&t); observe(&t, true); seal(&t);
    break_send f = {.state = &t, .receiver = receive_port()};
    mach_port_t reply;
    mach_msg_type_name_t right;
    assert(!mach_port_extract_right(mach_task_self(), f.receiver, MACH_MSG_TYPE_MAKE_SEND_ONCE, &reply, &right));
    assert(right == MACH_MSG_TYPE_PORT_SEND_ONCE);
    /* Darwin can report send success when it discards a message to a dead
     * send-once destination. The invariant is no retained fileports and no
     * second take, independent of the kernel return code. */
    (void)ohc_owner_reply(reply, t.authority.pin.attempt, t.deadline, &sender, destroy_after_take, &f);
    assert(t.grant.spent);
    assert_eof(t.owner.control); assert_eof(t.owner.media);
    deny(&t, &sender, t.authority.pin.attempt, t.deadline);
    end(&t);
}
#endif

static void guard_handoff_round_trip(bool guard_closed) {
    transaction t = {0};
    begin(&t);
    ohc_start_role_pin *original=&t.authority.pin;
    ohc_guard_foreground_pin pin={.deadline_ns=t.deadline,.guard={
        .version=OHC_GUARD_PROVISION_VERSION,.size=sizeof(pin.guard),.attempt=original->attempt,
        .binding=original->binding}};
    memcpy(pin.guard.guard_incarnation,original->guard,16);
    int fd[2];
    assert(!socketpair(AF_UNIX,SOCK_STREAM,0,fd));
    assert(ohc_guard_foreground_prepare(fd[0]) && ohc_guard_foreground_prepare(fd[1]));
    ohc_guard_foreground_receiver receiver={.fd=fd[1],.pin=pin};
    assert(ohc_guard_foreground_poll(&receiver)==OHC_GUARD_FOREGROUND_PENDING && !receiver.attempted);
    assert(!ohc_owner_grant_init_guard_handoff(&t.grant,&t.authority,t.issuer,original,
        &receiver,&policy,&sender,t.deadline));
    ohc_native_candidate active={.authority=&t.authority,.binding=original->binding,.state=OHC_N_ACTIVE,.query=2};
    memcpy(active.guard_incarnation,original->guard,16);
    ohc_native_sample sample={.binding=active.binding,.query=active.query,
        .fence=OHC_N_FENCE_ARMED,.original=OHC_N_CHILD_RUNNING};
    memcpy(sample.guard_incarnation,original->guard,16);
    ohc_recovery_journal journal={.writable=true,.last={.sequence=2,.binding=active.binding,
        .state=OHC_N_ACTIVE,.child=OHC_R_RUNNING}};
    memcpy(journal.last.guard_incarnation,original->guard,16);
    assert(ohc_guard_foreground_publish(fd[0],&pin,&active,&journal,&sample));
    assert(ohc_guard_foreground_poll(&receiver)==OHC_GUARD_FOREGROUND_ACCEPTED);
    ohc_start_role_pin wrong=*original;
    ++wrong.attempt;
    assert(!ohc_owner_grant_init_guard_handoff(&t.grant,&t.authority,t.issuer,&wrong,
        &receiver,&policy,&sender,t.deadline));
    assert(ohc_owner_grant_init_guard_handoff(&t.grant,&t.authority,t.issuer,original,
        &receiver,&policy,&sender,t.deadline));
    if(guard_closed)assert(!close(fd[0]));
    ohc_owner_session out=OHC_OWNER_SESSION_EMPTY;
#ifdef __APPLE__
    mach_port_t service=receive_port();make_send(service);
    ohc_owner_attempt client={0};
    assert(ohc_owner_begin(&client,service,original->attempt,t.deadline,true,verify_issuer,verify_guard,&t));
    ohc_owner_grant_receive(service,&t.grant);
    assert(ohc_owner_poll(&client,original->attempt,true,&out)==(guard_closed?OHC_OWNER_DENIED:OHC_OWNER_GRANTED));
    assert(!mach_port_deallocate(mach_task_self(),service));destroy_receive(service);
#else
    assert(take(&t,&sender,original->attempt,t.deadline,&out)==!guard_closed);
#endif
    assert(t.grant.spent==!guard_closed);
    if(!guard_closed) {
        data_flow(&t,out.control,out.media);
        close(out.control);close(out.media);
        assert(!close(fd[0]));
    }
    ohc_owner_grant_cancel(&t.grant);
    assert_eof(t.owner.control);assert_eof(t.owner.media);
    assert(!close(fd[1]));
    end(&t);
}

int main(void) {
#ifdef __APPLE__
    capture_sender();
#else
    sender.val[5] = (uint32_t)getpid();
    sender.val[7] = 42;
#endif
    guard_handoff_round_trip(false);
    guard_handoff_round_trip(true);
    puts("OWNER_GRANT_GUARD_HANDOFF_OK=2;NO_RADIO");
    blocked_requests();
    for (unsigned mode = 0; mode < 3; ++mode) blocked_observer(mode);
    expired();
    cancellation(false);
    cancellation(true);
#ifdef __APPLE__
    mach_round_trip(false, false);
    mach_round_trip(false, true);
    mach_round_trip(true, false);
    mach_receiver_disappears();
    puts("Owner grant: callback, role custody, observer and Darwin Mach reply passed");
#else
    puts("Owner grant: callback, role custody, observer and denials passed (no Mach runtime)");
#endif
    return 0;
}
