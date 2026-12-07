#include "OwnerSessionReply.h"
#include <fcntl.h>
#include <stddef.h>
#include <string.h>
#include <sys/socket.h>
#include <time.h>
#include <unistd.h>

/* Some Apple SDKs omit the fileport declarations. Verify availability in
 * the actual target link before enabling this protocol there. */
#if __has_include(<sys/fileport.h>)
#include <sys/fileport.h>
#else
extern int fileport_makeport(int, mach_port_t *);
extern int fileport_makefd(mach_port_t);
#endif

typedef struct {
    mach_msg_header_t header;
    uint64_t attempt, deadline;
} denial;
typedef struct {
    mach_msg_header_t header;
    mach_msg_body_t body;
    mach_msg_port_descriptor_t roles[2];
    uint32_t reserved;
    uint64_t attempt, deadline;
    uint8_t guard[16];
    ohc_video_binding video;
} session;
_Static_assert(sizeof(denial) == 40, "denial frame");
_Static_assert(offsetof(session, roles) == 28 && offsetof(session, attempt) == 56 &&
    offsetof(session, video) == 88 && sizeof(ohc_video_binding) == 96 &&
    sizeof(session) == 184, "versioned session frame");
typedef union {
    mach_msg_header_t header;
    struct { session frame; mach_msg_audit_trailer_t audit; } grant;
    struct { denial frame; mach_msg_audit_trailer_t audit; } deny;
} receive_buffer;
_Static_assert(offsetof(receive_buffer, grant.audit) == sizeof(session) &&
    offsetof(receive_buffer, deny.audit) == sizeof(denial), "audit trailer alignment");

static bool live(uint64_t deadline) {
    struct timespec t;
    if (clock_gettime(CLOCK_MONOTONIC, &t) || t.tv_sec < 0) return false;
    uint64_t seconds = deadline / UINT64_C(1000000000);
    return (uint64_t)t.tv_sec < seconds || ((uint64_t)t.tv_sec == seconds &&
        (uint64_t)t.tv_nsec < deadline % UINT64_C(1000000000));
}
static bool guard_present(const uint8_t guard[16]) {
    static const uint8_t zero[16];
    return memcmp(guard, zero, 16) != 0;
}
static bool nonzero(const uint8_t *bytes, size_t count) {
    uint8_t any=0;
    for(size_t i=0;i<count;i++)any|=bytes[i];
    return any!=0;
}
static bool video_bound(const ohc_video_binding *v,uint64_t deadline) {
    return v->generation && v->generation<=INT64_MAX && v->deadline>0 &&
        (uint64_t)v->deadline==deadline/UINT64_C(1000000) &&
        nonzero(v->instance,sizeof(v->instance)) && nonzero(v->peer,sizeof(v->peer)) &&
        nonzero(v->profile,sizeof(v->profile));
}
static bool connected(int fd) {
    int type = 0; socklen_t n = sizeof(type);
    struct sockaddr_storage peer; socklen_t p = sizeof(peer);
    return fd >= 0 && !getsockopt(fd, SOL_SOCKET, SO_TYPE, &type, &n) &&
        type == SOCK_STREAM && !getpeername(fd, (struct sockaddr *)&peer, &p) &&
        peer.ss_family == AF_UNIX;
}
void ohc_owner_session_close(ohc_owner_session *s) {
    if (!s) return;
    if (s->control >= 0) close(s->control);
    if (s->media >= 0 && s->media != s->control) close(s->media);
    *s = (ohc_owner_session)OHC_OWNER_SESSION_EMPTY;
}

#if !defined(OPENHC_MACH_RENDEZVOUS_RESPONDER)
bool ohc_owner_begin(ohc_owner_attempt *s, mach_port_t service, uint64_t attempt,
    uint64_t deadline, bool foreground, ohc_receipt_peer_policy issuer,
    ohc_owner_admission admits, void *context) {
    if (!s || !admits || !ohc_receipt_begin_typed(&s->request, service, attempt,
        deadline, foreground, issuer, context, OHC_OWNER_REQUEST_ID)) return false;
    s->admits = admits;
    return true;
}
void ohc_owner_cancel(ohc_owner_attempt *s) {
    if (!s) return;
    ohc_receipt_cancel(&s->request);
    s->admits = NULL;
}
static bool audited(const ohc_receipt_attempt *r, const mach_msg_audit_trailer_t *a) {
    return a->msgh_trailer_type == MACH_MSG_TRAILER_FORMAT_0 && a->msgh_trailer_size == sizeof(*a) &&
        r->responder_policy && r->responder_policy(&a->msgh_audit, r->policy_context);
}
ohc_owner_result ohc_owner_poll(ohc_owner_attempt *s, uint64_t attempt,
    bool foreground, ohc_owner_session *out) {
    if (!s || !s->request.reply_receive) return OHC_OWNER_REJECTED;
    ohc_receipt_attempt *r = &s->request;
    if (!out || out->control != -1 || out->media != -1 || !foreground ||
        attempt != r->attempt || !live(r->deadline_ns)) {
        ohc_owner_cancel(s); return OHC_OWNER_REJECTED;
    }
    receive_buffer b = {0};
    mach_msg_return_t kr = mach_msg(&b.header, MACH_RCV_MSG | MACH_RCV_TIMEOUT |
        MACH_RCV_TRAILER_TYPE(MACH_MSG_TRAILER_FORMAT_0) | MACH_RCV_TRAILER_ELEMENTS(MACH_RCV_TRAILER_AUDIT),
        0, sizeof(b), r->reply_receive, 0, MACH_PORT_NULL);
    if (kr == MACH_RCV_TIMED_OUT && live(r->deadline_ns)) return OHC_OWNER_PENDING;
    ohc_owner_session result = OHC_OWNER_SESSION_EMPTY;
    bool ok = false, denied = false;
    if (kr == MACH_MSG_SUCCESS) {
        session *f = &b.grant.frame;
        mach_msg_audit_trailer_t *a = &b.grant.audit;
        bool addressed = b.header.msgh_local_port == r->reply_receive && !b.header.msgh_remote_port &&
            !b.header.msgh_voucher_port;
        mach_msg_bits_t bits = MACH_MSGH_BITS(0, MACH_MSG_TYPE_PORT_SEND_ONCE);
        /* Any reply is terminal. Only the authenticated, request-bound
         * denial and grant types have semantics; receipts never grant. */
        const denial *d = &b.deny.frame;
        if (addressed && b.header.msgh_id == OHC_OWNER_DENIED_ID && b.header.msgh_size == sizeof(*d) &&
            b.header.msgh_bits == bits && d->attempt == attempt && d->deadline == r->deadline_ns &&
            audited(r, &b.deny.audit) && live(r->deadline_ns)) denied = true;
        if (addressed && b.header.msgh_id == OHC_OWNER_SESSION_ID && b.header.msgh_size == sizeof(*f) &&
            b.header.msgh_bits == (bits | MACH_MSGH_BITS_COMPLEX) &&
            f->body.msgh_descriptor_count == 2 && !f->reserved &&
            f->roles[0].type == MACH_MSG_PORT_DESCRIPTOR && f->roles[1].type == MACH_MSG_PORT_DESCRIPTOR &&
            f->roles[0].disposition == MACH_MSG_TYPE_PORT_SEND && f->roles[1].disposition == MACH_MSG_TYPE_PORT_SEND &&
            MACH_PORT_VALID(f->roles[0].name) && MACH_PORT_VALID(f->roles[1].name) &&
            f->roles[0].name != f->roles[1].name && f->attempt == attempt && f->deadline == r->deadline_ns &&
            guard_present(f->guard) && video_bound(&f->video,r->deadline_ns) && audited(r, a) && s->admits &&
            s->admits(&a->msgh_audit, attempt, r->deadline_ns, f->guard, &f->video, r->policy_context) && live(r->deadline_ns)) {
            result.control = fileport_makefd(f->roles[0].name);
            result.media = fileport_makefd(f->roles[1].name);
            ok = connected(result.control) && connected(result.media) &&
                fcntl(result.control, F_SETFD, FD_CLOEXEC) == 0 &&
                fcntl(result.media, F_SETFD, FD_CLOEXEC) == 0 && live(r->deadline_ns);
            if (ok) {
                memcpy(result.guard, f->guard, sizeof(result.guard));
                result.video=f->video;
            }
        }
        mach_msg_destroy(&b.header);
    } else if ((kr & ~MACH_MSG_MASK) == MACH_RCV_BODY_ERROR) mach_msg_destroy(&b.header);
    uint64_t deadline = r->deadline_ns;
    ohc_owner_cancel(s);
    if (!ok || !live(deadline)) {
        ohc_owner_session_close(&result);
        return denied && live(deadline) ? OHC_OWNER_DENIED : OHC_OWNER_REJECTED;
    }
    *out = result;
    return OHC_OWNER_GRANTED;
}
#endif

#ifndef OHC_MACH_OWNER_CLIENT_ONLY
static void drop(mach_port_t p) {
    if (MACH_PORT_VALID(p)) mach_port_deallocate(mach_task_self(), p);
}
static bool send_reply(mach_msg_header_t *h) {
    mach_msg_return_t kr = mach_msg(h, MACH_SEND_MSG | MACH_SEND_TIMEOUT,
        h->msgh_size, 0, MACH_PORT_NULL, 0, MACH_PORT_NULL);
    /* Validated owned MOVE rights either move, or remain in the original /
     * pseudo-received message on recoverable send failure. */
    switch (kr & ~MACH_MSG_MASK) {
    case MACH_SEND_INVALID_DEST: case MACH_SEND_TIMED_OUT: case MACH_SEND_INTERRUPTED:
        mach_msg_destroy(h); break;
    default: break;
    }
    return kr == MACH_MSG_SUCCESS;
}
bool ohc_owner_reply(mach_port_t reply, uint64_t attempt, uint64_t deadline,
    const audit_token_t *sender, ohc_owner_grant grant, void *context) {
    ohc_owner_session roles = OHC_OWNER_SESSION_EMPTY;
    mach_port_t ports[2] = {MACH_PORT_NULL, MACH_PORT_NULL};
    mach_port_type_t type = 0;
    if (!sender || !attempt || !live(deadline) || !MACH_PORT_VALID(reply) ||
        mach_port_type(mach_task_self(), reply, &type) || !(type & MACH_PORT_TYPE_SEND_ONCE)) {
        drop(reply); return false;
    }
    bool granted = grant && grant(sender, attempt, deadline, &roles, context) &&
        guard_present(roles.guard) && video_bound(&roles.video,deadline) && roles.control != roles.media &&
        connected(roles.control) && connected(roles.media) && live(deadline) &&
        fileport_makeport(roles.control, &ports[0]) == 0 &&
        fileport_makeport(roles.media, &ports[1]) == 0;
    session f = { .header = {
        .msgh_bits = MACH_MSGH_BITS(MACH_MSG_TYPE_MOVE_SEND_ONCE, 0) | MACH_MSGH_BITS_COMPLEX,
        .msgh_size = sizeof(f), .msgh_remote_port = reply, .msgh_id = OHC_OWNER_SESSION_ID },
        .body = {.msgh_descriptor_count = 2}, .attempt = attempt, .deadline = deadline };
    memcpy(f.guard, roles.guard, sizeof(f.guard));
    f.video=roles.video;
    ohc_owner_session_close(&roles);
    if (granted && live(deadline)) {
        for (unsigned i = 0; i < 2; ++i) f.roles[i] = (mach_msg_port_descriptor_t){
            .name = ports[i], .disposition = MACH_MSG_TYPE_MOVE_SEND, .type = MACH_MSG_PORT_DESCRIPTOR};
        return send_reply(&f.header);
    }
    drop(ports[0]); drop(ports[1]);
    if (!live(deadline)) { drop(reply); return false; }
    denial d = { .header = { .msgh_bits = MACH_MSGH_BITS(MACH_MSG_TYPE_MOVE_SEND_ONCE, 0),
        .msgh_size = sizeof(d), .msgh_remote_port = reply, .msgh_id = OHC_OWNER_DENIED_ID },
        .attempt = attempt, .deadline = deadline };
    return send_reply(&d.header);
}
#endif
