#ifndef OHC_SCAN_RECEIVER_VIEW_STATE_H
#define OHC_SCAN_RECEIVER_VIEW_STATE_H
#include <stdbool.h>
#include <stdint.h>
/* Foreground display fence only. Never caller admission, lease authority or a
 * substitute for native dual-ready/auth/socket/decode assertions. No secrets. */
typedef enum { OHC_VIEW_STARTED, OHC_VIEW_PAIRING, OHC_VIEW_CLEAR,
    OHC_VIEW_HANDOFF, OHC_VIEW_NETWORK, OHC_VIEW_FRAME, OHC_VIEW_CONTROL_CONNECTED,
    OHC_VIEW_AUTHENTICATED } ohc_view_event;
typedef struct {
    uint64_t generation;
    int64_t deadline, last_now;
    bool control_seen, auth_seen;
    bool accepting, pairing_allowed, pairing_visible, ready_seen, handed, network, frame;
} ohc_receiver_view;
static inline bool ohc_receiver_new_enqueue(bool accepted,uint64_t before,uint64_t after) {
    return accepted && after>before;
}
/* UI restart gate, not lease authority. No guard restoration publisher is
 * currently wired to the App, so production has no callsite for restore(). */
typedef struct { uint64_t generation; bool closed; } ohc_owner_start_fence;
typedef enum { OHC_LOCAL_STOP, OHC_LOCAL_BACKGROUND, OHC_LOCAL_WITHDRAWN,
    OHC_LOCAL_EOF, OHC_LOCAL_EXPIRY, OHC_LOCAL_CLEANED, OHC_LOCAL_WORKER_RETURN } ohc_local_end;
static inline void ohc_owner_fence_init(ohc_owner_start_fence *f) { *f=(ohc_owner_start_fence){0}; }
static inline bool ohc_owner_start_allowed(const ohc_owner_start_fence *f) { return !f->closed; }
static inline void ohc_owner_fence_close(ohc_owner_start_fence *f) { f->closed=true; }
static inline void ohc_owner_fence_local_end(ohc_owner_start_fence *f,ohc_local_end why) {
    (void)why;f->closed=true; /* UI/local completion is never restoration evidence. */
}
static inline bool ohc_owner_fence_bind(ohc_owner_start_fence *f,uint64_t generation) {
    if(!f->closed || !generation)return false;
    if(!f->generation){f->generation=generation;return true;}
    return f->generation==generation;
}
/* The caller must be the independent actor's trusted result path; this helper
 * only checks its explicit verified bit and exact owner generation. The App
 * deliberately has no such publisher/callsite yet and remains fenced. */
static inline bool ohc_owner_fence_restore(ohc_owner_start_fence *f,uint64_t generation,
    bool verified,bool independent_actor_result) {
    if(!f->closed || !f->generation || generation!=f->generation || !verified || !independent_actor_result)return false;
    f->closed=false;f->generation=0;return true;
}
static inline void ohc_view_stop(ohc_receiver_view *v) {
    v->accepting=false;v->pairing_allowed=false;v->pairing_visible=false;
    v->handed=false;v->auth_seen=false;v->network=false;v->frame=false;
}
static inline void ohc_view_begin(ohc_receiver_view *v) {
    *v=(ohc_receiver_view){0};v->accepting=true;v->pairing_allowed=true;
}
static inline bool ohc_view_tick(ohc_receiver_view *v,int64_t now) {
    if(!v->accepting)return false;
    if(now<0 || now<v->last_now || (v->deadline && now>=v->deadline)) {
        ohc_view_stop(v);return false;
    }
    v->last_now=now;return true;
}
static inline bool ohc_view_observe(ohc_receiver_view *v,ohc_view_event e,
                                   uint64_t generation,int64_t deadline,int64_t now) {
    if(!ohc_view_tick(v,now))return false;
    if(e==OHC_VIEW_STARTED) {
        if(v->generation || !generation || deadline<=now) {ohc_view_stop(v);return false;}
        v->generation=generation;v->deadline=deadline;return true;
    }
    if(!generation || generation!=v->generation)return false; /* stale frame */
    if(deadline<=now || deadline>v->deadline) {ohc_view_stop(v);return false;}
    /* Each generation publishes one QR/PIN pair. A replay cannot replace it
     * or update its deadline. Invalid deadline extensions still close the view. */
    if(e==OHC_VIEW_PAIRING && (!v->pairing_allowed || v->ready_seen))return false;
    /* Separate observation only: requires the existing pairing/clear path
     * and does not advance handoff, network, frame or recovery state. */
    if(e==OHC_VIEW_CONTROL_CONNECTED) {
        if(v->pairing_allowed || !v->ready_seen || v->control_seen || v->handed)return false;
        v->deadline=deadline;v->control_seen=true;return true;
    }
    if(e==OHC_VIEW_AUTHENTICATED) {
        if(!v->control_seen || !v->handed || v->auth_seen || v->network)return false;
        v->deadline=deadline;v->auth_seen=true;return true; /* no network admission */
    }
    v->deadline=deadline; /* common deadline can shorten, never renew owner lease */
    switch(e) {
    case OHC_VIEW_PAIRING:
        v->pairing_visible=true;v->ready_seen=true;return true;
    case OHC_VIEW_CLEAR:
        v->pairing_visible=false;v->pairing_allowed=false;return true;
    case OHC_VIEW_HANDOFF:
        if(v->pairing_allowed || !v->ready_seen || v->handed)return false;
        v->handed=true;return true;
    case OHC_VIEW_NETWORK:
        if(!v->handed)return false;
        v->network=true;return true;
    case OHC_VIEW_FRAME:
        if(!v->network)return false;
        v->frame=true;return true;
    default:ohc_view_stop(v);return false;
    }
}
#endif
