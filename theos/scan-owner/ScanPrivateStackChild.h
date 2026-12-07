#ifndef OHC_PRIVATE_STACK_CHILD_H
#define OHC_PRIVATE_STACK_CHILD_H
#include "ScanOnDemandJournal.h"
#include "ScanPrivateStackPeerIdentity.h"
#include <sys/types.h>
/* Guard-executor-owned custody. Never copy, reconstruct from a stored PID, or
 * install another SIGCHLD waiter. The sealed caller authenticates the fixed
 * executable before calling this mechanism; journal contents grant no authority.
 * Only Apple and glibc provide the required spawn descriptor isolation here. */
typedef struct {
    ohc_recovery_journal *journal;
    pid_t pid;
    int control;
    ohc_recovery_child state;
    bool attempted,readiness_attempted,ready;
} ohc_private_stack_child;
/* Fixed arguments --session-dir <canonical path> --guard-fd 3, empty environment.
 * fd3 EOF cancels the daemon. Spawn intent is fsynced before posix_spawn. */
bool ohc_private_stack_child_spawn(ohc_private_stack_child *,ohc_recovery_journal *,
    const ohc_private_stack_session *,const char *authenticated_executable);
/* Same direct child and durable intent. Map only the original, borrowed
 * issuer-to-daemon endpoint to fd4. The issuer provisions its identity and
 * transaction independently; inheriting fd4 alone grants nothing. */
bool ohc_private_stack_child_spawn_with_issuer(ohc_private_stack_child *,ohc_recovery_journal *,
    const ohc_private_stack_session *,const char *authenticated_executable,int issuer);
/* Production daemon protocol: blocks transport durably before exec. */
bool ohc_private_stack_child_spawn_blocked(ohc_private_stack_child *,ohc_recovery_journal *,
    const ohc_private_stack_session *,const char *,int issuer,int owner_channel);
/* One-shot bounded consumption of the direct child's fixed exec marker. Failure
 * consumes the attempt. Caller must quiesce the original child on failure.
 * Readiness permits identity capture only, never authority or endpoint use. */
bool ohc_private_stack_child_ready(ohc_private_stack_child *,int64_t not_after);
/* Capture the live direct child's kernel incarnation on the original control
 * stream after its readiness byte has been consumed. The expected code hash
 * is independently pinned by the authenticated original issuer. The child
 * must retain the channel and exclusive wait custody. No PID report or
 * journal reload can reconstruct this object. Work deadline bounds capture. */
bool ohc_private_stack_child_identity(const ohc_private_stack_child *,
    const uint8_t expected_code_hash[20],int64_t not_after,ohc_private_stack_peer_identity *);
/* Close only our control endpoint and directly wait/reap this live child.
 * An abnormal exit is still a reaped child, never proof of controller OFF.
 * Bounded cleanup may run after storage failure and does not alter the journal. */
bool ohc_private_stack_child_quiesce(ohc_private_stack_child *,int64_t not_after);
/* Used only inside UNLOAD_STACK after independent OFF evidence. */
bool ohc_private_stack_child_stop(ohc_private_stack_child *,ohc_recovery_journal *,int64_t not_after);
#endif
