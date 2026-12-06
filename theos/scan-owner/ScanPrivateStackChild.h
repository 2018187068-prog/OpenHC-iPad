#ifndef OHC_PRIVATE_STACK_CHILD_H
#define OHC_PRIVATE_STACK_CHILD_H
#include "ScanOnDemandJournal.h"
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
    bool attempted;
} ohc_private_stack_child;
/* Fixed arguments --session-dir <canonical path> --guard-fd 3, empty environment.
 * fd3 EOF cancels the daemon. Spawn intent is fsynced before posix_spawn. */
bool ohc_private_stack_child_spawn(ohc_private_stack_child *,ohc_recovery_journal *,
    const ohc_private_stack_session *,const char *authenticated_executable);
/* Close only our control endpoint and directly wait/reap this live child.
 * An abnormal exit is still a reaped child, never proof of controller OFF.
 * Bounded cleanup may run after storage failure and does not alter the journal. */
bool ohc_private_stack_child_quiesce(ohc_private_stack_child *,int64_t not_after);
/* Used only inside UNLOAD_STACK after independent OFF evidence. */
bool ohc_private_stack_child_stop(ohc_private_stack_child *,ohc_recovery_journal *,int64_t not_after);
#endif
