#ifndef OHC_PRIVATE_STACK_LIFECYCLE_H
#define OHC_PRIVATE_STACK_LIFECYCLE_H
#include "ScanPrivateStackChild.h"
#include "ScanStartRoleIssuer.h"

/* Internal link for the Guard executor. Pins must already be obtained from the
 * authenticated original issuer. Neither journal contents nor the child may
 * supply the expected executable, code hash, Guard or transaction pins. */
typedef struct {
    ohc_start_role_pin transaction;
    ohc_private_stack_peer_identity guard;
    uint8_t expected_daemon_hash[20];
} ohc_private_stack_start_pins;
typedef struct {
    /* Recheck the retained issuer/lease and cancellation, not caller data. */
    bool (*live)(void *,const ohc_private_stack_start_pins *);
    /* Exactly one bounded provisioning transaction on the borrowed control
     * stream. Success means the daemon accepted independently verified issuer
     * roles, not just that bytes were written. Do not retain or close the fd. */
    bool (*provision)(void *,int,const ohc_private_stack_peer_identity *,int64_t);
    void *context;
    /* Explicit opt-in by the sealed provider. Borrowed during spawn only. */
    bool pass_issuer;
#ifdef OHC_GUARD_PRIVATE_STACK_EXEC
    bool fence_transport;
    int owner_channel_fd;
#endif
    int issuer_fd;
} ohc_private_stack_start_provider;

/* LOAD_STACK only. Persist launch custody, consume R, verify the live Darwin
 * child, then provision it. A failed attempt closes the original control and
 * tries a bounded direct reap; the Guard still owns any unconfirmed child
 * and must run its fail/quiesce path. Do not resolve the journal, publish an
 * identity or infer endpoint, controller OFF, or system restoration. */
bool ohc_private_stack_start(ohc_private_stack_child *,ohc_recovery_journal *,
    const ohc_private_stack_session *,const char *authenticated_executable,
    const ohc_private_stack_start_pins *,ohc_private_stack_start_provider,
    ohc_private_stack_peer_identity *);
#endif
