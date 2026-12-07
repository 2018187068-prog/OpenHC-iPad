#ifndef OHC_PRIVATE_STACK_OWNER_CHANNEL_H
#define OHC_PRIVATE_STACK_OWNER_CHANNEL_H
#include "ScanPrivateStackPeerRoles.h"
#include "ScanRecoveryJournal.h"
#include <sys/types.h>

/* Private issuer-to-daemon stream, separate from the Guard cancellation fd.
 * Each endpoint must be delivered by the sealed launcher with the original
 * pins and expected owner code hash BEFORE any IPC. The descriptor alone is
 * not a grant. No paths, reconnect, renew, or client enrollment. */
enum { OHC_STACK_OWNER_PREFIX=240, OHC_STACK_OWNER_FRAME=292 };
typedef struct {
    ohc_private_stack_peer_identity issuer, daemon, owner;
    int fd;
    int64_t last_now,deadline;
    size_t used;
    uint8_t bytes[OHC_STACK_OWNER_FRAME],expected_hash[20];
    bool attempted,active,writer,bound,acknowledged,guard_writer;
} ohc_private_stack_owner_channel;

/* Zero-initialize once; adopt consumes the fd even on denial. Both ends
 * check the original issuer and post-exec daemon kernel identities.
 * The original Start launcher supplies exclusive ends and retains custody. */
bool ohc_private_stack_owner_channel_adopt(ohc_private_stack_owner_channel *,int,
    const ohc_private_stack_role_pins *,const uint8_t expected_owner_hash[20],bool writer);
/* Same original transaction, but the authenticated Guard is the delegated
 * publisher and owns the Owner's direct-child wait relationship. */
bool ohc_private_stack_owner_channel_adopt_guard(ohc_private_stack_owner_channel *,int,
    const ohc_private_stack_role_pins *,const uint8_t expected_owner_hash[20],bool writer);
void ohc_private_stack_owner_channel_close(ohc_private_stack_owner_channel *);
bool ohc_private_stack_owner_channel_matches(const ohc_private_stack_owner_channel *,const ohc_private_stack_role_pins *);
/* Preliminary, non-publishing writer check before disclosing Owner config.
 * Publish still rechecks all facts and separately authenticates the child. */
bool ohc_private_stack_owner_channel_can_publish(ohc_private_stack_owner_channel *,
    const ohc_start_role_pin *,const ohc_recovery_journal *);
/* The serial issuer calls after direct exec readiness and before releasing
 * the owner to make its first stack connection. Borrow its original exec
 * control stream and direct-child PID, never a PID from IPC or the journal.
 * Only the matching, durable START_ORIGINAL intent permits publication. */
bool ohc_private_stack_owner_channel_publish(ohc_private_stack_owner_channel *,
    const ohc_start_role_pin *,const ohc_recovery_journal *,pid_t direct_child,int exec_control);
/* Poll only after publish. BOUND requires the authenticated daemon's one-shot
 * receipt and the original deadline. The issuer must also check its original
 * cancellation and child custody before allowing the child to proceed. */
ohc_stack_owner_state ohc_private_stack_owner_channel_receipt(ohc_private_stack_owner_channel *);
/* Start gate on the serial Guard executor. Publish the direct exec child,
 * wait for admission's receipt, then send one release byte on exec_control.
 * The owning caller must directly quiesce/reap on failure. live() rechecks
 * original cancellation; not_after may only shorten the original deadline. */
bool ohc_private_stack_owner_channel_release(ohc_private_stack_owner_channel *,
    const ohc_start_role_pin *,const ohc_recovery_journal *,pid_t,int exec_control,
    int64_t not_after,bool (*live)(void *),void *,bool *definitely_unsent);
/* Nonblocking role-source snapshot. EOF, extra input, mismatched pin, identity
 * or expiry permanently revoke owner only; the observer channel is separate. */
ohc_stack_owner_state ohc_private_stack_owner_channel_lookup(void *,const ohc_private_stack_role_pins *,
    ohc_private_stack_peer_identity *);
#endif
