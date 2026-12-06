#ifndef OHC_PRIVATE_STACK_OWNER_CHANNEL_H
#define OHC_PRIVATE_STACK_OWNER_CHANNEL_H
#include "ScanPrivateStackPeerRoles.h"

/* Private issuer-to-daemon stream, separate from the Guard cancellation fd.
 * Each endpoint must be delivered by the sealed launcher with the original
 * pins and expected owner code hash BEFORE any IPC. The descriptor alone is
 * not a grant. No paths, reconnect, renew, or client enrollment. */
enum { OHC_STACK_OWNER_PREFIX=240, OHC_STACK_OWNER_FRAME=292 };
typedef struct {
    ohc_private_stack_peer_identity issuer, owner;
    int fd;
    int64_t last_now,deadline;
    size_t used;
    uint8_t bytes[OHC_STACK_OWNER_FRAME],expected_hash[20];
    bool attempted,active,writer,bound;
} ohc_private_stack_owner_channel;

/* Zero-initialize once; adopt consumes the fd even on denial. Writer confirms
 * local issuer identity; reader verifies the remote issuer's kernel identity.
 * The original Start launcher supplies exclusive ends and retains custody. */
bool ohc_private_stack_owner_channel_adopt(ohc_private_stack_owner_channel *,int,
    const ohc_private_stack_role_pins *,const uint8_t expected_owner_hash[20],bool writer);
void ohc_private_stack_owner_channel_close(ohc_private_stack_owner_channel *);
bool ohc_private_stack_owner_channel_matches(const ohc_private_stack_owner_channel *,const ohc_private_stack_role_pins *);
/* Called by the original issuer ONLY with the product of its direct-child
 * exec/identity proof. No supplied peer name, PID-only state or journal replay.
 * The token is checked against the live kernel and the pre-pinned code hash. */
bool ohc_private_stack_owner_channel_publish(ohc_private_stack_owner_channel *,
    const ohc_start_role_pin *,const ohc_private_stack_peer_identity *);
/* Nonblocking role-source snapshot. EOF, extra input, mismatched pin, identity
 * or expiry permanently revoke owner only; the observer channel is separate. */
ohc_stack_owner_state ohc_private_stack_owner_channel_lookup(void *,const ohc_private_stack_role_pins *,
    ohc_private_stack_peer_identity *);
#endif
