#ifndef OHC_PRIVATE_STACK_PEER_IDENTITY_H
#define OHC_PRIVATE_STACK_PEER_IDENTITY_H
#include <stdbool.h>
#include <stdint.h>
/* Kernel audit-token incarnation and CodeDirectory hash. Expected identities
 * must come from the original authenticated issuer, before reading client IPC.
 * Reading a peer or a claimed identity never grants a role or native authority. */
typedef struct {
    uint32_t token[8];
    uint8_t code_hash[20];
} ohc_private_stack_peer_identity;
bool ohc_private_stack_peer_identity_valid(const ohc_private_stack_peer_identity *);
bool ohc_private_stack_peer_identity_equal(const ohc_private_stack_peer_identity *,
    const ohc_private_stack_peer_identity *);
/* Fixed Darwin implementation. Both calls clear output on failure. The
 * audit-token query checks PID and pidversion atomically in csops_audittoken.
 * Unsupported platforms and missing SPI deny without a PID-only fallback. */
bool ohc_private_stack_identity_self(ohc_private_stack_peer_identity *);
bool ohc_private_stack_identity_from_token(const uint32_t token[8],
    ohc_private_stack_peer_identity *);
bool ohc_private_stack_peer_identity_read(int fd,ohc_private_stack_peer_identity *);
/* Suitable for the existing endpoint/target collector peer callback. Context
 * is a borrowed, issuer-pinned identity. The caller separately checks the
 * original Guard, issuer, session and deadline before and after observation. */
bool ohc_private_stack_peer_identity_matches(int fd,void *expected_identity);
/* Verify a live kernel identity is in this parent's direct-child inventory.
 * An incomplete process-list query, PID-only match or missing ABI denies. */
bool ohc_private_stack_identity_direct_child(const ohc_private_stack_peer_identity *,
    const ohc_private_stack_peer_identity *parent);
#endif
