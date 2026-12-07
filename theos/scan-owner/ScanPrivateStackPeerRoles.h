#ifndef OHC_PRIVATE_STACK_PEER_ROLES_H
#define OHC_PRIVATE_STACK_PEER_ROLES_H
#include "ScanPrivateStackClientAdmission.h"
#include "ScanPrivateStackPeerIdentity.h"
#include "ScanStartRoleIssuer.h"
/* Internal serial-executor mechanism. The authenticated original issuer
 * provisions these pins independently of client IPC. No deployment source is
 * installed by this module. Identity observation alone cannot create a pin. */
typedef struct {
    ohc_start_role_pin transaction;
    ohc_private_stack_peer_identity issuer,guard,daemon,observer,owner;
    /* Optional original recovery cutoff, at most 60 seconds after the work
     * deadline. It never extends owner work or renews a revoked role. */
    int64_t recovery_not_after;
} ohc_private_stack_role_pins;
typedef enum { OHC_STACK_OWNER_PENDING, OHC_STACK_OWNER_BOUND, OHC_STACK_OWNER_REVOKED } ohc_stack_owner_state;
typedef struct {
    /* Must recheck the SAME original issuer, Guard incarnation, transaction,
     * lease and deadline against retained trusted state. Never echo the pins
     * argument as proof. Context must outlive the admission installation. */
    bool (*live)(void *,const ohc_private_stack_role_pins *,int64_t now);
    ohc_private_stack_request_validator owner_request;
    void *context;
    /* Separate sealed recovery contract. Must verify the same live Guard and
     * original transaction with work fenced, including recovery cutoff. */
    bool (*recovery_live)(void *,const ohc_private_stack_role_pins *,int64_t now);
    /* Optional retained issuer lookup for the original owner that execs
     * AFTER daemon startup. No fd/peer data is supplied to this lookup.
     * Only the exact original attempt can transition pending -> bound; the
     * returned identity must come from authenticated direct-child custody.
     * This is a nonblocking snapshot, safe to recheck on each owner request.
     * Keep owner pins zero at begin; the static owner path is separate. */
    ohc_stack_owner_state (*owner_identity)(void *,const ohc_private_stack_role_pins *,
        ohc_private_stack_peer_identity *);
    /* If NULL, reuse the existing source context. */
    void *owner_identity_context;
} ohc_private_stack_role_source;
typedef struct {
    ohc_private_stack_role_pins pins;
    ohc_private_stack_role_source source;
    int64_t last_now;
    bool attempted,active,work_revoked,owner_revoked;
    ohc_private_stack_peer_identity late_owner;
} ohc_private_stack_peer_roles;
/* Zero-initialize once. Failure or revocation permanently consumes storage.
 * Pins are copied before the first source call. Time is fixed monotonic ms. */
bool ohc_private_stack_peer_roles_begin(ohc_private_stack_peer_roles *,
    const ohc_private_stack_role_pins *,ohc_private_stack_role_source);
void ohc_private_stack_peer_roles_revoke(ohc_private_stack_peer_roles *);
/* Idle run-loop check, including the original separately bounded recovery role. */
bool ohc_private_stack_peer_roles_refresh(ohc_private_stack_peer_roles *);
/* Install these callbacks with admission_install_roles after begin. Each
 * request, parked retry and event rechecks kernel identity and original pins.
 * Callbacks never consume client-supplied role or renewal data. */
ohc_private_stack_client_role ohc_private_stack_peer_role(int fd,void *roles);
bool ohc_private_stack_peer_owner_request(int fd,uint16_t type,uint16_t channel,
    const uint8_t *payload,uint16_t length,void *roles);
/* Existing target collector callback. Independently enumerated PID must match
 * the issuer-pinned daemon incarnation. Query budget and original transaction
 * are rechecked around the kernel identity read. */
bool ohc_private_stack_peer_daemon(int fd,uint32_t independently_observed_pid,
    int64_t not_after,void *roles);
/* Fixed OS clock, separately linked by inert policy tests. */
int64_t ohc_private_stack_peer_now(void);
#endif
