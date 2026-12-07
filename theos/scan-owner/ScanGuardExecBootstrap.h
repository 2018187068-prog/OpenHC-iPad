#ifndef OHC_SCAN_GUARD_EXEC_BOOTSTRAP_H
#define OHC_SCAN_GUARD_EXEC_BOOTSTRAP_H
#include "ScanNativeGuardProvision.h"
#include "ScanPrivateStackPeerIdentity.h"
#include "../mach-receipt-candidate/StartTrustPolicy.h"
#include <sys/types.h>

/* Serial, one Start. The sealed launcher supplies a verified signed policy
 * and a kernel Mach trailer, not an IPC payload, UID, or a guessed PID.
 * `draft` is its independently formed attempt/config/binding with BOTH audit
 * token slots zero. No issuer, journal, or recovery authority exists yet. */
typedef struct {
    ohc_guard_provision_pins draft,final;
    ohc_private_stack_peer_identity caller,launcher,guard;
    int rendezvous;
    uint64_t device,inode;
    uint8_t guard_hash[OHC_START_CDHASH_SIZE], observer_hash[OHC_START_CDHASH_SIZE];
    uint8_t receiver_config_digest[OHC_START_CONFIG_DIGEST_SIZE];
    uint64_t deadline_ns;
    bool attempted,seeded,captured,offered;
} ohc_guard_exec_bootstrap;

bool ohc_guard_exec_begin(ohc_guard_exec_bootstrap *,const ohc_start_trust_policy *,
    const uint32_t caller_trailer[8],const ohc_guard_provision_pins *draft,uint64_t original_deadline_ns);
/* After direct exec, exclusively consume R on the original rendezvous. Child
 * PID comes only from the caller's still-owned posix_spawn wait relation, and
 * is a consistency check on kernel peer identity, never an identity source.
 * Failure spends this capture, transferring nothing; caller reaps and closes.
 * The result only seals final pins. It cannot grant an Owner, ARM, or restore. */
bool ohc_guard_exec_capture(ohc_guard_exec_bootstrap *,int rendezvous,pid_t direct_child,
    ohc_guard_provision_pins *final);
/* Guard-side half called before reading a final pin, assembling or ARMing.
 * Authenticates both actual images and the actual parent on the dedicated
 * stream; R is only an exec readiness marker. Still no authority. The caller
 * owns the FD, bounds further provisioning, and must independently verify it. */
bool ohc_guard_exec_announce(int rendezvous,const ohc_start_trust_policy *,
    ohc_private_stack_peer_identity *launcher);
#endif
