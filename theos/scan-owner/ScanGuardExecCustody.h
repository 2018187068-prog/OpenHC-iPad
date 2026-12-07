#ifndef OHC_SCAN_GUARD_EXEC_CUSTODY_H
#define OHC_SCAN_GUARD_EXEC_CUSTODY_H
#include "ScanGuardExecBootstrap.h"
#include "ScanPrivateStackSessionCreate.h"

/* Ordered descriptor roles. The publisher is the Guard end of the exclusive
 * foreground proof, not either foreground media/control socket. The last
 * role is the reserved recovery directory transferred from the launcher. */
enum { OHC_EXEC_OWNER_CTL,OHC_EXEC_OWNER_MEDIA,OHC_EXEC_OWNER_LEASE,
    OHC_EXEC_OBSERVER,OHC_EXEC_GUARD_LEASE,OHC_EXEC_PUBLISHER,OHC_EXEC_STACK_ISSUER,OHC_EXEC_RECOVERY_DIRECTORY,OHC_EXEC_ROLE_COUNT };
typedef enum {
    OHC_GUARD_EXEC_UNKNOWN=0,
    OHC_GUARD_EXEC_READY=1,
    OHC_GUARD_EXEC_CONFIGURATION_REJECTED=2,
    OHC_GUARD_EXEC_RECOVERY_BACKEND_UNAVAILABLE=3,
} ohc_guard_exec_result;
typedef struct {int fd[OHC_EXEC_ROLE_COUNT];} ohc_guard_exec_roles;
#define OHC_GUARD_EXEC_ROLES_EMPTY { .fd={-1,-1,-1,-1,-1,-1,-1,-1} }
void ohc_guard_exec_roles_close(ohc_guard_exec_roles *);
/* After capture, move all original roles on the SAME retained rendezvous.
 * Consumes and closes the local roles on every result. An attempted send is
 * never retried. False is not a claim that no bits/rights reached the Guard. */
/* Expected Observer identity comes from the original platform transaction. */
ohc_guard_exec_result ohc_guard_exec_offer(ohc_guard_exec_bootstrap *,ohc_guard_exec_roles *,
    ohc_private_stack_peer_identity observer,ohc_native_presence bluetooth_baseline,
    const ohc_private_stack_session_pin *);

typedef struct {
    ohc_guard_provision_pins pins;
    ohc_guard_exec_roles roles;
    uint64_t deadline_ns;
    uint8_t receiver_config_digest[OHC_START_CONFIG_DIGEST_SIZE];
    ohc_native_presence bluetooth_baseline;
    ohc_private_stack_session_pin private_session;
    ohc_private_stack_peer_identity launcher, observer;
    int reply_fd;
    int64_t reply_start, reply_end;
} ohc_guard_exec_custody;
#define OHC_GUARD_EXEC_CUSTODY_EMPTY { .roles=OHC_GUARD_EXEC_ROLES_EMPTY, .reply_fd=-1 }
/* Takes ownership of the rendezvous. The separately loaded policy must
 * pin the launcher, this exec, and the original UIKit audit-token image. One
 * framed offer, seven stream rights plus the reserved directory, EOF, no renewal. Certificates/Keychain,
 * platform effects, config, and recovery directory must still come from the
 * sealed provider before this bundle authorizes any native work. */
bool ohc_guard_exec_accept(int rendezvous,const ohc_start_trust_policy *,ohc_guard_exec_custody *);
/* One terminal byte on the original stream: READY only after the existing
 * readiness gates, or an explicit refusal. UNKNOWN just closes. */
bool ohc_guard_exec_complete(ohc_guard_exec_custody *,ohc_guard_exec_result);
/* Selected only in the custody-enabled Guard build. A separate sealed device
 * provider must verify the OHC configuration/Keychain and obtain the exact
 * recovery and observer sources. The borrowed custody packet alone cannot
 * constitute ohc_native_authority. No default provider is supplied. */
ohc_native_authority *ohc_native_authority_provision_guard_custody(const ohc_guard_exec_custody *,ohc_guard_exec_result *);
bool ohc_on_demand_guard_bind_stack(ohc_native_authority *,ohc_guard_exec_custody *,bool (*)(void *),void *);
/* Guard-only cleanup after the original transaction ends. */
void ohc_device_guard_custody_close(void);
/* Recheck the Launcher that made the original signed custody offer. */
bool ohc_device_guard_original_launcher_live(ohc_native_authority *);
/* Original, independently reopened session for the Guard's direct executor.
 * The returned view does not authorize spawn or confer ownership of its FD. */
const ohc_private_stack_session *ohc_device_guard_private_session(ohc_native_authority *);
#endif
