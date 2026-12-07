#define _DARWIN_C_SOURCE 1
#include "ScanTargetRecoveryFacts.h"
#include "ScanPrivateStackPeerIdentity.h"
#include "ScanLeaseChannel.h"
#include "../mach-receipt-candidate/StartTrustPolicy.h"
#include <string.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <unistd.h>

int main(void) {
    const int channel = 3;
    ohc_private_stack_peer_identity self, launcher;
    ohc_start_trust_policy policy;
    if (!ohc_start_trust_policy_load(&policy) || !ohc_private_stack_identity_self(&self) ||
        memcmp(self.code_hash, policy.hash[OHC_START_OBSERVER], sizeof(self.code_hash)) ||
        !ohc_private_stack_peer_identity_read(channel, &launcher) ||
        launcher.token[5] != (uint32_t)getppid() ||
        memcmp(launcher.code_hash, policy.hash[OHC_START_LAUNCHER], sizeof(launcher.code_hash))) return 78;
    struct timeval timeout = {.tv_sec=2};
    if (setsockopt(channel, SOL_SOCKET, SO_RCVTIMEO, &timeout, sizeof(timeout))) return 78;
    int64_t deadline;
    if (recv(channel, &deadline, sizeof(deadline), MSG_WAITALL) != sizeof(deadline)) return 78;
    int64_t now = ohc_lease_now();
    if (now < 0 || deadline <= now || deadline - now > 1500) return 78;
    uint8_t baseline = (uint8_t)ohc_target_bluetooth_baseline(deadline);
    if (baseline != OHC_N_ABSENT && baseline != OHC_N_PRESENT) return 78;
    if (send(channel, &baseline, sizeof(baseline), 0) != 1) return 78;
    /* Keep the original child alive while the Launcher authenticates the responder. */
    uint8_t ack = 0;
    if (recv(channel, &ack, sizeof(ack), 0) != 1 || ack != 'A') return 78;
    /* Wait for closure of the Launcher's original control channel. */
    timeout = (struct timeval){.tv_sec=OHC_LEASE_MAX_MS/1000+1};
    if (setsockopt(channel, SOL_SOCKET, SO_RCVTIMEO, &timeout, sizeof(timeout))) return 78;
    return recv(channel, &ack, sizeof(ack), 0) == 0 ? 0 : 78;
}
