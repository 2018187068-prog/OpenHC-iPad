#define _DARWIN_C_SOURCE 1
#include "ScanTargetRecoveryFacts.h"
#include "ScanStartObserver.h"
#include "ScanPrivateStackPeerIdentity.h"
#include "ScanLeaseChannel.h"
#include "../mach-receipt-candidate/StartTrustPolicy.h"
#include <string.h>
#include <fcntl.h>
#include <poll.h>
#include <sys/stat.h>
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
    int one=1;
    struct timeval timeout = {.tv_sec=2};
    if (setsockopt(channel, SOL_SOCKET, SO_NOSIGPIPE, &one, sizeof(one)) || setsockopt(channel, SOL_SOCKET, SO_RCVTIMEO, &timeout, sizeof(timeout))) return 78;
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
    /* Receive the original transaction after the Guard has started. */
    timeout = (struct timeval){.tv_sec=OHC_LEASE_MAX_MS/1000+1};
    if (setsockopt(channel, SOL_SOCKET, SO_RCVTIMEO, &timeout, sizeof(timeout))) return 78;
    ohc_start_observer_binding binding = {0};
    ssize_t received = recv(channel, &binding, sizeof(binding), MSG_WAITALL);
    if (received == 0) return 0;
    const ohc_guard_provision_pins pins = binding.pins;
    ohc_private_stack_peer_identity guard, caller;
    if (received != (ssize_t)sizeof(binding) || !ohc_guard_provision_pins_valid(&pins, ohc_lease_now()) ||
        pins.binding.launch.policy_epoch != policy.epoch ||
        !ohc_private_stack_peer_identity_matches(channel, &launcher) ||
        !ohc_private_stack_identity_from_token(pins.binding.launch.guard_token, &guard) ||
        memcmp(guard.code_hash, policy.hash[OHC_START_GUARD], sizeof(guard.code_hash)) ||
        !ohc_private_stack_identity_from_token(pins.binding.launch.caller_token, &caller) ||
        memcmp(caller.code_hash, policy.hash[OHC_START_UI], sizeof(caller.code_hash))) return 78;
    int directory = open("/var/jb/var/db/openhc-owner-candidate/active", O_RDONLY|O_DIRECTORY|O_NOFOLLOW|O_CLOEXEC);
    if (directory < 0) return 78;
    struct stat held;
    if (fstat(directory, &held) || held.st_uid != geteuid() || (held.st_mode & 07777) != 0700 ||
        (uint64_t)held.st_dev != binding.directory_device || (uint64_t)held.st_ino != binding.directory_inode ||
        !ohc_guard_provision_pins_valid(&pins, ohc_lease_now()) || send(channel, "G", 1, 0) != 1) {
        close(directory);
        return 78;
    }
    /* No effect can occur before Guard gets independent PREARM evidence.
     * Check the original actor after it writes, not the inherited socket's
     * Launcher token before its first use. */
    now=ohc_lease_now();
    struct pollfd turn={.fd=channel,.events=POLLIN};
    if(!ohc_guard_provision_pins_valid(&pins,now) ||
       poll(&turn,1,(int)(pins.binding.launch.deadline-now))!=1) {close(directory);return 78;}
    received=recv(channel,&ack,sizeof(ack),MSG_DONTWAIT);
    if(received==0) {close(directory);return 0;}
    if(received!=1 || ack!=OHC_START_OBSERVER_TURN[0] ||
       !ohc_guard_provision_pins_valid(&pins,ohc_lease_now())) {close(directory);return 78;}
    ohc_observer_channel observation={0};
    if(!ohc_observer_channel_adopt_verified_on_demand(&observation,channel,&pins.binding,
        pins.guard_incarnation,ohc_private_stack_peer_identity_matches,&guard)) {close(directory);return 78;}
    /* The current device package does not provision a private session. Read
     * live PREARM facts, but do not claim the private endpoint is absent, or
     * use the shared BTstack path as a substitute. */
    const bool sampled=ohc_target_recovery_serve_prearm_unprovisioned(&observation,
        pins.binding.launch.deadline,directory);
    ohc_observer_channel_close(&observation);
    close(directory);
    return sampled?0:78;
}
