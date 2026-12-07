#include "ScanPrivateStackDaemonAdmission.h"
#ifdef OHC_START_BTDAEMON_POLICY
#include "../mach-receipt-candidate/StartTrustPolicy.h"
#include <string.h>
#include <syslog.h>
#include <unistd.h>

/* Establish image trust, not a role grant. In particular, a pinned Guard
 * parent is not proof that it transported the original issuer's role pins. */
static bool signed_daemon_entry(int guard_fd) {
    ohc_start_trust_policy policy;
    ohc_private_stack_peer_identity self={0},guard={0};
    return ohc_start_trust_policy_load(&policy) && policy.has_media_parameters &&
        ohc_start_trust_policy_has_receiver_config(&policy) &&
        ohc_private_stack_identity_self(&self) &&
        !memcmp(self.code_hash,policy.hash[OHC_START_BTDAEMON],sizeof(self.code_hash)) &&
        ohc_private_stack_peer_identity_read(guard_fd,&guard) && guard.token[5]==(uint32_t)getppid() &&
        !memcmp(guard.code_hash,policy.hash[OHC_START_GUARD],sizeof(guard.code_hash));
}
#endif
/* No authenticated deployment issuer transport is installed yet. */
bool ohc_private_stack_daemon_provision(ohc_private_stack_daemon_admission *admission,int guard) {
#ifdef OHC_START_BTDAEMON_POLICY
    if(!signed_daemon_entry(guard))syslog(LOG_NOTICE,"OPENHC_START_BTDAEMON_SIGNED_ENTRY_DENIED");
    else syslog(LOG_NOTICE,"OPENHC_START_BTDAEMON_ORIGINAL_ISSUER_UNAVAILABLE");
#else
    (void)guard;
#endif
    ohc_private_stack_daemon_admission_revoke(admission);
    return false;
}
