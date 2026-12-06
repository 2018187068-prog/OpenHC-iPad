#include "ScanPrivateStackDaemonAdmission.h"
/* No authenticated deployment issuer transport is installed yet. */
bool ohc_private_stack_daemon_provision(ohc_private_stack_daemon_admission *admission,int guard) {
    (void)guard;
    ohc_private_stack_daemon_admission_revoke(admission);
    return false;
}
