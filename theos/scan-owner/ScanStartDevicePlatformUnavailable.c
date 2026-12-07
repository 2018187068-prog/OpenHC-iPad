#include "ScanStartDevicePlatform.h"
#include "ScanGuardExecCustody.h"
#include <string.h>

/* Link the actual Mach/exec path without issuing device authority. The signed
 * image policy only identifies executable roles. It cannot establish receiver
 * configuration provenance, independent observer custody, or effect ownership.
 * This separate deployment link is selected explicitly by the P1 wiring build.
 * Do not replace these denials with fixture providers or infer trust from the
 * already authenticated custody packet. No device services are touched here. */
ohc_native_authority *ohc_native_authority_provision_guard_custody(const ohc_guard_exec_custody *custody,
    ohc_guard_exec_result *result) {
    if(result)*result=OHC_GUARD_EXEC_UNKNOWN;
    (void)custody;return NULL;
}
