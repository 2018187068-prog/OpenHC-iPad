#include "ScanStartDevicePlatform.h"
#include "ScanGuardExecCustody.h"
#include <string.h>

/* Link the actual Mach/exec path without issuing device authority. The signed
 * image policy only identifies executable roles. It cannot establish receiver
 * configuration provenance, independent observer custody, or effect ownership.
 * This separate deployment link is selected explicitly by the P1 wiring build.
 * Do not replace these denials with fixture providers or infer trust from the
 * already authenticated custody packet. No device services are touched here. */
ohc_start_device_platform *ohc_start_device_platform_pin(const ohc_start_trust_policy *policy,
    const audit_token_t *ui,ohc_start_device_profile *profile) {
    (void)policy;(void)ui;
    if(profile)memset(profile,0,sizeof(*profile));
    return NULL;
}
ohc_native_authority *ohc_start_device_platform_bind(ohc_start_device_platform *platform,
    const ohc_guard_provision_pins *pins,const ohc_private_stack_peer_identity *guard,
    uint64_t original_ns,int recovery_directory,ohc_private_stack_peer_identity *observer) {
    (void)platform;(void)pins;(void)guard;(void)original_ns;(void)recovery_directory;
    if(observer)*observer=(ohc_private_stack_peer_identity){0};
    return NULL;
}
void ohc_start_device_platform_close(ohc_start_device_platform *platform) {(void)platform;}
ohc_native_authority *ohc_native_authority_provision_guard_custody(const ohc_guard_exec_custody *custody) {
    (void)custody;return NULL;
}
