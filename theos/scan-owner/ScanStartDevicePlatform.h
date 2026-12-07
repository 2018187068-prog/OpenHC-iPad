#ifndef OHC_SCAN_START_DEVICE_PLATFORM_H
#define OHC_SCAN_START_DEVICE_PLATFORM_H
#include "ScanFixedLauncherCustody.h"

/* Device policy link only. There is intentionally no implementation in the
 * unavailable package. Platform must verify idle/exclusive custody and retain
 * the exact authorized identity/profile without taking over any service yet. */
typedef struct ohc_start_device_platform ohc_start_device_platform;
typedef struct {
    uint8_t peer[32],profile[32];
    uint32_t width,height;
} ohc_start_device_profile;
ohc_start_device_platform *ohc_start_device_platform_pin(const ohc_start_trust_policy *,
    const audit_token_t *ui,ohc_start_device_profile *);
/* After direct Guard exec, prepare original transaction/authority/role issuer
 * for this sealed binding. Borrowed objects remain live until close. This
 * call must not change platform services. Guard's independently verified
 * observer and durable recovery fence govern service effects. The launcher
 * holds exclusive Start custody and lends the reserved directory for this
 * attempt. The resulting authority must return that same directory inode.
 * Use the exact Observer process identity established independently by
 * this transaction. Do not derive the pin from the transferred socket. */
ohc_native_authority *ohc_start_device_platform_bind(ohc_start_device_platform *,
    const ohc_guard_provision_pins *sealed,const ohc_private_stack_peer_identity *guard,uint64_t original_ns,
    int recovery_directory,int observer_channel,const ohc_private_stack_peer_identity *observer);
void ohc_start_device_platform_close(ohc_start_device_platform *);
#endif
