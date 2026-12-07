#ifndef OHC_SCAN_FIXED_LAUNCHER_CUSTODY_H
#define OHC_SCAN_FIXED_LAUNCHER_CUSTODY_H
#include "ScanPrivateStackSessionCreate.h"
#include "ScanGuardExecBootstrap.h"
#include "../mach-receipt-candidate/StartIngressMach.h"
#include <mach/mach.h>

/* Single original Start from the sealed Mach ingress. No fallback provider.
 * `take` consumes one admitted request, using the kernel audit trailer (not
 * the message body) and already pinned profile, work deadline and attempt.
 * It leaves the two draft token fields zero. No native effects allowed yet. */
typedef struct ohc_device_start_ingress ohc_device_start_ingress;
ohc_device_start_ingress *ohc_device_start_ingress_take(const ohc_start_trust_policy *,
    ohc_guard_provision_pins *draft,uint32_t caller_trailer[8],uint64_t *original_ns,
    ohc_native_presence *bluetooth_baseline);
/* After direct Guard exec, complete only this ingress and form the original
 * lease and role issuer. No new lookup, caller, generation, or extension.
 * The ingress owns authority and all issuer sources until close. */
ohc_native_authority *ohc_device_start_ingress_finalize(ohc_device_start_ingress *,
    const ohc_guard_provision_pins *sealed,const ohc_private_stack_peer_identity *guard,
    ohc_private_stack_peer_identity *observer);
/* Mark before sending any Guard custody. Keep the durable reservation
 * until the original Guard has been reaped, even on an ambiguous transfer. */
int ohc_device_start_ingress_begin_guard_offer(ohc_device_start_ingress *,ohc_private_stack_session_pin *);
/* Send the single trusted offer only after the actual Guard imported the
 * original role bundle. The Owner grant is still gated on ACTIVE + ARM. */
bool ohc_device_start_ingress_offer(ohc_device_start_ingress *,mach_port_t grant_receive);
bool ohc_device_start_ingress_refuse(ohc_device_start_ingress *,ohc_start_error);
bool ohc_device_start_ingress_cancelled(ohc_device_start_ingress *);
void ohc_device_start_ingress_close(ohc_device_start_ingress *,bool guard_reaped);
/* Optional actual launcher entry. Requires explicit deployment linkage of the
 * sealed ingress and Guard provider. Never falls back to the prefilled pipe. */
bool ohc_fixed_launcher_run_exec_custody(void);
#endif
