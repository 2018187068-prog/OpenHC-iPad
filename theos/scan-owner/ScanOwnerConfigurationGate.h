#ifndef OHC_OWNER_CONFIGURATION_GATE_H
#define OHC_OWNER_CONFIGURATION_GATE_H
#include "ScanNativeRecoveryCandidate.h"
/* Shared real snapshot validation before guard ARM/effects and owner assembly.
 * Consistency only; cannot construct authority or establish target facts. */
bool ohc_owner_configuration_preflight(ohc_native_authority *,const ohc_native_binding *,int64_t now);
/* Guard checks the authenticated receiver record before release; Nearby
 * service admission is separate and follows FE36. */
bool ohc_device_guard_configuration_preflight(ohc_native_authority *,const ohc_native_binding *,int64_t now);
#endif
