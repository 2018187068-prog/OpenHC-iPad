#ifndef OHC_OWNER_CONFIGURATION_GATE_H
#define OHC_OWNER_CONFIGURATION_GATE_H
#include "ScanNativeRecoveryCandidate.h"
/* Shared real snapshot validation before guard ARM/effects and owner assembly.
 * Consistency only; cannot construct authority or establish target facts. */
bool ohc_owner_configuration_preflight(ohc_native_authority *,const ohc_native_binding *,int64_t now);
/* Device Guard only. Check the provider before the Guard can arm; no service
 * or network mutation is allowed in this call. */
bool ohc_device_guard_network_preflight(const ohc_native_binding *);
bool ohc_device_guard_configuration_preflight(ohc_native_authority *,const ohc_native_binding *,int64_t now);
#endif
