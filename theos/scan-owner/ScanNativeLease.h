#ifndef OHC_SCAN_NATIVE_LEASE_H
#define OHC_SCAN_NATIVE_LEASE_H
#include "ScanNativeRecoveryCandidate.h"
/* Existing lease grammar requests work/cancellation only. COMPLETE/RESTORE
 * never establish native child exit, OFF, finalization or recovery success. */
bool ohc_native_lease_step(ohc_lease_guard *,const ohc_native_binding *,
    ohc_native_state,const ohc_lease_frame *,int64_t now,bool *stop);
#endif
