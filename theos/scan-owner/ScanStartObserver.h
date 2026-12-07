#pragma once
#include "ScanNativeRecoveryCandidate.h"
#include "../mach-receipt-candidate/StartTrustPolicy.h"

/* Read-only baseline before handing custody to the Guard. */
ohc_native_presence ohc_start_observer_baseline(const ohc_start_trust_policy *, int64_t deadline);
