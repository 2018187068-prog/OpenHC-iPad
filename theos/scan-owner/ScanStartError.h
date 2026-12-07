#pragma once

/* Local presentation values; only the last two may cross Start IPC. */
typedef enum {
    OHC_START_ERROR_NONE=0,
    OHC_START_ERROR_GENERIC=1,
    OHC_START_ERROR_POLICY_MISSING=2,
    OHC_START_ERROR_CONFIGURATION_REJECTED=3,
    OHC_START_ERROR_RECOVERY_BACKEND_UNAVAILABLE=4,
} ohc_start_error;
