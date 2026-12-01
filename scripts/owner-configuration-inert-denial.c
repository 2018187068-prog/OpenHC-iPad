/* Test-executable link only, for portable native deployment-denial probes.
 * Actual candidate package links ScanOwnerConfiguration.m and its separate
 * unavailable config issuer, never this stub. */
#include "../theos/scan-owner/ScanOwnerConfigurationGate.h"
bool ohc_owner_configuration_preflight(ohc_native_authority *a,const ohc_native_binding *b,int64_t n) {
    (void)a;(void)b;(void)n;return false;
}
