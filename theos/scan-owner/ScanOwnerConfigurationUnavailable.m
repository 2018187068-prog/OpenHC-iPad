#import "ScanOwnerConfiguration.h"
/* Full deployment configuration is unavailable while the trusted network
 * and media profile providers are missing. */
OHCScanOwnerConfiguration *ohc_owner_configuration_acquire(ohc_native_authority *a,const ohc_native_binding *b) {
    (void)a;(void)b;return nil;
}
#if !defined(OHC_GUARD_EXEC_CUSTODY) && !defined(OHC_OWNER_EXEC_IMPORT)
bool ohc_owner_configuration_custody(ohc_native_authority *a,const ohc_native_binding *b,
        bool owner,const fe35_bridge_input *offered,fe35_bridge_input *checked) {
    (void)a;(void)b;(void)owner;(void)offered;
    fe35_bridge_input_wipe(checked,sizeof(*checked));return false;
}
#endif
