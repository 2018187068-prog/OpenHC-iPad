#import "ScanOwnerConfiguration.h"
/* Unconditional deployment provider, separate from executable test authority.
 * Missing target-derived identity/constants, authentic trust/caller/config
 * provenance, network ownership and peer/profile commitments remain gates. */
OHCScanOwnerConfiguration *ohc_owner_configuration_acquire(ohc_native_authority *a,const ohc_native_binding *b) {
    (void)a;(void)b;return nil;
}
