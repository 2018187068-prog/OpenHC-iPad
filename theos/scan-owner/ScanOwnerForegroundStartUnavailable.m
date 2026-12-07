#import "ScanOwnerForegroundMach.h"

/* Deployment has no sealed provisioning service yet. No lookup, helper
 * PING/PONG transport, ambient configuration, or test authority. */
dispatch_block_t ohc_foreground_request_original_start(OHCOriginalStartOffer offer) {
    offer(MACH_PORT_NULL,0,0,0,0,NULL,NULL,nil,OHC_START_ERROR_GENERIC);
    return ^{};
}
