#import "ScanOwnerForeground.h"
#include "../mach-receipt-candidate/OwnerSessionReply.h"

NS_ASSUME_NONNULL_BEGIN
/* Internal bridge for an already provisioned original Start. No service lookup,
 * deadline derivation, or production issuer is supplied here. Inputs must come
 * from the trusted provisioning boundary, not the reply, caller UI or bundle.
 * `service` transfers one send uref on every outcome. Policy context is retained
 * until the bounded, non-reentrant policies can no longer run. Both policies
 * execute serially off main. Width/height are limits for the independently pinned
 * media profile the admission policy checks. Call and cancel on main; the
 * completion is deferred to main and suppressed after cancellation. */
dispatch_block_t ohc_foreground_connect_original_mach(mach_port_t service,
    uint64_t attempt,uint64_t deadlineNS,int width,int height,
    ohc_receipt_peer_policy issuer,ohc_owner_admission admission,id context,
    OHCScanOwnerConnectionCompletion completion);
NS_ASSUME_NONNULL_END
