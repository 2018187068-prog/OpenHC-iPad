#import "ScanOwnerForeground.h"
#include "../mach-receipt-candidate/OwnerSessionReply.h"

NS_ASSUME_NONNULL_BEGIN
/* Sealed production source. Called on main, does not block; request and
 * effect authorization belong to the separate provisioner. The offer
 * transfers one service send uref even if delivered late; MACH_PORT_NULL
 * is a denial. The returned cancellation remains valid until actual UIKit
 * settlement, and revokes even an original transaction already offered.
 * It must not act on a different attempt. No UIKit-supplied pin or deadline. */
typedef void (^OHCOriginalStartOffer)(mach_port_t service,uint64_t attempt,uint64_t deadlineNS,
    int width,int height,ohc_receipt_peer_policy _Nullable issuer,
    ohc_owner_admission _Nullable admission,id _Nullable context,ohc_start_error failure);
dispatch_block_t ohc_foreground_request_original_start(OHCOriginalStartOffer offer);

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
