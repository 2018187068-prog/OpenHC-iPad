#import <Foundation/Foundation.h>
#import <OpenHCBridge/OpenHCBridge.h>
#include "fe35-control-bridge.h"
NS_ASSUME_NONNULL_BEGIN
/* Trusted injected network lifetime. No production implementation/loader is supplied.
 * poll is nonblocking and returns nil until ready. After phone confirmation only, openListener
 * supplies a bound/listening IPv4 TCP socket matching config.carIp; it keeps ownership.
 * close must be idempotent and report actual cleanup certainty, not merely that it was called. */
@protocol OHCNearbyNetwork <NSObject>
- (nullable OHCBWifiNetworkConfig *)poll;
- (int)openListener;
/* Explicit transport association supplied by the trusted network owner. No deviceId/PONG
 * inference. A proxy fixture's actual loopback source differs from the advertised synthetic
 * phone address; a real provider must establish the supported target association separately. */
- (NSString *)acceptedPeerIPv4;
- (BOOL)close;
@end
/* Borrowed TCP/key boundary on owner executor. No ownership/lease escapes. Return YES only if
 * the boundary was consumed synchronously. The C worker closes TCP at the end of this slice.
 * This borrowed boundary never enables the live ReceiverSession setup slice. */
typedef BOOL (^OHCWifiBoundary)(uint64_t, int64_t, int64_t, int, const uint8_t key[_Nonnull 16]);
/* Existing owner supplies a previously authorized, independently verified listener
 * incarnation; no socket is created or accepted by this interface. A positive
 * return fills both outputs; NO denies this ticket and transfers nothing. Keep
 * the listener in custody until release, including after SETUP completion.
 * Callbacks run under the transport lock: no reentry or executor hops. */
@protocol OHCNearbySpeakerSetupProvider <OHCBNearbySpeakerSetupPermission>
- (BOOL)claimSpeakerListenerGeneration:(int64_t)generation connection:(int64_t)connection
    deadline:(int64_t)deadline ticket:(int32_t)ticket port:(int32_t *)port handle:(int64_t *)handle;
- (BOOL)releaseSpeakerListener:(int64_t)handle;
@end
@interface OHCNearbyWifiTransport : NSObject
- (instancetype)initWithNetwork:(id<OHCNearbyNetwork>)network
    accept:(BOOL (^)(OHCNearbyWifiTransport *,int,int64_t))accept;
- (BOOL)handoffGeneration:(int64_t)generation deadline:(int64_t)deadline;
- (BOOL)storeKey:(const uint8_t [_Nonnull 16])key;
/* Before handoff only. Live mode denies deliverTo and consumes key privately;
 * each tcp_step revalidates through the original serialized owner accept block.
 * Exact DMSDP business20/channel3 requests may open worker-owned session/control
 * listeners. No service/media capability or production network provider is supplied. */
- (BOOL)enableLiveControl:(const fe35_bridge_input *)input receiverConfig:(OHCBScanReceiverConfig *)config;
/* Optional actual sink with explicit verified limits, before handoff only.
 * closeSink must close that same consumer synchronously, including background /
 * owner revocation. No production caller/default profile is supplied. */
- (BOOL)enableHiSight:(OHCBHiSightConfig *)config consumer:(id<OHCBHiSightVideoConsumer>)consumer
    closeSink:(void (^)(void))closeSink;
/* Explicit setup-only opt-in before handoff. No production provider or audio
 * disposition; even successful SETUP cannot admit an audio connection. */
- (BOOL)enableSpeakerSetup:(id<OHCNearbySpeakerSetupProvider>)provider;
/* Internal original-owner submission only, on its serialized executor. One
 * pending sample (DOWN=0/UP=1/MOVE=2); YES means staged, not sent. The original
 * authorized TCP worker alone consumes it; never retry a rejected sample. */
- (BOOL)stageTouchGeneration:(int64_t)generation deadline:(int64_t)deadline
    action:(int32_t)action x:(double)x y:(double)y now:(int64_t)now;
- (BOOL)deliverTo:(OHCWifiBoundary)sink owner:(uint64_t)owner descriptor:(int)fd;
- (fe35_wifi_transport)binding;
- (void)revoke;
- (BOOL)cancel;
#ifdef OPENHC_SCAN_UI_TEST
/* Read-only observation of real descriptors/state, absent from production.
 * No readiness, deadline, socket result or protocol event can be injected. */
- (NSDictionary<NSString *, id> *)testSocketState;
- (void)testSetSpeakerWriteBlocked:(BOOL)blocked maximumBytes:(NSUInteger)maximumBytes;
#endif
@end
NS_ASSUME_NONNULL_END
