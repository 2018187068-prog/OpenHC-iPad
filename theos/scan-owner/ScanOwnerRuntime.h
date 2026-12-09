#import <Foundation/Foundation.h>
#import <OpenHCBridge/OpenHCBridge.h>
#include "ScanOwner.h"
#import "ScanLeaseAdapter.h"
#include "ScanOwnerOriginal.h"
#import "../Fe36AuthTransport.h"
#import "../NearbyWifiTransport.h"
NS_ASSUME_NONNULL_BEGIN
@class OHCAppleVideoSink;
@class OHCAppleSpeakerSink;
typedef void (^OHCScanOwnerKeySink)(uint64_t ownerGeneration, int64_t commonGeneration,
                                    int64_t incarnation, const uint8_t key[_Nonnull 16]);
typedef void (^OHCScanOwnerVideoResult)(uint64_t generation, uint64_t sequence,
                                        uint64_t decodedFrames, uint64_t enqueuedFrames,
                                        uint64_t displayedFrames, BOOL terminal);
/* Internal owner-to-foreground seam. A production implementation must be
 * constructed only from the trusted launch adapter's paired descriptors and
 * opaque binding; the public UI has no admission path. It carries compressed
 * access units and bounded reverse results, never keys or pixels. */
@protocol OHCScanOwnerVideoConsumer <OHCBHiSightVideoConsumer, NSObject>
- (BOOL)bindOwnerGeneration:(uint64_t)generation
                    deadline:(int64_t)deadline
          profileCommitment:(NSData *)profileCommitment;
- (void)revokeOwnerGeneration:(uint64_t)generation;
- (void)setOwnerResultHandler:(OHCScanOwnerVideoResult)handler;
@end
/* Trusted internal asynchronous adapter for the EXISTING Trial/guard contract.
 * No native device implementation is supplied or enabled. An implementation
 * must own the exclusive lock, immutable absolute guard deadline, sole heartbeat
 * and independent recovery actor. It must not block the owner executor or accept
 * UI paths/truth. All result blocks may run on any queue; deadlines fence them.
 * ScanProcessLeaseAdapter executes private-channel I/O; only its compile-time
 * fixture bootstrap is available. Deployment effects/launch remain disabled. */

/* Not installed, launched or wired to the demo/PING helper. One instance per
 * root owner process, not per caller. Internal root actor supplies config/lease;
 * endpoint carries only START/STOP/BACKGROUND. Production always denies START. */
@interface OHCScanOwnerRuntime : NSObject
- (instancetype)init NS_UNAVAILABLE;
- (instancetype)initWithConfig:(OHCBScanReceiverConfig *)config
                    bridgeInput:(const fe35_bridge_input *)input
                          lease:(id<OHCScanLeaseAdapter>)lease NS_DESIGNATED_INITIALIZER;
/* Trusted in-memory opt-in, before START, once per runtime. No endpoint/file/
 * environment loader. Nil/partial configuration rejects. Default initializer
 * retains explicit FE35-only behavior; no fabricated authentication success.
 * sink is synchronous on owner executor and must not reenter the runtime. */
- (BOOL)configureAuthentication:(OHCBFe36AuthConfig *)config trust:(id<OHCBTrustStore>)trust
    keySink:(OHCScanOwnerKeySink)sink;
/* Alternative opt-in, once before START. Retains original control/owner/lease until an owned
 * TCP boundary, then cleans up. No deployed provider and no encrypted TCP/media implementation.
 * boundary is borrowed synchronous inspection, NOT a transferred live-session lease. */
- (BOOL)configureContinuingAuthentication:(OHCBFe36AuthConfig *)config trust:(id<OHCBTrustStore>)trust
    network:(id<OHCNearbyNetwork>)network boundary:(OHCWifiBoundary)boundary;
/* Internal opt-in: accepted TCP remains on the same worker/owner/lease until Stop,
 * peer death, original expiry or protocol disconnect. No detached callback/key.
 * Nearby encrypted control only; DMSDP socket requests are explicitly rejected. */
- (BOOL)configureLiveAuthentication:(OHCBFe36AuthConfig *)config trust:(id<OHCBTrustStore>)trust
    network:(id<OHCNearbyNetwork>)network;
/* Internal H264-only candidate assembly, before START. Reuses the SAME auth,
 * network, generation, original absolute deadline and lease; no raw-key export.
 * The actual sink must belong to this process and an attached display layer.
 * Explicit touchInput opts into the trusted in-process submission method below.
 * Speaker playback requires separate configuration. The sink remains local to
 * this process and production caller admission remains separately enforced. */
- (BOOL)configureVideoAuthentication:(OHCBFe36AuthConfig *)config trust:(id<OHCBTrustStore>)trust
    network:(id<OHCNearbyNetwork>)network profile:(OHCBHiSightConfig *)profile
    sink:(OHCAppleVideoSink *)sink;
/* Source-grounded foreground route. The consumer must already own a connected
 * private descriptor pair and opaque profile commitment from the trusted
 * platform adapter. Passing a caller-created object does not authorize Start;
 * selfAuthId must match the original bounded bridge device_id, as for the
 * same-process sink route. This consistency check is not issuer authority.
 * Reject incomplete consumer adapters before retaining any configuration.
 * Production admission remains deny-by-default. */
- (BOOL)configureForegroundVideoAuthentication:(OHCBFe36AuthConfig *)config
    trust:(id<OHCBTrustStore>)trust network:(id<OHCNearbyNetwork>)network
    profile:(OHCBHiSightConfig *)profile
    profileCommitment:(NSData *)profileCommitment
    consumer:(id<OHCScanOwnerVideoConsumer>)consumer;
/* Optional 48 kHz stereo PCM playback for a configured live video session.
 * Original owner supplies the generation-bound sink and audio-session policy
 * before START. Audio shares the authenticated network and original deadline. */
- (BOOL)configureSpeakerPlayback:(OHCAppleSpeakerSink *)sink;
/* Trusted in-process input route for an explicitly touch-enabled profile.
 * Calls originate outside the owner executor. Uses the original foreground
 * generation/deadline, admits only after actual first-frame publication, and
 * stages on the serialized owner turn. An accepted submission settles once on
 * main after actual drain/discard and another owner-fence check. Rejection has
 * no callback. No endpoint admission is supplied here. */
- (BOOL)submitTouchGeneration:(uint64_t)generation deadline:(int64_t)deadline
    action:(int32_t)action x:(double)x y:(double)y
    completion:(void (^ _Nullable)(BOOL drained))completion;

/* Ownership of accepted fd transfers here. Nonblocking read, fresh kernel and
 * endpoint sampling each tick, fixed bounded grammar. No claimed identity. */
- (void)acceptConnectedDescriptor:(int)fd;
/* Private fixed-exec route, after complete config assembly. Consumes control
 * on every result, borrows media/lease for issuer role validation. No START
 * request is needed or admitted; original generation/deadline are retained. */
- (BOOL)startOriginalAuthority:(ohc_native_authority *)authority binding:(ohc_native_binding)binding
    control:(int)control media:(int)media lease:(int)lease;
#ifdef OHC_DEMO_LOCAL_OWNER
/* Internal Demo entry after fixed Guard exec. Consumes control and stack on
 * success or failure. Guard remains borrowed for the process lifetime. */
- (BOOL)startDemoGuardDescriptor:(int)guard control:(int)control
    stack:(int)stack binding:(ohc_video_binding)binding;
#endif
- (void)stopOriginal;
- (BOOL)originalCanExit;
/* Trusted recovery actor only; never exposed through endpoint grammar. */
- (void)observeVerifiedRecovery:(BOOL)verified generation:(uint64_t)generation;
/* Trusted internal scan/auth sink, serial off-main. Common generation belongs
 * to its retained session; the endpoint separately maps to the captured owner
 * fence. Never log QR/PIN. AUTH_HANDOFF is NOT completed authentication. */
@property(nonatomic, copy, nullable) void (^events)(NSArray<OHCBScanReceiverEvent *> *);
@property(nonatomic, copy, nullable) void (^clearPairing)(uint64_t generation);
@property(nonatomic, copy, nullable) void (^finished)(fe35_scan_completion, BOOL delegated);
/* Foreground client must close its connection on teardown. No force shutdown of
 * a running worker; self/binding/session retained through synchronous return. */
#ifdef OPENHC_SCAN_OWNER_TEST
- (void)acceptTestDescriptor:(int)fd evidence:(ohc_owner_peer)evidence;
@property(nonatomic, readonly) int testHandoffCount;
@property(nonatomic, readonly) int64_t testPublicationDeadline;
@property(nonatomic, readonly) BOOL testAwaitingRecovery;
@property(nonatomic, readonly) BOOL testRecoveryVerified;
@property(nonatomic, copy) void (^testNativeCallback)(NSString *kind);
#ifdef OPENHC_RECEIVER_OWNER_SIM_FIXTURE
@property(nonatomic) BOOL testWaitForReadyStop;
#endif
#endif
@end
NS_ASSUME_NONNULL_END
