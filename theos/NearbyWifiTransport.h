#import <Foundation/Foundation.h>
#import <OpenHCBridge/OpenHCBridge.h>
#include "fe35-control-bridge.h"
@class OHCAppleSpeakerSink;
NS_ASSUME_NONNULL_BEGIN
/* Trusted injected network lifetime.
 * poll is nonblocking and returns nil until ready. After phone confirmation only, openListener
 * supplies a bound/listening IPv4 TCP socket matching config.carIp; it keeps ownership.
 * On the device this listener must already be scoped to the original hotspot
 * interface. Interface scoping alone says nothing about station association.
 * close must report actual cleanup certainty for its resources. The Demo's
 * independently journaled platform recovery is confirmed by the Guard, not here. */
@protocol OHCNearbyNetwork <NSObject>
- (nullable OHCBWifiNetworkConfig *)poll;
- (int)openListener;
/* Explicit transport association supplied by the trusted network owner. No deviceId/PONG
 * inference. A proxy fixture's actual loopback source differs from the advertised synthetic
 * phone address; a real provider must establish the supported target association separately. */
- (NSString *)acceptedPeerIPv4;
- (BOOL)close;
@optional
#ifdef OHC_DEMO_LOCAL_OWNER
/* Latest diagnostic sample. Zero means no stage is available. */
- (unsigned)demoReadinessStage;
#endif
/* Device phase boundary. Called once only after FE36 authentication and
 * private session-key handoff. May acquire the original network provider,
 * never renew the lease. Failure stops the same session before advertising. */
- (BOOL)beginAuthenticatedGeneration:(int64_t)generation deadline:(int64_t)deadline;
/* Required for the original Owner path. Pin the station MAC claimed on the original Bluetooth session.
 * Called before bootstrap authorization on the serialized worker. Verify the live station
 * separately in permitsNearbySocket and permitsSpeakerSocket. The claim grants no access. */
- (BOOL)bindReportedStationMAC:(NSString *)mac generation:(int64_t)generation deadline:(int64_t)deadline;
/* Required for the original Owner path. Independently revalidate the
 * FE36-bound network association for each borrowed connected socket. This
 * covers Nearby bootstrap (including after FIN) and DMSDP/HiSight endpoints.
 * This is a read-only, nonblocking check; matching an IPv4 alone is not proof.
 * No FD ownership or reentry. */
- (BOOL)permitsNearbySocket:(int)fd generation:(int64_t)generation deadline:(int64_t)deadline;
/* Required by original Owner preflight and for speaker playback, not implied
 * by acceptedPeerIPv4. Attest this
 * borrowed socket against the original authenticated network association.
 * Zero accepted incarnation / -1 FD tests whether that association is live
 * before accept. Zero ticket, empty session, zero handles asks whether this
 * association may advertise PCM. Nonblocking; no FD ownership or reentry. */
- (BOOL)permitsSpeakerSocket:(int)fd generation:(int64_t)generation deadline:(int64_t)deadline
    ticket:(int32_t)ticket dataSessionId:(NSString *)session listener:(int64_t)listener accepted:(int64_t)accepted;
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
/* Explicit PCM16 LE, 48 kHz stereo opt-in. The original owner supplies the sink
 * and audio-session policy before handoff. This transport owns a separate
 * same-peer listener/accepted socket and retires both with the audio ticket. */
- (BOOL)enableSpeakerPlayback:(OHCAppleSpeakerSink *)sink;
/* Before handoff only. The original owner requires the platform attestation
 * for bootstrap accept and every subsequent TCP/media turn. */
- (BOOL)requireOriginalNetworkAssociation;
/* The original owner can observe negotiation without staging an input event. */
- (BOOL)touchReadyForGeneration:(int64_t)generation deadline:(int64_t)deadline now:(int64_t)now;
/* Internal original-owner submission only, on its serialized executor. One
 * pending sample (DOWN=0/UP=1/MOVE=2); YES means staged, not sent. The original
 * authorized TCP worker alone consumes it; never retry a rejected sample. */
- (BOOL)stageTouchGeneration:(int64_t)generation deadline:(int64_t)deadline
    action:(int32_t)action x:(double)x y:(double)y now:(int64_t)now;
/* Accepted submissions settle once, asynchronously, after a complete original
 * socket write or terminal discard. Rejected submissions have no callback. */
- (BOOL)stageTouchGeneration:(int64_t)generation deadline:(int64_t)deadline
    action:(int32_t)action x:(double)x y:(double)y now:(int64_t)now
    completion:(void (^ _Nullable)(BOOL drained))completion;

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
