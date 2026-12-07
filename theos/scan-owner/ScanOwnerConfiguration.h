#import "ScanOwnerRuntime.h"
#include "ScanConfigRecordFD.h"
NS_ASSUME_NONNULL_BEGIN
/* Immutable issuer-owned snapshot. Construction/equality is consistency only,
 * never authority. Only acquire's separately linked sealed provider may select
 * target identity/key material, trust, network and source-grounded profile.
 * The provider supplies the selected profile's opaque commitment with the
 * profile; it must not echo the requested binding to fill missing evidence.
 * No environment/file/endpoint parser or default target config exists.
 * The original worker and recovery use authenticated descriptors, not run paths. */
@interface OHCScanOwnerConfiguration : NSObject
- (instancetype)init NS_UNAVAILABLE;
- (instancetype)initWithBinding:(ohc_native_binding)binding receiver:(OHCBScanReceiverConfig *)receiver
    input:(fe35_bridge_input)input authentication:(OHCBFe36AuthConfig *)authentication
    trust:(id<OHCBTrustStore>)trust network:(id<OHCNearbyNetwork>)network
    profile:(OHCBHiSightConfig *)profile profileCommitment:(nullable NSData *)commitment;
@property(nonatomic,readonly) ohc_native_binding binding;
@property(nonatomic,readonly) fe35_bridge_input input;
@property(nonatomic,strong,readonly) OHCBScanReceiverConfig *receiver;
@property(nonatomic,strong,readonly) OHCBFe36AuthConfig *authentication;
@property(nonatomic,strong,readonly) id<OHCBTrustStore> trust;
@property(nonatomic,strong,readonly) id<OHCNearbyNetwork> network;
@property(nonatomic,strong,readonly) OHCBHiSightConfig *profile;
@property(nonatomic,copy,readonly,nullable) NSData *profileCommitment;
@end
/* Reusable bounded v1 record-to-snapshot adapter. The authorized provider must
 * independently supply every non-record field and issuance binding. This
 * parser/constructor does not mint or prove authority; caller owns and clears
 * record storage. Returns nil with no partial snapshot on malformed input. */
OHCScanOwnerConfiguration * _Nullable ohc_owner_configuration_from_bridge_record(
    ohc_native_binding binding,OHCBScanReceiverConfig * _Nullable receiver,const uint8_t *record,size_t recordSize,
    OHCBFe36AuthConfig * _Nullable authentication,id<OHCBTrustStore> _Nullable trust,
    id<OHCNearbyNetwork> _Nullable network,OHCBHiSightConfig * _Nullable profile,
    NSData * _Nullable profileCommitment);
/* One coherent immutable configuration from an already authenticated issuer's
 * asset, independently observed address, and pinned network/profile/trust.
 * Borrows asset bytes; does not open a path, issue a grant, or prove custody. */
OHCScanOwnerConfiguration * _Nullable ohc_owner_configuration_from_identity_asset(
    ohc_native_binding original,const uint8_t *asset,size_t assetSize,NSString *localAddress,
    int64_t lifetimeMillis,id<OHCBTrustStore> trust,id<OHCNearbyNetwork> network,
    OHCBHiSightConfig *profile,NSData *profileCommitment);
/* Target-only factory. Reads the local controller's device-tree address;
 * neither an address supplied by the UI nor a powered radio is required.
 * This function still requires trusted custody, profile, and providers. */
OHCScanOwnerConfiguration * _Nullable ohc_owner_configuration_from_local_controller(
    ohc_native_binding original,const uint8_t *asset,size_t assetSize,
    int64_t lifetimeMillis,id<OHCBTrustStore> trust,id<OHCNearbyNetwork> network,
    OHCBHiSightConfig *profile,NSData *profileCommitment);
/* Sealed source for the receiver identity. The platform must retain the
 * signed asset commitment and the entitled access group independently of IPC. */
OHCScanOwnerConfiguration * _Nullable ohc_owner_configuration_from_keychain(
    ohc_native_binding original,NSString *accessGroup,const uint8_t *expectedDigest,
    int64_t lifetimeMillis,id<OHCBTrustStore> trust,id<OHCNearbyNetwork> network,
    OHCBHiSightConfig * _Nullable profile,NSData * _Nullable profileCommitment);
/* Consumes an exclusive, issuer-selected AF_UNIX stream FD on every result.
 * The issuer authenticates the role, original binding, and other fields,
 * and queues the complete record and EOF before transfer. This is only the
 * receive/construct step; Guard and Owner still use the separate custody gate. */
OHCScanOwnerConfiguration * _Nullable ohc_owner_configuration_from_owned_bridge_fd(
    ohc_native_binding original,int fd,ohc_config_clock clock,void * _Nullable clockContext,
    OHCBScanReceiverConfig * _Nullable receiver,OHCBFe36AuthConfig * _Nullable authentication,
    id<OHCBTrustStore> _Nullable trust,id<OHCNearbyNetwork> _Nullable network,
    OHCBHiSightConfig * _Nullable profile,NSData * _Nullable profileCommitment,
    ohc_config_read_evidence * _Nullable evidence);
OHCScanOwnerConfiguration * _Nullable ohc_owner_configuration_acquire(ohc_native_authority *,const ohc_native_binding *);
/* Separately linked issuer custody. The issuer authenticates the original
 * role and binding independently of the offer. It must sample its own fresh
 * monotonic clock before a successful state transition and before releasing
 * held bytes, against the original deadline. Gate entry time is not authority.
 * Guard verifies the offer against the pin; Owner consumes the Guard-checked
 * record even on mismatch (a NULL offer requests refusal). Output is decoded
 * from the held record, never echoed from the offer. Other configuration
 * objects still require independent issuer provenance. */
bool ohc_owner_configuration_custody(ohc_native_authority *,const ohc_native_binding *,
    bool owner,const fe35_bridge_input * _Nullable offered,fe35_bridge_input *checked);
OHCScanOwnerConfiguration * _Nullable ohc_owner_configuration_take(ohc_native_authority *,
    const ohc_native_binding *,int64_t now,fe35_bridge_input *checked);
/* Consumes all three descriptors on every result; returns a configured AND
 * started original runtime. No lease/network/native effects on missing config.
 * The original independent guard already owns takeover and durable recovery. */
OHCScanOwnerRuntime * _Nullable ohc_owner_assemble(ohc_native_authority *,int control,int media,int lease);
NS_ASSUME_NONNULL_END
