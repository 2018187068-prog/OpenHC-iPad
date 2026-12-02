#import "ScanOwnerRuntime.h"
NS_ASSUME_NONNULL_BEGIN
/* Immutable issuer-owned snapshot. Construction/equality is consistency only,
 * never authority. Only acquire's separately linked sealed provider may select
 * target identity/key material, trust, network and source-grounded profile.
 * The provider supplies the selected profile's opaque commitment with the
 * profile; it must not echo the requested binding to fill missing evidence.
 * No environment/file/endpoint parser or default target config exists. */
@interface OHCScanOwnerConfiguration : NSObject
- (instancetype)init NS_UNAVAILABLE;
- (instancetype)initWithBinding:(ohc_native_binding)binding receiver:(OHCBScanReceiverConfig *)receiver
    input:(fe35_bridge_input)input authentication:(OHCBFe36AuthConfig *)authentication
    trust:(id<OHCBTrustStore>)trust network:(id<OHCNearbyNetwork>)network
    profile:(OHCBHiSightConfig *)profile profileCommitment:(nullable NSData *)commitment
    runDirectory:(NSString *)directory;
@property(nonatomic,readonly) ohc_native_binding binding;
@property(nonatomic,readonly) fe35_bridge_input input;
@property(nonatomic,strong,readonly) OHCBScanReceiverConfig *receiver;
@property(nonatomic,strong,readonly) OHCBFe36AuthConfig *authentication;
@property(nonatomic,strong,readonly) id<OHCBTrustStore> trust;
@property(nonatomic,strong,readonly) id<OHCNearbyNetwork> network;
@property(nonatomic,strong,readonly) OHCBHiSightConfig *profile;
@property(nonatomic,copy,readonly,nullable) NSData *profileCommitment;
@property(nonatomic,copy,readonly) NSString *runDirectory;
@end
/* Reusable bounded v1 record-to-snapshot adapter. The authorized provider must
 * independently supply every non-record field and issuance binding. This
 * parser/constructor does not mint or prove authority; caller owns and clears
 * record storage. Returns nil with no partial snapshot on malformed input. */
OHCScanOwnerConfiguration * _Nullable ohc_owner_configuration_from_bridge_record(
    ohc_native_binding binding,OHCBScanReceiverConfig * _Nullable receiver,const uint8_t *record,size_t recordSize,
    OHCBFe36AuthConfig * _Nullable authentication,id<OHCBTrustStore> _Nullable trust,
    id<OHCNearbyNetwork> _Nullable network,OHCBHiSightConfig * _Nullable profile,
    NSData * _Nullable profileCommitment,NSString * _Nullable runDirectory);
OHCScanOwnerConfiguration * _Nullable ohc_owner_configuration_acquire(ohc_native_authority *,const ohc_native_binding *);
OHCScanOwnerConfiguration * _Nullable ohc_owner_configuration_checked(ohc_native_authority *,const ohc_native_binding *,int64_t now);
/* Consumes all three descriptors on every result; returns a configured AND
 * started original runtime. No lease/network/native effects on missing config.
 * The original independent guard already owns takeover and durable recovery. */
OHCScanOwnerRuntime * _Nullable ohc_owner_assemble(ohc_native_authority *,int control,int media,int lease);
NS_ASSUME_NONNULL_END
