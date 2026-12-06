#import "ScanOwnerConfiguration.h"
#include "ScanLocalControllerIdentity.h"

OHCScanOwnerConfiguration *ohc_owner_configuration_from_identity_asset(
        ohc_native_binding original,const uint8_t *asset,size_t assetSize,NSString *localAddress,
        int64_t lifetimeMillis,id<OHCBTrustStore> trust,id<OHCNearbyNetwork> network,
        OHCBHiSightConfig *profile,NSData *profileCommitment) {
    if(!asset || !assetSize || assetSize>65536 || !localAddress || lifetimeMillis<=0 ||
       lifetimeMillis>OHC_LEASE_MAX_MS || !trust || !network || !profile ||
       profileCommitment.length!=sizeof(original.video.profile) ||
       memcmp(profileCommitment.bytes,original.video.profile,sizeof(original.video.profile)))return nil;
    ohc_config_record record={0};
    OHCBKotlinByteArray *encoded=nil,*bridge=nil;
    OHCScanOwnerConfiguration *result=nil;
    @try {
        OHCBKotlinByteArray *computed=[OHCBOwnerMediaProfile.shared commitmentProfile:profile];
        if((size_t)computed.size!=sizeof(original.video.profile))return nil;
        unsigned different=0;
        for(int32_t i=0;i<computed.size;i++)different|=(uint8_t)[computed getIndex:i]^original.video.profile[i];
        if(different)return nil;
        encoded=[OHCBKotlinByteArray arrayWithSize:(int32_t)assetSize];
        for(int32_t i=0;i<encoded.size;i++)[encoded setIndex:i value:(int8_t)asset[i]];
        OHCBOwnerReceiverIdentity *identity=[OHCBOwnerReceiverIdentity.companion parseAsset:encoded
            localAddress:localAddress lifetimeMillis:lifetimeMillis];
        bridge=[identity takeBridgeRecord];
        if(bridge.size<=0 || (size_t)bridge.size>sizeof(record.bytes))return nil;
        record.size=(size_t)bridge.size;
        for(int32_t i=0;i<bridge.size;i++)record.bytes[i]=(uint8_t)[bridge getIndex:i];
        result=ohc_owner_configuration_from_bridge_record(original,identity.receiver,record.bytes,record.size,
            identity.authentication,trust,network,profile,profileCommitment);
    } @catch(__unused NSException *exception) {result=nil;}
    @finally {
        for(int32_t i=0;i<encoded.size;i++)[encoded setIndex:i value:0];
        for(int32_t i=0;i<bridge.size;i++)[bridge setIndex:i value:0];
        fe35_bridge_input_wipe(&record,sizeof(record));
    }
    return result;
}
OHCScanOwnerConfiguration *ohc_owner_configuration_from_local_controller(
        ohc_native_binding original,const uint8_t *asset,size_t assetSize,
        int64_t lifetimeMillis,id<OHCBTrustStore> trust,id<OHCNearbyNetwork> network,
        OHCBHiSightConfig *profile,NSData *profileCommitment) {
    uint8_t address[6];
    if (!ohc_owner_read_local_bd_addr(address)) return nil;
    NSString *text=[NSString stringWithFormat:@"%02X:%02X:%02X:%02X:%02X:%02X",
        (unsigned)address[0],(unsigned)address[1],(unsigned)address[2],
        (unsigned)address[3],(unsigned)address[4],(unsigned)address[5]];
    fe35_bridge_input_wipe(address,sizeof(address));
    return ohc_owner_configuration_from_identity_asset(original,asset,assetSize,text,lifetimeMillis,
        trust,network,profile,profileCommitment);
}
