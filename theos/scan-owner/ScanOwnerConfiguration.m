#import "ScanOwnerConfiguration.h"
#include "ScanOwnerConfigurationGate.h"
#include "ScanPrivateDescriptors.h"
#include "ScanRecoveryJournal.h"
#include <limits.h>
#include <string.h>
@implementation OHCScanOwnerConfiguration
- (instancetype)initWithBinding:(ohc_native_binding)binding receiver:(OHCBScanReceiverConfig *)receiver
    input:(fe35_bridge_input)input authentication:(OHCBFe36AuthConfig *)authentication
    trust:(id<OHCBTrustStore>)trust network:(id<OHCNearbyNetwork>)network
    profile:(OHCBHiSightConfig *)profile profileCommitment:(NSData *)commitment {
    if((self=[super init])) {
        _binding=binding;_receiver=receiver;_input=input;_authentication=authentication;
        _trust=trust;_network=network;_profile=profile;_profileCommitment=[commitment copy];
    }return self;
}
- (void)dealloc {
    volatile unsigned char *bytes=(volatile unsigned char *)&_input;
    for(size_t i=0;i<sizeof(_input);i++)bytes[i]=0;
}
@end
OHCScanOwnerConfiguration *ohc_owner_configuration_from_bridge_record(ohc_native_binding binding,
        OHCBScanReceiverConfig *receiver,const uint8_t *record,size_t recordSize,
        OHCBFe36AuthConfig *authentication,id<OHCBTrustStore> trust,id<OHCNearbyNetwork> network,
        OHCBHiSightConfig *profile,NSData *profileCommitment) {
    fe35_bridge_input input={0};OHCScanOwnerConfiguration *config=nil;
    if(recordSize<=FE35_BRIDGE_INPUT_MAX && fe35_bridge_input_decode(record,recordSize,&input) &&
       receiver && authentication && trust && network && profile && profileCommitment) {
        @try {config=[[OHCScanOwnerConfiguration alloc] initWithBinding:binding receiver:receiver input:input
            authentication:authentication trust:trust network:network profile:profile
            profileCommitment:profileCommitment];}
        @catch(__unused NSException *exception) {config=nil;}
    }
    volatile unsigned char *bytes=(volatile unsigned char *)&input;
    for(size_t i=0;i<sizeof(input);i++)bytes[i]=0;
    return config;
}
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
OHCScanOwnerConfiguration *ohc_owner_configuration_from_owned_bridge_fd(ohc_native_binding original,
        int fd,ohc_config_clock clock,void *clockContext,OHCBScanReceiverConfig *receiver,
        OHCBFe36AuthConfig *authentication,id<OHCBTrustStore> trust,id<OHCNearbyNetwork> network,
        OHCBHiSightConfig *profile,NSData *profileCommitment,
        ohc_config_read_evidence *evidence) {
    ohc_config_record record;
    const bool connectedStream=ohc_private_connected_stream(fd);
    if(!ohc_config_record_read_owned_evidence(fd,original.launch.deadline,
            connectedStream?clock:NULL,clockContext,&record,evidence))return nil;
    @try {
        return ohc_owner_configuration_from_bridge_record(original,receiver,record.bytes,record.size,
            authentication,trust,network,profile,profileCommitment);
    } @finally {fe35_bridge_input_wipe(&record,sizeof(record));}
}
static BOOL same_bridge_input(const fe35_bridge_input *input,const fe35_bridge_input *checked) {
    if(!fe35_bridge_input_shape_valid(checked) || strcmp(input->device_id,checked->device_id) ||
       input->root_key_size!=checked->root_key_size)return NO;
    unsigned different=0;
    for(size_t i=0;i<input->root_key_size;i++)
        different|=(input->root_key[i]^checked->root_key[i]) |
            (input->const_a[i]^checked->const_a[i]) | (input->const_b[i]^checked->const_b[i]);
    return !different;
}
/* Check the interface without polling, opening, or closing the provider. */
static BOOL network_interface_available(id<OHCNearbyNetwork> network) {
    return [network respondsToSelector:@selector(poll)] &&
        [network respondsToSelector:@selector(openListener)] &&
        [network respondsToSelector:@selector(acceptedPeerIPv4)] &&
        [network respondsToSelector:@selector(permitsNearbySocket:generation:deadline:)] &&
        [network respondsToSelector:@selector(permitsSpeakerSocket:generation:deadline:ticket:dataSessionId:listener:accepted:)] &&
        [network respondsToSelector:@selector(close)];
}
static OHCScanOwnerConfiguration *configuration_checked(ohc_native_authority *a,
        const ohc_native_binding *binding,int64_t now,bool owner,fe35_bridge_input *checked) {
    fe35_bridge_input_wipe(checked,sizeof(*checked));
    if(!a || !binding || now<0 || binding->launch.generation>INT64_MAX ||
       binding->launch.deadline<=now || binding->launch.deadline-now>OHC_LEASE_MAX_MS)return nil;
    ohc_native_binding fresh;
    if(!ohc_native_authority_binding(a,&fresh) || !ohc_native_bindings_equal(binding,&fresh))return nil;
    ohc_recovery_record record={.binding=*binding,.sequence=1};record.guard_incarnation[0]=1;
    uint8_t encoded[OHC_RECOVERY_RECORD_SIZE];if(!ohc_recovery_record_encode(&record,encoded))return nil;
    OHCScanOwnerConfiguration *config=nil;fe35_bridge_input input={0};BOOL valid=NO;
    @try {
        config=ohc_owner_configuration_acquire(a,binding);
        if(config) {
            ohc_native_binding supplied=config.binding;input=config.input;
            NSData *commitment=config.profileCommitment;
            valid=ohc_native_bindings_equal(binding,&supplied) && config.receiver &&
                config.authentication && config.trust && network_interface_available(config.network) && config.profile &&
                commitment.length==sizeof(binding->video.profile) &&
                !memcmp(commitment.bytes,binding->video.profile,sizeof(binding->video.profile)) &&
                config.receiver.lifetimeMillis>0 &&
                config.receiver.lifetimeMillis<=OHC_LEASE_MAX_MS &&
                binding->launch.deadline-now<=config.receiver.lifetimeMillis &&
                fe35_bridge_input_shape_valid(&input) &&
                [config.authentication.selfAuthId isEqualToString:[NSString stringWithUTF8String:input.device_id]] &&
                config.profile.videoWidth>0 && config.profile.videoHeight>0 &&
                config.profile.touchInput && !config.profile.keyInput &&
                !config.profile.mediaKeyInput && !config.profile.textInput;
            /* Acquisition can outlive its authority binding. Refuse before
             * the guard takes the lease descriptor or opens the journal. */
            if(valid)valid=ohc_native_authority_binding(a,&fresh) && ohc_native_bindings_equal(binding,&fresh);
        }
    } @catch(__unused NSException *exception) {valid=NO;}
    @try {
        if(valid || owner) {
            bool held=ohc_owner_configuration_custody(a,binding,owner,valid?&input:NULL,checked);
            valid=valid && held && same_bridge_input(&input,checked) &&
                ohc_native_authority_binding(a,&fresh) && ohc_native_bindings_equal(binding,&fresh);
        }
    } @catch(__unused NSException *exception) {valid=NO;}
    volatile unsigned char *bytes=(volatile unsigned char *)&input;
    for(size_t i=0;i<sizeof(input);i++)bytes[i]=0;
    if(!valid)fe35_bridge_input_wipe(checked,sizeof(*checked));
    return valid?config:nil;
}
OHCScanOwnerConfiguration *ohc_owner_configuration_take(ohc_native_authority *a,
        const ohc_native_binding *b,int64_t now,fe35_bridge_input *checked) {
    return configuration_checked(a,b,now,true,checked);
}
bool ohc_owner_configuration_preflight(ohc_native_authority *a,const ohc_native_binding *b,int64_t now) {
    @autoreleasepool {
        fe35_bridge_input checked;
        bool ready=configuration_checked(a,b,now,false,&checked)!=nil;
        fe35_bridge_input_wipe(&checked,sizeof(checked));return ready;
    }
}
