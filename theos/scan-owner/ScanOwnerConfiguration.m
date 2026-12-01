#import "ScanOwnerConfiguration.h"
#include "ScanOwnerConfigurationGate.h"
#include "ScanRecoveryJournal.h"
#include <limits.h>
#include <string.h>
@implementation OHCScanOwnerConfiguration
- (instancetype)initWithBinding:(ohc_native_binding)binding receiver:(OHCBScanReceiverConfig *)receiver
    input:(fe35_bridge_input)input authentication:(OHCBFe36AuthConfig *)authentication
    trust:(id<OHCBTrustStore>)trust network:(id<OHCNearbyNetwork>)network
    profile:(OHCBHiSightConfig *)profile profileCommitment:(NSData *)commitment
    runDirectory:(NSString *)directory {
    if((self=[super init])) {
        _binding=binding;_receiver=receiver;_input=input;_authentication=authentication;
        _trust=trust;_network=network;_profile=profile;_profileCommitment=[commitment copy];
        _runDirectory=[directory copy];
    }return self;
}
- (void)dealloc {
    volatile unsigned char *bytes=(volatile unsigned char *)&_input;
    for(size_t i=0;i<sizeof(_input);i++)bytes[i]=0;
}
@end
OHCScanOwnerConfiguration *ohc_owner_configuration_checked(ohc_native_authority *a,
        const ohc_native_binding *binding,int64_t now) {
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
                config.authentication && config.trust && config.network && config.profile &&
                commitment.length==sizeof(binding->video.profile) &&
                !memcmp(commitment.bytes,binding->video.profile,sizeof(binding->video.profile)) &&
                config.runDirectory.length && config.receiver.lifetimeMillis>0 &&
                config.receiver.lifetimeMillis<=OHC_LEASE_MAX_MS &&
                binding->launch.deadline-now<=config.receiver.lifetimeMillis &&
                fe35_bridge_input_shape_valid(&input) &&
                [config.authentication.selfAuthId isEqualToString:[NSString stringWithUTF8String:input.device_id]] &&
                config.profile.videoWidth>0 && config.profile.videoHeight>0 &&
                !config.profile.touchInput && !config.profile.keyInput &&
                !config.profile.mediaKeyInput && !config.profile.textInput;
            /* Acquisition can outlive its authority binding. Refuse before
             * the guard takes the lease descriptor or opens the journal. */
            if(valid)valid=ohc_native_authority_binding(a,&fresh) && ohc_native_bindings_equal(binding,&fresh);
        }
    } @catch(__unused NSException *exception) {valid=NO;}
    volatile unsigned char *bytes=(volatile unsigned char *)&input;
    for(size_t i=0;i<sizeof(input);i++)bytes[i]=0;
    return valid?config:nil;
}
bool ohc_owner_configuration_preflight(ohc_native_authority *a,const ohc_native_binding *b,int64_t now) {
    @autoreleasepool {return ohc_owner_configuration_checked(a,b,now)!=nil;}
}
