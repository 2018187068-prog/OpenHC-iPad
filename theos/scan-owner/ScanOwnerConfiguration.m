#import "ScanOwnerConfiguration.h"
#include "ScanOwnerConfigurationGate.h"
#include "ScanRecoveryJournal.h"
#include <limits.h>
#include <string.h>
@implementation OHCScanOwnerConfiguration
- (instancetype)initWithBinding:(ohc_native_binding)binding receiver:(OHCBScanReceiverConfig *)receiver
    input:(fe35_bridge_input)input authentication:(OHCBFe36AuthConfig *)authentication
    trust:(id<OHCBTrustStore>)trust network:(id<OHCNearbyNetwork>)network
    profile:(OHCBHiSightConfig *)profile runDirectory:(NSString *)directory {
    if((self=[super init])) {
        _binding=binding;_receiver=receiver;_input=input;_authentication=authentication;
        _trust=trust;_network=network;_profile=profile;_runDirectory=[directory copy];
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
            valid=ohc_native_bindings_equal(binding,&supplied) && config.receiver &&
                config.authentication && config.trust && config.network && config.profile &&
                config.runDirectory.length && config.receiver.lifetimeMillis>0 &&
                config.receiver.lifetimeMillis<=OHC_LEASE_MAX_MS &&
                binding->launch.deadline-now<=config.receiver.lifetimeMillis &&
                memchr(input.device_id,0,sizeof(input.device_id)) && input.device_id[0] &&
                input.root_key_size && input.root_key_size<=sizeof(input.root_key) &&
                input.const_a_size && input.const_a_size<=sizeof(input.const_a) &&
                input.const_b_size && input.const_b_size<=sizeof(input.const_b) &&
                [config.authentication.selfAuthId isEqualToString:[NSString stringWithUTF8String:input.device_id]] &&
                config.profile.videoWidth>0 && config.profile.videoHeight>0 &&
                !config.profile.touchInput && !config.profile.keyInput &&
                !config.profile.mediaKeyInput && !config.profile.textInput;
        }
    } @catch(__unused NSException *exception) {valid=NO;}
    volatile unsigned char *bytes=(volatile unsigned char *)&input;
    for(size_t i=0;i<sizeof(input);i++)bytes[i]=0;
    return valid?config:nil;
}
bool ohc_owner_configuration_preflight(ohc_native_authority *a,const ohc_native_binding *b,int64_t now) {
    @autoreleasepool {return ohc_owner_configuration_checked(a,b,now)!=nil;}
}
