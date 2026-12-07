#import "ScanOwnerConfiguration.h"
#import "ScanOwnerProtectedTrust.h"
#import "ScanDeviceNearbyNetwork.h"
#include "ScanOwnerExecConfig.h"
#include "ScanLeaseChannel.h"
#include <syslog.h>

#ifndef OHC_START_KEYCHAIN_ACCESS_GROUP
#define OHC_START_KEYCHAIN_ACCESS_GROUP ""
#endif

OHCScanOwnerConfiguration *ohc_owner_configuration_acquire(ohc_native_authority *authority,
        const ohc_native_binding *original) {
    uint8_t digest[OHC_START_CONFIG_DIGEST_SIZE];
    if(!ohc_device_owner_config_digest(authority,original,digest))return nil;
    const int64_t started=ohc_lease_now();
    if(started<0 || original->launch.deadline<=started)return nil;
    NSString *accessGroup=@OHC_START_KEYCHAIN_ACCESS_GROUP;
    if(!accessGroup.length)return nil;
    id<OHCNearbyNetwork> network=ohc_device_nearby_network(original);
    if(!ohc_device_nearby_network_interface(network)) {
        syslog(LOG_ERR,"OPENHC_START_OWNER_NEARBY_NETWORK_UNAVAILABLE");
        return nil;
    }
    const int64_t networkChecked=ohc_lease_now();
    if(networkChecked<started || networkChecked>=original->launch.deadline)return nil;
    id<OHCBTrustStore> trust=ohc_owner_open_device_trust();
    const int64_t checked=ohc_lease_now();
    if(!trust || checked<networkChecked || checked>=original->launch.deadline)return nil;
    /* This independently verifies the installed policy and asset and derives
     * the local receiver/FE36 state. The outer gate still consumes and compares
     * the Guard-owned exact v1 record before returning a usable snapshot. */
    return ohc_owner_configuration_from_keychain(*original,accessGroup,digest,OHC_LEASE_MAX_MS,
        trust,network,nil,nil);
}
