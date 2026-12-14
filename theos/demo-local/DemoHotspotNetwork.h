#pragma once
#include "DemoNetworkInput.h"

#define DEMO_HOTSPOT_DISCOVERY_FIRST_MS 800
#define DEMO_HOTSPOT_DISCOVERY_INTERVAL_MS 5000

/* A zero slot carries no Guard grant (including borrowed hotspots).
 * A late poll uses the due slot once, without re-basing on authentication.
 * Consume the slot before the call, including when the call fails. */
static inline bool demo_hotspot_discovery_due(int64_t now,int64_t deadline,int64_t *scheduled) {
    if(*scheduled<=0 || now<*scheduled || now>=deadline)return false;
    *scheduled=now+DEMO_HOTSPOT_DISCOVERY_INTERVAL_MS;
    return true;
}

/* Match the Nearby connection string grammar before an effect. The Owner
 * additionally decodes UTF-8. Reject wrapping quotes rather than advertise a
 * different SSID (WifiConnectionInfo strips them). */
static inline bool demo_hotspot_credentials_valid(const demo_network_input *in) {
    if(!demo_network_valid(in) || in->state!=DEMO_NETWORK_CONFIGURED || in->passphrase_len<8 ||
       (in->name_len>=2 && in->name[0]=='"' && in->name[in->name_len-1]=='"'))return false;
    for(unsigned i=0;i<in->name_len;i++) {
        uint8_t c=in->name[i];
        if(c<' ' || c==0x7f || (c=='#' && i && in->name[i-1]=='#'))return false;
    }
    for(unsigned i=0;i<in->passphrase_len;i++) {
        uint8_t c=in->passphrase[i];
        if(c<' ' || c>'~' || (c=='#' && i && in->passphrase[i-1]=='#'))return false;
        if(in->passphrase_len==64 && !((c>='0' && c<='9') || (c>='a' && c<='f') || (c>='A' && c<='F')))return false;
    }
    return true;
}

/* Host order. Prefer the order from WifiConnectionInfo.pickPhoneAddress
 * within the observed bridge netmask, then use its first other usable host.
 * This is only the address offered to the phone, not DHCP or authorization. */
static inline uint32_t demo_hotspot_phone_address(uint32_t local,uint32_t mask) {
    uint32_t hostmask=~mask, network=local&mask;
    if(!mask || (hostmask&(hostmask+1)) || local==network || local==(network|hostmask) ||
       (local>>24)==0 || (local>>24)==127 || (local>>24)>=224)return 0;
    for(uint32_t i=2;i<=100;i++) {
        uint32_t candidate=(local&UINT32_C(0xffffff00))|i;
        if(candidate!=local && (candidate&mask)==network && candidate!=network && candidate!=(network|hostmask))return candidate;
    }
    uint32_t candidate=network+1;
    if(candidate==local)candidate++;
    return candidate<(network|hostmask)?candidate:0;
}
