#include "HotspotReadiness.h"
#include <net/if.h>
#include <string.h>
#include <ifaddrs.h>

ohc_hotspot_readiness ohc_hotspot_readiness_from_ifaddrs(const struct ifaddrs *interfaces) {
    int found = 0;
    for (const struct ifaddrs *entry = interfaces; entry; entry = entry->ifa_next) {
        if (!entry->ifa_name || strcmp(entry->ifa_name, "bridge100") != 0) continue;
        found = 1;
        if (entry->ifa_flags & IFF_UP) return OHC_HOTSPOT_INTERFACE_UP;
    }
    return found ? OHC_HOTSPOT_INTERFACE_DOWN : OHC_HOTSPOT_INTERFACE_ABSENT;
}

ohc_hotspot_readiness ohc_hotspot_readiness_read(void) {
    struct ifaddrs *interfaces = NULL;
    if (getifaddrs(&interfaces) != 0) return OHC_HOTSPOT_INSPECTION_FAILED;
    ohc_hotspot_readiness result = ohc_hotspot_readiness_from_ifaddrs(interfaces);
    freeifaddrs(interfaces);
    return result;
}
