#include "PlatformStatusCore.h"
#include <net/if.h>
#include <string.h>

ohc_platform_bridge_state ohc_platform_bridge_state_from_ifaddrs(const struct ifaddrs *interfaces) {
    int found = 0;
    for (const struct ifaddrs *entry = interfaces; entry; entry = entry->ifa_next) {
        if (!entry->ifa_name || strcmp(entry->ifa_name, "bridge100") != 0) continue;
        found = 1;
        if (entry->ifa_flags & IFF_UP) return OHC_PLATFORM_BRIDGE_UP;
    }
    return found ? OHC_PLATFORM_BRIDGE_DOWN : OHC_PLATFORM_BRIDGE_ABSENT;
}

