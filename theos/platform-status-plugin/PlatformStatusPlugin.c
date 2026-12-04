#include "PlatformStatusCore.h"
#include <stdlib.h>
#include <string.h>

__attribute__((visibility("default")))
int ohc_platform_status_query_v1(ohc_platform_status_snapshot *out, uint32_t out_size) {
    if (!out || out_size < sizeof(*out)) return -1;
    struct ifaddrs *interfaces = NULL;
    memset(out, 0, sizeof(*out));
    out->abi_version = OHC_PLATFORM_STATUS_ABI_VERSION;
    out->struct_size = sizeof(*out);
    /* No supported target capability API or peer test is performed by this
     * read-only slice. Never equate bridge100 state with phone connectivity. */
    out->hotspot_availability = OHC_PLATFORM_VALUE_UNKNOWN;
    out->device_capability = OHC_PLATFORM_VALUE_UNKNOWN;
    out->phone_connectability = OHC_PLATFORM_VALUE_UNKNOWN;
    if (getifaddrs(&interfaces) != 0) {
        out->bridge100_state = OHC_PLATFORM_BRIDGE_UNKNOWN;
        return 0; /* plugin loaded; observation itself is unknown */
    }
    out->bridge100_state = ohc_platform_bridge_state_from_ifaddrs(interfaces);
    freeifaddrs(interfaces);
    return 0;
}
