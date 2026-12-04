#ifndef OHC_PLATFORM_STATUS_ABI_H
#define OHC_PLATFORM_STATUS_ABI_H
#include <stdint.h>

#define OHC_PLATFORM_STATUS_ABI_VERSION 1u
#define OHC_PLATFORM_STATUS_QUERY_SYMBOL "ohc_platform_status_query_v1"

typedef enum {
    OHC_PLATFORM_VALUE_UNKNOWN = 0,
    OHC_PLATFORM_VALUE_AVAILABLE = 1,
    OHC_PLATFORM_VALUE_UNAVAILABLE = 2
} ohc_platform_value;

typedef enum {
    OHC_PLATFORM_BRIDGE_UNKNOWN = -1,
    OHC_PLATFORM_BRIDGE_ABSENT = 0,
    OHC_PLATFORM_BRIDGE_DOWN = 1,
    OHC_PLATFORM_BRIDGE_UP = 2
} ohc_platform_bridge_state;

/* ABI snapshot deliberately separates capability, interface observation, and
 * peer reachability. UNKNOWN is not treated as ready. */
typedef struct {
    uint32_t abi_version;
    uint32_t struct_size;
    int32_t hotspot_availability;
    int32_t device_capability;
    int32_t bridge100_state;
    int32_t phone_connectability;
} ohc_platform_status_snapshot;

typedef int (*ohc_platform_status_query_fn)(ohc_platform_status_snapshot *out,
                                            uint32_t out_size);
#endif
