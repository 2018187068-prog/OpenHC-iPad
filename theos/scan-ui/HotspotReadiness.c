#include "HotspotReadiness.h"
#include <dlfcn.h>
#include <string.h>

ohc_platform_plugin_result ohc_platform_status_read_from_path(const char *path,
                                                              ohc_platform_status_snapshot *out) {
    if (!path || !path[0] || !out) return OHC_PLATFORM_PLUGIN_QUERY_FAILED;
    void *library = dlopen(path, RTLD_NOW | RTLD_LOCAL);
    if (!library) return OHC_PLATFORM_PLUGIN_MISSING;
    ohc_platform_status_query_fn query = (ohc_platform_status_query_fn)dlsym(library, OHC_PLATFORM_STATUS_QUERY_SYMBOL);
    if (!query) { dlclose(library); return OHC_PLATFORM_PLUGIN_ABI_MISMATCH; }
    memset(out, 0, sizeof(*out));
    int status = query(out, sizeof(*out));
    dlclose(library);
    if (status != 0) return OHC_PLATFORM_PLUGIN_QUERY_FAILED;
    if (out->abi_version != OHC_PLATFORM_STATUS_ABI_VERSION || out->struct_size < sizeof(*out) ||
        out->hotspot_availability < OHC_PLATFORM_VALUE_UNKNOWN ||
        out->hotspot_availability > OHC_PLATFORM_VALUE_UNAVAILABLE ||
        out->device_capability < OHC_PLATFORM_VALUE_UNKNOWN ||
        out->device_capability > OHC_PLATFORM_VALUE_UNAVAILABLE ||
        out->bridge100_state < OHC_PLATFORM_BRIDGE_UNKNOWN ||
        out->bridge100_state > OHC_PLATFORM_BRIDGE_UP ||
        out->phone_connectability < OHC_PLATFORM_VALUE_UNKNOWN ||
        out->phone_connectability > OHC_PLATFORM_VALUE_UNAVAILABLE)
        return OHC_PLATFORM_PLUGIN_ABI_MISMATCH;
    return OHC_PLATFORM_PLUGIN_LOADED;
}
