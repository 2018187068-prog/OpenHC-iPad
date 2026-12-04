#include "HotspotReadiness.h"
#include <dlfcn.h>
#include <errno.h>
#include <sys/stat.h>

ohc_platform_plugin_result ohc_platform_status_read_from_path(const char *path,
                                                              ohc_platform_status_snapshot *out) {
    if (!out) return OHC_PLATFORM_PLUGIN_QUERY_FAILED;
    *out = (ohc_platform_status_snapshot){.bridge100_state = OHC_PLATFORM_BRIDGE_UNKNOWN};
    if (!path || !path[0]) return OHC_PLATFORM_PLUGIN_QUERY_FAILED;
    struct stat file;
    if (lstat(path, &file) != 0)
        return errno == ENOENT ? OHC_PLATFORM_PLUGIN_MISSING : OHC_PLATFORM_PLUGIN_LOAD_FAILED;
    if (!S_ISREG(file.st_mode)) return OHC_PLATFORM_PLUGIN_LOAD_FAILED;
    void *library = dlopen(path, RTLD_NOW | RTLD_LOCAL);
    if (!library) return OHC_PLATFORM_PLUGIN_LOAD_FAILED;
    ohc_platform_status_query_fn query = (ohc_platform_status_query_fn)dlsym(library, OHC_PLATFORM_STATUS_QUERY_SYMBOL);
    if (!query) { dlclose(library); return OHC_PLATFORM_PLUGIN_ABI_MISMATCH; }
    ohc_platform_status_snapshot snapshot = {0};
    int status = query(&snapshot, sizeof(snapshot));
    dlclose(library);
    if (status != 0) return OHC_PLATFORM_PLUGIN_QUERY_FAILED;
    if (snapshot.abi_version != OHC_PLATFORM_STATUS_ABI_VERSION || snapshot.struct_size < sizeof(snapshot) ||
        snapshot.hotspot_availability < OHC_PLATFORM_VALUE_UNKNOWN ||
        snapshot.hotspot_availability > OHC_PLATFORM_VALUE_UNAVAILABLE ||
        snapshot.device_capability < OHC_PLATFORM_VALUE_UNKNOWN ||
        snapshot.device_capability > OHC_PLATFORM_VALUE_UNAVAILABLE ||
        snapshot.bridge100_state < OHC_PLATFORM_BRIDGE_UNKNOWN ||
        snapshot.bridge100_state > OHC_PLATFORM_BRIDGE_UP ||
        snapshot.phone_connectability < OHC_PLATFORM_VALUE_UNKNOWN ||
        snapshot.phone_connectability > OHC_PLATFORM_VALUE_UNAVAILABLE)
        return OHC_PLATFORM_PLUGIN_ABI_MISMATCH;
    *out = snapshot;
    return OHC_PLATFORM_PLUGIN_LOADED;
}
