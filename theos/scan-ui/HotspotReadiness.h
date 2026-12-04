#ifndef OHC_HOTSPOT_READINESS_H
#define OHC_HOTSPOT_READINESS_H
#include "../platform-status-plugin/PlatformStatusABI.h"

typedef enum {
    OHC_PLATFORM_PLUGIN_LOADED = 0,
    OHC_PLATFORM_PLUGIN_MISSING = 1,
    OHC_PLATFORM_PLUGIN_ABI_MISMATCH = 2,
    OHC_PLATFORM_PLUGIN_QUERY_FAILED = 3,
    OHC_PLATFORM_PLUGIN_LOAD_FAILED = 4
} ohc_platform_plugin_result;

/* Resolve only the fixed ABI symbol from this library path. Production uses
 * the rootless plugin path; Simulator tests may use a bundled fixture. On any
 * failure, a nonnull output is invalidated with unknown values and no ABI version. */
ohc_platform_plugin_result ohc_platform_status_read_from_path(const char *path,
                                                              ohc_platform_status_snapshot *out);
#endif
