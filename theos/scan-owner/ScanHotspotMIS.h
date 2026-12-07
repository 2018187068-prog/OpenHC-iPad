#pragma once
#include "ScanHotspotLifecycle.h"

/* euid 0; load only the fixed system framework. This is an effect backend,
 * not authorization. No caller-provided path, AP name, or selector. */
bool ohc_hotspot_mis_platform(ohc_hotspot_platform *);
/* Read-only, before ARM. A setter being available is not a proven OFF baseline. */
bool ohc_hotspot_mis_baseline_off(void);
