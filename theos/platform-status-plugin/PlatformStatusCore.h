#ifndef OHC_PLATFORM_STATUS_CORE_H
#define OHC_PLATFORM_STATUS_CORE_H
#include <ifaddrs.h>
#include "PlatformStatusABI.h"
ohc_platform_bridge_state ohc_platform_bridge_state_from_ifaddrs(const struct ifaddrs *interfaces);

#endif
