#ifndef OHC_HOTSPOT_READINESS_H
#define OHC_HOTSPOT_READINESS_H
#include <ifaddrs.h>

typedef enum {
    OHC_HOTSPOT_INSPECTION_FAILED = -1,
    OHC_HOTSPOT_INTERFACE_ABSENT = 0,
    OHC_HOTSPOT_INTERFACE_DOWN = 1,
    OHC_HOTSPOT_INTERFACE_UP = 2
} ohc_hotspot_readiness;

/* Mirrors Showcase's read-only bridge100 + IFF_UP gate. It does not prove SSID,
 * Personal Hotspot ownership, client association, or HiCar/Wi-Fi readiness. */
ohc_hotspot_readiness ohc_hotspot_readiness_from_ifaddrs(const struct ifaddrs *interfaces);
ohc_hotspot_readiness ohc_hotspot_readiness_read(void);
#endif
