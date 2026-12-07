#ifndef OHC_SCAN_TARGET_HOTSPOT_BASELINE_H
#define OHC_SCAN_TARGET_HOTSPOT_BASELINE_H

typedef enum {
    OHC_TARGET_HOTSPOT_UNKNOWN = 0,
    OHC_TARGET_HOTSPOT_DISABLED,
    OHC_TARGET_HOTSPOT_ENABLED,
} ohc_target_hotspot_baseline;

/* Stable, read-only Mobile Internet Sharing setting on the target. Call from
 * the platform observer, outside the media loop. No AP or station assertion. */
ohc_target_hotspot_baseline ohc_target_hotspot_observe(void);
#endif
