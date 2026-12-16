#pragma once
#include <stdbool.h>
#include <stdint.h>

/* Read only the fixed target AP radio, never en0 or the bridge MAC. This
 * evidence says nothing about hotspot ownership, IP assignment or cleanup. */
typedef struct {
    unsigned interface_index, frequency_mhz;
    uint8_t bssid[6];
#ifdef OHC_DEMO_LOCAL_OWNER
    bool bssid_unavailable; /* Both samples denied; never send the zero storage as a MAC. */
    bool channel_unavailable; /* Both samples denied; frequency_mhz stays zero. */
#endif
} ohc_hotspot_radio;

typedef enum {
    OHC_HOTSPOT_RADIO_OK,
    OHC_HOTSPOT_RADIO_INTERFACE_MISSING,
    OHC_HOTSPOT_RADIO_OPEN_FAILED,
    OHC_HOTSPOT_RADIO_MODE_QUERY_FAILED,
    OHC_HOTSPOT_RADIO_MODE_INVALID,
    OHC_HOTSPOT_RADIO_BSSID_QUERY_FAILED,
    OHC_HOTSPOT_RADIO_BSSID_INVALID,
    OHC_HOTSPOT_RADIO_CHANNEL_QUERY_FAILED,
    OHC_HOTSPOT_RADIO_CHANNEL_INVALID,
    OHC_HOTSPOT_RADIO_BAND_UNSUPPORTED,
    OHC_HOTSPOT_RADIO_INTERFACE_CHANGED,
    OHC_HOTSPOT_RADIO_SAMPLE_INCONSISTENT,
    OHC_HOTSPOT_RADIO_CLOSE_FAILED
} ohc_hotspot_radio_result;

bool ohc_hotspot_parse_mac(const char *,uint8_t out[6]);
bool ohc_hotspot_radio_read(ohc_hotspot_radio *);
#ifdef OHC_DEMO_LOCAL_OWNER
/* A nonzero sample is the 1-based ordinal of the recorded ioctl failure.
 * An owned read can succeed while recording a CHANNEL access denial. */
typedef struct {uint8_t sample; int32_t ioctl_result, error; uint32_t length; bool channel_query;} demo_radio_mode_failure;
bool ohc_hotspot_radio_read_diagnostic(ohc_hotspot_radio *,ohc_hotspot_radio_result *,demo_radio_mode_failure *);
/* Only for an AP started by this Demo session. Borrowed APs and probes stay strict. */
bool demo_owned_radio_read(ohc_hotspot_radio *,ohc_hotspot_radio_result *,demo_radio_mode_failure *);
#else
bool ohc_hotspot_radio_read_diagnostic(ohc_hotspot_radio *,ohc_hotspot_radio_result *);
#endif
/* Require the pinned live AP on both sides of a fresh driver station-table
 * read. A missing/unsupported/full table or ambiguous entry denies. */
bool ohc_hotspot_radio_has_station(const ohc_hotspot_radio *,const uint8_t station[6]);
