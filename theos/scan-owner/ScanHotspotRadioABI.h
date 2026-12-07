#pragma once
#include <stdbool.h>
#include <stdint.h>

/* Read-side compatibility candidate. Layout from OpenIntelWireless/itlwm
 * 53c51c2c/include/Airport/apple80211_{ioctl,var}.h. The iOS ioctl envelope
 * follows amineross/share 6c41cb1f/src/Share.m. Neither proves the target ABI. */
enum {
    OHC_AP_GET_CHANNEL=4, OHC_AP_GET_BSSID=9, OHC_AP_GET_MODE=15, OHC_AP_GET_STATIONS=42,
    OHC_AP_HOST_MODE=8, OHC_AP_BAND_2=8, OHC_AP_BAND_5=16, OHC_AP_MAX_STATIONS=128
};
typedef struct {uint32_t version,mode;} ohc_ap_mode;
typedef struct {uint32_t version;uint8_t address[6];} ohc_ap_bssid;
typedef struct {uint32_t version,channel_version,number,flags;} ohc_ap_channel;
typedef struct {uint32_t version;uint8_t address[6];int32_t rssi;} ohc_ap_station;
typedef struct {uint32_t version,count;ohc_ap_station rows[OHC_AP_MAX_STATIONS];} ohc_ap_stations;
_Static_assert(sizeof(ohc_ap_bssid)==12 && sizeof(ohc_ap_station)==16,"unsupported Apple80211 data layout");
#ifdef OHC_HOTSPOT_RADIO_TEST
int ohc_test_radio_open(void);
unsigned ohc_test_radio_index(void);
bool ohc_test_radio_get(int,int,void *,uint32_t,uint32_t *);
bool ohc_test_radio_close(int);
#endif
