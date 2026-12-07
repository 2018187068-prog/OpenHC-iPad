#include "../theos/scan-owner/ScanHotspotRadio.h"
#include "../theos/scan-owner/ScanHotspotRadioABI.h"
#include <assert.h>
#include <stdio.h>
#include <string.h>

static const uint8_t ap[6]={2,3,4,5,6,7}, phone[6]={6,3,4,5,6,7}, other[6]={10,3,4,5,6,7};
static enum {
    GOOD, NOT_AP, BAD_BAND, BAD_BSSID_SIZE, BAD_SCHEMA, SWAPPED, NO_STATION,
    DUPLICATE, FULL, SHORT_TABLE, INVALID_STATION, AP_REPLACED, BAD_CLOSE, UNSUPPORTED
} fact;
static unsigned calls,opens,closes;
int ohc_test_radio_open(void) {opens++;return 9;}
unsigned ohc_test_radio_index(void) {return 18;}
bool ohc_test_radio_close(int fd) {assert(fd==9);closes++;return fact!=BAD_CLOSE;}
bool ohc_test_radio_get(int fd,int kind,void *out,uint32_t capacity,uint32_t *length) {
    assert(fd==9);calls++;*length=capacity;
    switch(kind) {
        case OHC_AP_GET_MODE: {
            assert(capacity==sizeof(ohc_ap_mode));
            *(ohc_ap_mode *)out=(ohc_ap_mode){1,fact==NOT_AP?1:OHC_AP_HOST_MODE};
            return fact!=UNSUPPORTED;
        }
        case OHC_AP_GET_BSSID: {
            assert(capacity==sizeof(ohc_ap_bssid));
            ohc_ap_bssid *b=out;b->version=1;
            memcpy(b->address,fact==AP_REPLACED && calls>=6?other:ap,6);
            if(fact==BAD_BSSID_SIZE)*length=4;
            return true;
        }
        case OHC_AP_GET_CHANNEL: {
            assert(capacity==sizeof(ohc_ap_channel));
            *(ohc_ap_channel *)out=(ohc_ap_channel){1,fact==BAD_SCHEMA?2:1,6,
                fact==BAD_BAND?(OHC_AP_BAND_2|OHC_AP_BAND_5):OHC_AP_BAND_2};
            return true;
        }
        case OHC_AP_GET_STATIONS: {
            assert(capacity==sizeof(ohc_ap_stations));
            ohc_ap_stations *table=out;table->version=1;
            table->count=fact==DUPLICATE?2:fact==FULL?OHC_AP_MAX_STATIONS:fact==NO_STATION?0:1;
            table->rows[0].version=fact==INVALID_STATION?0:1;table->rows[1].version=1;
            memcpy(table->rows[0].address,fact==SWAPPED?other:phone,6);
            memcpy(table->rows[1].address,phone,6);
            *length=fact==SHORT_TABLE?8:8+table->count*sizeof(table->rows[0]);
            return true;
        }
        default:assert(false);return false;
    }
}
int main(void) {
    uint8_t parsed[6];ohc_hotspot_radio radio;
    assert(ohc_hotspot_parse_mac("06:03:04:05:06:07",parsed) && !memcmp(parsed,phone,6));
    assert(!ohc_hotspot_parse_mac("07:00:00:00:00:00",parsed) && !memcmp(parsed,(uint8_t[6]){0},6));
    assert(!ohc_hotspot_parse_mac("00:00:00:00:00:00",parsed));
    assert(!ohc_hotspot_parse_mac("06-03-04-05-06-07",parsed));
    assert(!ohc_hotspot_parse_mac("Z6:03:04:05:06:07",parsed));
    assert(!ohc_hotspot_parse_mac("06:03:04:05:06:07 ",parsed));
    for(fact=NOT_AP;fact<=BAD_SCHEMA;fact++) {
        assert(!ohc_hotspot_radio_read(&radio) && !radio.interface_index);
    }
    fact=UNSUPPORTED;assert(!ohc_hotspot_radio_read(&radio) && !radio.interface_index);
    fact=GOOD;assert(ohc_hotspot_radio_read(&radio) && radio.interface_index==18 &&
        radio.frequency_mhz==2437 && !memcmp(radio.bssid,ap,6));
    assert(ohc_hotspot_radio_has_station(&radio,phone));
    assert(!ohc_hotspot_radio_has_station(&radio,ap));
    ohc_hotspot_radio wrong=radio;wrong.frequency_mhz=2412;
    assert(!ohc_hotspot_radio_has_station(&wrong,phone));
    for(fact=SWAPPED;fact<=BAD_CLOSE;fact++) {
        calls=0;assert(!ohc_hotspot_radio_has_station(&radio,phone));
    }
    assert(opens==closes);
    puts("HOTSPOT_RADIO_PIN_AND_STATION_TABLE_OK;SYNTHETIC_IOCTL_REPLIES");
    return 0;
}
