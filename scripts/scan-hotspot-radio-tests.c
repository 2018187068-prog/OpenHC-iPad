#include "../theos/scan-owner/ScanHotspotRadio.h"
#include "../theos/scan-owner/ScanHotspotRadioABI.h"
#include <assert.h>
#include <errno.h>
#include <stdio.h>
#include <string.h>

static const uint8_t ap[6]={2,3,4,5,6,7}, phone[6]={6,3,4,5,6,7}, other[6]={10,3,4,5,6,7};
static enum {
    GOOD, NOT_AP, BAD_BAND, BAD_BSSID_SIZE, BAD_SCHEMA, SWAPPED, NO_STATION,
    DUPLICATE, FULL, SHORT_TABLE, INVALID_STATION, AP_REPLACED, BAD_CLOSE, UNSUPPORTED,
    NO_INTERFACE, OPEN_FAILED, MODE_QUERY, MODE_OVERSIZE, MODE_INVALID, BSSID_QUERY, BSSID_SECOND_QUERY, BSSID_OVERSIZE, BSSID_INVALID,
    CHANNEL_QUERY, CHANNEL_INVALID, BAND_INVALID, INDEX_CHANGED, SAMPLE_CHANGED
} fact;
static unsigned calls,opens,closes;
static unsigned index_calls;
int ohc_test_radio_open(void) {if(fact==OPEN_FAILED)return -1;opens++;return 9;}
unsigned ohc_test_radio_index(void) {
    index_calls++;
    if(fact==NO_INTERFACE)return 0;
    if(fact==INDEX_CHANGED && index_calls>=2)return 19;
    return 18;
}
bool ohc_test_radio_close(int fd) {
    assert(fd==9);closes++;
    errno=EIO; /* The diagnostic must still contain the original ioctl errno. */
    return fact!=BAD_CLOSE;
}
bool ohc_test_radio_get(int fd,int kind,void *out,uint32_t capacity,uint32_t *length) {
    assert(fd==9);calls++;*length=capacity;
    switch(kind) {
        case OHC_AP_GET_MODE: {
            assert(capacity==sizeof(ohc_ap_mode));
            *(ohc_ap_mode *)out=(ohc_ap_mode){fact==MODE_INVALID?2:1,
                fact==NOT_AP || fact==MODE_INVALID?1:OHC_AP_HOST_MODE};
            if(fact==MODE_OVERSIZE && calls==4) {
                *length=capacity+1;
                return false; /* Legacy radio_get collapses oversized and ioctl failures. */
            }
            return fact!=UNSUPPORTED && fact!=MODE_QUERY;
        }
        case OHC_AP_GET_BSSID: {
            assert(capacity==sizeof(ohc_ap_bssid));
            ohc_ap_bssid *b=out;b->version=fact==BSSID_INVALID?2:1;
            memcpy(b->address,(fact==AP_REPLACED && calls>=6) || (fact==SAMPLE_CHANGED && calls>=5)?other:ap,6);
            if(fact==BAD_BSSID_SIZE)*length=4;
            if(fact==BSSID_OVERSIZE) {
                *length=capacity+1;
                return false;
            }
            if(fact==BSSID_INVALID)b->address[0]=1;
            return fact!=BSSID_QUERY && !(fact==BSSID_SECOND_QUERY && calls==5);
        }
        case OHC_AP_GET_CHANNEL: {
            assert(capacity==sizeof(ohc_ap_channel));
            *(ohc_ap_channel *)out=(ohc_ap_channel){1,fact==BAD_SCHEMA || fact==CHANNEL_INVALID?2:1,
                fact==CHANNEL_INVALID?0:6,
                fact==BAD_BAND || fact==BAND_INVALID?(OHC_AP_BAND_2|OHC_AP_BAND_5):OHC_AP_BAND_2};
            return fact!=CHANNEL_QUERY;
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
#if defined(OHC_DEMO_LOCAL_OWNER) || defined(OHC_DEMO_LOCAL_OBSERVER)
#include "../theos/scan-owner/ScanHotspotMIS.h"
static bool deny_mode;
#ifdef OHC_DEMO_LOCAL_OWNER
static bool deny_bssid,deny_second,oversize_second_channel,deny_channel;
static unsigned deny_channel_at;
#endif
static ohc_hotspot_facts live={OHC_HOTSPOT_ON,OHC_HOTSPOT_BRIDGE_UP};
static ohc_hotspot_facts sample_ap(void *ctx) {(void)ctx;return live;}
bool ohc_hotspot_mis_platform(ohc_hotspot_platform *p) {
    *p=(ohc_hotspot_platform){.sample=sample_ap};return true;
}
int ohc_test_radio_ioctl(int fd,int kind,void *out,uint32_t *length) {
    if(deny_mode && kind==OHC_AP_GET_MODE) {calls++;errno=EACCES;return -1;}
#ifdef OHC_DEMO_LOCAL_OWNER
    if(kind==OHC_AP_GET_CHANNEL && (deny_channel || deny_channel_at==calls+1)) {
        if(oversize_second_channel && calls==5)(*length)++;
        calls++;errno=EACCES;return -1;
    }
    if(kind==OHC_AP_GET_CHANNEL && oversize_second_channel && calls==5) {
        calls++;(*length)++;errno=EBUSY;return 0;
    }
    if(kind==OHC_AP_GET_BSSID && (deny_bssid || (deny_second && calls==4))) {
        calls++;errno=EACCES;return -1;
    }
#endif
    const uint32_t capacity=*length;
    const bool ok=ohc_test_radio_get(fd,kind,out,capacity,length);
    if(!ok && *length<=capacity) {errno=ENOTTY;return -1;}
    errno=EBUSY; /* Undefined/stale on success, including an oversized reply. */
    return 0;
}
#endif
static void expect_radio_failure(int scenario,ohc_hotspot_radio_result expected) {
    ohc_hotspot_radio radio;ohc_hotspot_radio_result result=OHC_HOTSPOT_RADIO_OK;
    fact=scenario;calls=0;index_calls=0;
#ifdef OHC_DEMO_LOCAL_OWNER
    demo_radio_mode_failure detail={.sample=99};
    assert(!ohc_hotspot_radio_read_diagnostic(&radio,&result,&detail));
    if(scenario==MODE_QUERY) {
        assert(calls==1 && detail.sample==1 && detail.ioctl_result==-1 && detail.error==ENOTTY &&
            detail.length==sizeof(ohc_ap_mode));
    } else if(scenario==MODE_OVERSIZE) {
        assert(calls==4 && detail.sample==2 && detail.ioctl_result==0 && detail.error==0 &&
            detail.length==sizeof(ohc_ap_mode)+1);
    } else if(scenario==BSSID_QUERY || scenario==BSSID_SECOND_QUERY) {
        const bool second=scenario==BSSID_SECOND_QUERY;
        assert(calls==(second?5:2) && detail.sample==(second?2:1) &&
            detail.ioctl_result==-1 && detail.error==ENOTTY &&
            detail.length==sizeof(ohc_ap_bssid));
    } else if(scenario==BSSID_OVERSIZE) {
        assert(calls==2 && detail.sample==1 && detail.ioctl_result==0 && detail.error==0 &&
            detail.length==sizeof(ohc_ap_bssid)+1);
    } else if(scenario==CHANNEL_QUERY) {
        assert(detail.channel_query && detail.sample==1 && detail.ioctl_result==-1 &&
            detail.error==ENOTTY && detail.length==sizeof(ohc_ap_channel));
    } else {
        assert(!detail.sample);
    }
#else
    assert(!ohc_hotspot_radio_read_diagnostic(&radio,&result));
#endif
    assert(result==expected && !radio.interface_index && !radio.frequency_mhz &&
        !memcmp(radio.bssid,(uint8_t[6]){0},6));
    calls=0;index_calls=0;
    assert(!ohc_hotspot_radio_read(&radio) && !radio.interface_index && !radio.frequency_mhz &&
        !memcmp(radio.bssid,(uint8_t[6]){0},6));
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
    expect_radio_failure(NO_INTERFACE,OHC_HOTSPOT_RADIO_INTERFACE_MISSING);
    expect_radio_failure(OPEN_FAILED,OHC_HOTSPOT_RADIO_OPEN_FAILED);
    expect_radio_failure(MODE_QUERY,OHC_HOTSPOT_RADIO_MODE_QUERY_FAILED);
    expect_radio_failure(MODE_OVERSIZE,OHC_HOTSPOT_RADIO_MODE_QUERY_FAILED);
    expect_radio_failure(MODE_INVALID,OHC_HOTSPOT_RADIO_MODE_INVALID);
    expect_radio_failure(BSSID_QUERY,OHC_HOTSPOT_RADIO_BSSID_QUERY_FAILED);
    expect_radio_failure(BSSID_SECOND_QUERY,OHC_HOTSPOT_RADIO_BSSID_QUERY_FAILED);
    expect_radio_failure(BSSID_OVERSIZE,OHC_HOTSPOT_RADIO_BSSID_QUERY_FAILED);
    expect_radio_failure(BSSID_INVALID,OHC_HOTSPOT_RADIO_BSSID_INVALID);
    expect_radio_failure(CHANNEL_QUERY,OHC_HOTSPOT_RADIO_CHANNEL_QUERY_FAILED);
    expect_radio_failure(CHANNEL_INVALID,OHC_HOTSPOT_RADIO_CHANNEL_INVALID);
    expect_radio_failure(BAND_INVALID,OHC_HOTSPOT_RADIO_BAND_UNSUPPORTED);
    expect_radio_failure(INDEX_CHANGED,OHC_HOTSPOT_RADIO_INTERFACE_CHANGED);
    expect_radio_failure(SAMPLE_CHANGED,OHC_HOTSPOT_RADIO_SAMPLE_INCONSISTENT);
    expect_radio_failure(BAD_CLOSE,OHC_HOTSPOT_RADIO_CLOSE_FAILED);
    fact=GOOD;assert(ohc_hotspot_radio_read(&radio) && radio.interface_index==18 &&
        radio.frequency_mhz==2437 && !memcmp(radio.bssid,ap,6));
    assert(ohc_hotspot_radio_has_station(&radio,phone));
    assert(!ohc_hotspot_radio_has_station(&radio,ap));
    ohc_hotspot_radio wrong=radio;wrong.frequency_mhz=2412;
    assert(!ohc_hotspot_radio_has_station(&wrong,phone));
    for(fact=SWAPPED;fact<=BAD_CLOSE;fact++) {
        calls=0;assert(!ohc_hotspot_radio_has_station(&radio,phone));
    }
#ifdef OHC_DEMO_LOCAL_OWNER
    /* The installed Owner got EACCES on MODE before any BSSID/channel read. */
    fact=GOOD;deny_mode=true;calls=0;index_calls=0;
    ohc_hotspot_radio_result stage;demo_radio_mode_failure detail;
    if(!ohc_hotspot_radio_read_diagnostic(&radio,&stage,&detail)) {
        fprintf(stderr,"mode denied: stage=%d sample=%u errno=%d length=%u\n",
            (int)stage,(unsigned)detail.sample,(int)detail.error,(unsigned)detail.length);
        return 13;
    }
    assert(stage==OHC_HOTSPOT_RADIO_OK && !detail.sample && radio.frequency_mhz==2437 &&
        radio.interface_index==18 && !memcmp(radio.bssid,ap,6));
    assert(ohc_hotspot_radio_has_station(&radio,phone));
    fact=NO_STATION;assert(!ohc_hotspot_radio_has_station(&radio,phone));
    fact=AP_REPLACED;calls=0;assert(!ohc_hotspot_radio_has_station(&radio,phone));
    expect_radio_failure(BSSID_QUERY,OHC_HOTSPOT_RADIO_BSSID_QUERY_FAILED);
    expect_radio_failure(CHANNEL_QUERY,OHC_HOTSPOT_RADIO_CHANNEL_QUERY_FAILED);
    expect_radio_failure(SAMPLE_CHANGED,OHC_HOTSPOT_RADIO_SAMPLE_INCONSISTENT);
    fact=GOOD;calls=0;deny_bssid=true;
    assert(!ohc_hotspot_radio_read(&radio)); /* Strict path, including borrowed APs. */
    calls=0;
    assert(demo_owned_radio_read(&radio,&stage,&detail) && stage==OHC_HOTSPOT_RADIO_OK &&
        radio.bssid_unavailable && !memcmp(radio.bssid,(uint8_t[6]){0},6) &&
        radio.frequency_mhz==2437 && calls==6 && !detail.sample);
    assert(ohc_hotspot_radio_has_station(&radio,phone));
    fact=NO_STATION;assert(!ohc_hotspot_radio_has_station(&radio,phone));
    fact=GOOD;deny_bssid=false;assert(!ohc_hotspot_radio_has_station(&radio,phone));
    deny_second=true;calls=0;
    assert(!demo_owned_radio_read(&radio,&stage,NULL) && stage==OHC_HOTSPOT_RADIO_SAMPLE_INCONSISTENT);
    deny_second=false;fact=BSSID_QUERY;
    assert(!demo_owned_radio_read(&radio,&stage,NULL) && stage==OHC_HOTSPOT_RADIO_BSSID_QUERY_FAILED);
    deny_bssid=true;fact=CHANNEL_QUERY;
    calls=0;
    assert(!demo_owned_radio_read(&radio,&stage,&detail) && stage==OHC_HOTSPOT_RADIO_CHANNEL_QUERY_FAILED);
    assert(detail.channel_query && detail.sample==1 && detail.ioctl_result==-1 && detail.error==ENOTTY &&
        detail.length==sizeof(ohc_ap_channel) && !radio.frequency_mhz);
    fact=GOOD;calls=0;oversize_second_channel=true;
    assert(!demo_owned_radio_read(&radio,&stage,&detail) && stage==OHC_HOTSPOT_RADIO_CHANNEL_QUERY_FAILED);
    assert(detail.channel_query && detail.sample==2 && detail.ioctl_result==0 && !detail.error &&
        detail.length==sizeof(ohc_ap_channel)+1 && !radio.frequency_mhz);
    oversize_second_channel=false;
    puts("DEMO_CHANNEL_FAILURE_DETAIL_OK;SYNTHETIC");
    fact=GOOD;deny_mode=false;live.bridge=OHC_HOTSPOT_BRIDGE_DOWN;
    assert(!demo_owned_radio_read(&radio,&stage,NULL) && stage==OHC_HOTSPOT_RADIO_BSSID_QUERY_FAILED);
    live.bridge=OHC_HOTSPOT_BRIDGE_UP;deny_mode=true;deny_bssid=false;
    puts("DEMO_OWNED_OPTIONAL_BSSID_OK;SYNTHETIC");

    deny_channel=true;calls=0;
    assert(!ohc_hotspot_radio_read_diagnostic(&radio,&stage,&detail) &&
        stage==OHC_HOTSPOT_RADIO_CHANNEL_QUERY_FAILED && detail.error==EACCES && detail.sample==1);
    calls=0;
    assert(demo_owned_radio_read(&radio,&stage,&detail) && stage==OHC_HOTSPOT_RADIO_OK);
    assert(radio.channel_unavailable && !radio.frequency_mhz && radio.interface_index==18 &&
        !memcmp(radio.bssid,ap,6) && calls==6);
    assert(detail.channel_query && detail.sample==2 && detail.ioctl_result==-1 && detail.error==EACCES &&
        detail.length==sizeof(ohc_ap_channel));
    assert(ohc_hotspot_radio_has_station(&radio,phone));
    fact=NO_STATION;assert(!ohc_hotspot_radio_has_station(&radio,phone));
    fact=GOOD;deny_channel=false;calls=0;deny_channel_at=3;
    assert(!ohc_hotspot_radio_has_station(&radio,phone) && calls==7);
    calls=0;deny_channel_at=7;
    assert(!ohc_hotspot_radio_has_station(&radio,phone) && calls==3);
    for(deny_channel_at=3;deny_channel_at<=6;deny_channel_at+=3) {
        calls=0;
        assert(!demo_owned_radio_read(&radio,&stage,&detail) && stage==OHC_HOTSPOT_RADIO_SAMPLE_INCONSISTENT);
        assert(detail.channel_query && detail.sample==deny_channel_at/3 && detail.error==EACCES);
    }
    deny_channel_at=3;fact=CHANNEL_QUERY;calls=0;
    assert(!demo_owned_radio_read(&radio,&stage,&detail) && stage==OHC_HOTSPOT_RADIO_CHANNEL_QUERY_FAILED &&
        detail.channel_query && detail.sample==2 && detail.error==ENOTTY);
    deny_channel_at=0;fact=GOOD;calls=0;
    assert(demo_owned_radio_read(&radio,&stage,&detail) && !radio.channel_unavailable &&
        radio.frequency_mhz==2437 && !detail.sample);
    deny_channel=true;calls=0;
    assert(!ohc_hotspot_radio_has_station(&radio,phone) && calls==3);
    calls=0;oversize_second_channel=true;
    assert(!demo_owned_radio_read(&radio,&stage,&detail) && stage==OHC_HOTSPOT_RADIO_CHANNEL_QUERY_FAILED);
    assert(detail.channel_query && detail.sample==2 && detail.error==EACCES &&
        detail.length==sizeof(ohc_ap_channel)+1);
    oversize_second_channel=false;deny_mode=false;
    live.bridge=OHC_HOTSPOT_BRIDGE_DOWN;
    assert(!demo_owned_radio_read(&radio,&stage,NULL) && stage==OHC_HOTSPOT_RADIO_CHANNEL_QUERY_FAILED);
    live=(ohc_hotspot_facts){OHC_HOTSPOT_OFF,OHC_HOTSPOT_BRIDGE_UP};
    assert(!demo_owned_radio_read(&radio,&stage,NULL) && stage==OHC_HOTSPOT_RADIO_CHANNEL_QUERY_FAILED);
    live.state=OHC_HOTSPOT_ON;fact=INDEX_CHANGED;index_calls=0;
    assert(!demo_owned_radio_read(&radio,&stage,NULL) && stage==OHC_HOTSPOT_RADIO_INTERFACE_CHANGED);
    fact=GOOD;calls=0;deny_bssid=true;
    assert(demo_owned_radio_read(&radio,&stage,NULL) && radio.bssid_unavailable && !radio.frequency_mhz);
    assert(ohc_hotspot_radio_has_station(&radio,phone));
    deny_bssid=false;deny_channel=false;deny_mode=true;
    puts("DEMO_OWNED_UNKNOWN_CHANNEL_OK;SYNTHETIC");
    fact=GOOD;live.state=OHC_HOTSPOT_OFF;
    assert(!ohc_hotspot_radio_read_diagnostic(&radio,&stage,&detail) &&
        stage==OHC_HOTSPOT_RADIO_MODE_QUERY_FAILED && detail.error==EACCES && detail.sample==1);
    live=(ohc_hotspot_facts){OHC_HOTSPOT_ON,OHC_HOTSPOT_BRIDGE_DOWN};
    assert(!ohc_hotspot_radio_read(&radio));
    puts("DEMO_LIVE_AP_MODE_DENIAL_OK;SYNTHETIC");
#elif defined(OHC_DEMO_LOCAL_OBSERVER)
    /* Observer uses the same live AP gate, with its own two-argument API. */
    fact=GOOD;deny_mode=true;calls=0;index_calls=0;
    ohc_hotspot_radio_result stage;
    assert(ohc_hotspot_radio_read_diagnostic(&radio,&stage));
    assert(stage==OHC_HOTSPOT_RADIO_OK && radio.frequency_mhz==2437 &&
        radio.interface_index==18 && !memcmp(radio.bssid,ap,6));
    live=(ohc_hotspot_facts){OHC_HOTSPOT_OFF,OHC_HOTSPOT_BRIDGE_DOWN};
    calls=0;index_calls=0;
    assert(!ohc_hotspot_radio_read_diagnostic(&radio,&stage) &&
        stage==OHC_HOTSPOT_RADIO_MODE_QUERY_FAILED && calls==1);
    puts("DEMO_OBSERVER_LIVE_AP_MODE_DENIAL_OK;SYNTHETIC");
#endif
    assert(opens==closes);
    puts("HOTSPOT_RADIO_PIN_AND_STATION_TABLE_OK;SYNTHETIC_IOCTL_REPLIES");
#ifdef OHC_DEMO_LOCAL_OWNER
    puts("DEMO_MODE_IOCTL_FAILURE_AND_OVERSIZE_DISTINGUISHED");
#endif
    return 0;
}
