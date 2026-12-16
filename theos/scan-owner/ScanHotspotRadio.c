#define _DARWIN_C_SOURCE 1
#include "ScanHotspotRadio.h"
#include "ScanHotspotRadioABI.h"
#include <string.h>
#if defined(OHC_DEMO_LOCAL_OWNER) || defined(OHC_DEMO_LOCAL_OBSERVER)
#define DEMO_RADIO_LIVE_FALLBACK 1
#include <errno.h>
#include "ScanHotspotMIS.h"
#else
#define DEMO_RADIO_LIVE_FALLBACK 0
#endif
#ifdef OHC_DEMO_LOCAL_OWNER
#define MODE_DETAIL_ARG(arg) , arg
#else
#define MODE_DETAIL_ARG(arg)
#endif
#if DEMO_RADIO_LIVE_FALLBACK
typedef struct {int32_t rc,error;uint32_t length;} radio_failure;
#define RADIO_FAILURE_ARG(arg) , arg
#else
#define RADIO_FAILURE_ARG(arg)
#endif
#if defined(__APPLE__) && !defined(OHC_HOTSPOT_RADIO_TEST)
#include <fcntl.h>
#include <net/if.h>
#include <sys/ioctl.h>
#include <sys/socket.h>
#include <unistd.h>
#endif

static bool station_address(const uint8_t *a) {
    return a && !(a[0]&1) && memcmp(a,(const uint8_t[6]){0},6);
}
static int hex_digit(char c) {
    if(c>='0' && c<='9')return c-'0';
    if(c>='a' && c<='f')return c-'a'+10;
    if(c>='A' && c<='F')return c-'A'+10;
    return -1;
}
bool ohc_hotspot_parse_mac(const char *text,uint8_t out[6]) {
    if(!out)return false;
    memset(out,0,6);
    if(!text || strlen(text)!=17)return false;
    uint8_t parsed[6];
    for(unsigned i=0;i<6;i++) {
        int high=hex_digit(text[3*i]),low=hex_digit(text[3*i+1]);
        if(high<0 || low<0 || (i<5 && text[3*i+2]!=':'))return false;
        parsed[i]=(uint8_t)((high<<4)|low);
    }
    if(!station_address(parsed))return false;
    memcpy(out,parsed,6);
    return true;
}

#if defined(__APPLE__) || defined(OHC_HOTSPOT_RADIO_TEST)
#ifndef OHC_HOTSPOT_RADIO_TEST
static const char interface_name[]="ap1";
struct radio_ioctl {
    char name[IFNAMSIZ];
    int type, value;
    uint32_t length;
    void *data;
};
_Static_assert(sizeof(struct radio_ioctl)==40,"unexpected iOS arm64 Apple80211 request ABI");
static int radio_open(void) {
    const int fd=socket(AF_INET,SOCK_DGRAM,0);
    if(fd<0)return -1;
    if(fcntl(fd,F_SETFD,FD_CLOEXEC)==0)return fd;
    close(fd);return -1;
}
static unsigned radio_index(void) {return if_nametoindex(interface_name);}

static bool radio_close(int fd) {return close(fd)==0;}
#else
#define radio_open ohc_test_radio_open
#define radio_index ohc_test_radio_index
#define radio_get ohc_test_radio_get
#define radio_close ohc_test_radio_close
#endif

#if !defined(OHC_HOTSPOT_RADIO_TEST) || DEMO_RADIO_LIVE_FALLBACK
#ifdef OHC_HOTSPOT_RADIO_TEST
int ohc_test_radio_ioctl(int,int,void *,uint32_t *);
#undef radio_get
#endif
static bool radio_get(int fd,int type,void *value,uint32_t size,uint32_t *received
    RADIO_FAILURE_ARG(radio_failure *failure)) {
#ifndef OHC_HOTSPOT_RADIO_TEST
    struct radio_ioctl request={.type=type,.length=size,.data=value};
    memcpy(request.name,interface_name,sizeof(interface_name));
    const int rc=ioctl(fd,_IOWR('i',201,struct radio_ioctl),&request);
#else
    struct {uint32_t length;} request={size};
    const int rc=ohc_test_radio_ioctl(fd,type,value,&request.length);
#endif
#if DEMO_RADIO_LIVE_FALLBACK
    const int saved_error=rc==-1?errno:0; /* Capture before close or any other call. */
    if(rc || request.length>size) {
        if(failure)*failure=(radio_failure){.rc=rc,.error=saved_error,.length=request.length};
        return false;
    }
#else
    if(rc || request.length>size)return false;
#endif
    *received=request.length;
    return true;
}
#endif

static unsigned frequency(unsigned channel,unsigned flags) {
    switch(flags&(OHC_AP_BAND_2|OHC_AP_BAND_5)) {
        case OHC_AP_BAND_2:return channel==14?2484:channel>=1 && channel<=13?2407+5*channel:0;
        case OHC_AP_BAND_5:return channel>=32 && channel<=177?5000+5*channel:0;
        default:return 0;
    }
}
static bool same(const ohc_hotspot_radio *a,const ohc_hotspot_radio *b) {
#ifdef OHC_DEMO_LOCAL_OWNER
    if(a->bssid_unavailable!=b->bssid_unavailable || a->channel_unavailable!=b->channel_unavailable)return false;
#endif
    return a->interface_index==b->interface_index && a->frequency_mhz==b->frequency_mhz && !memcmp(a->bssid,b->bssid,6);
}
#if DEMO_RADIO_LIVE_FALLBACK && (defined(__APPLE__) || defined(OHC_HOTSPOT_RADIO_TEST))
/* An inaccessible mode is not a positive mode reply. On the fixed ap1 only,
 * require live MIS ON and the IPv4 bridge before reading actual AP parameters.
 * The same check runs on both sides of the station-table read. */
static bool demo_live_hotspot(void) {
    ohc_hotspot_platform platform;
    if(!ohc_hotspot_mis_platform(&platform))return false;
    const ohc_hotspot_facts facts=platform.sample(platform.context);
    return facts.state==OHC_HOTSPOT_ON && facts.bridge==OHC_HOTSPOT_BRIDGE_UP;
}
#endif
static bool read_on(int fd,ohc_hotspot_radio *out,ohc_hotspot_radio_result *result
    MODE_DETAIL_ARG(demo_radio_mode_failure *detail) MODE_DETAIL_ARG(bool owned)) {
    const unsigned before=radio_index();
    ohc_ap_mode mode={0};ohc_ap_bssid bssid={0};ohc_ap_channel channel={0};
    uint32_t received;
    if(!before) {*result=OHC_HOTSPOT_RADIO_INTERFACE_MISSING;return false;}
#if DEMO_RADIO_LIVE_FALLBACK
    radio_failure mode_error={0};
#endif
    if(!radio_get(fd,OHC_AP_GET_MODE,&mode,sizeof(mode),&received RADIO_FAILURE_ARG(&mode_error))) {
#if DEMO_RADIO_LIVE_FALLBACK
        if(mode_error.rc!=-1 || mode_error.error!=EACCES || !demo_live_hotspot()) {
#ifdef OHC_DEMO_LOCAL_OWNER
            if(detail)*detail=(demo_radio_mode_failure){.sample=1,.ioctl_result=mode_error.rc,.error=mode_error.error,.length=mode_error.length};
#endif
            *result=OHC_HOTSPOT_RADIO_MODE_QUERY_FAILED;return false;
        }
#else
        *result=OHC_HOTSPOT_RADIO_MODE_QUERY_FAILED;return false;
#endif
    } else if(received!=sizeof(mode) || mode.version!=1 || mode.mode!=OHC_AP_HOST_MODE) {
        *result=OHC_HOTSPOT_RADIO_MODE_INVALID;return false;
    }
#if DEMO_RADIO_LIVE_FALLBACK
    radio_failure bssid_error={0};
#endif
    const bool have_bssid=radio_get(fd,OHC_AP_GET_BSSID,&bssid,sizeof(bssid),&received RADIO_FAILURE_ARG(&bssid_error));
    if(!have_bssid) {
#ifdef OHC_DEMO_LOCAL_OWNER
        if(!owned || bssid_error.rc!=-1 || bssid_error.error!=EACCES || !demo_live_hotspot()) {
            if(detail)*detail=(demo_radio_mode_failure){.sample=1,.ioctl_result=bssid_error.rc,.error=bssid_error.error,.length=bssid_error.length};
            *result=OHC_HOTSPOT_RADIO_BSSID_QUERY_FAILED;return false;
        }
#else
        *result=OHC_HOTSPOT_RADIO_BSSID_QUERY_FAILED;return false;
#endif
    } else if(received!=sizeof(bssid) || bssid.version!=1 || !station_address(bssid.address)) {
        *result=OHC_HOTSPOT_RADIO_BSSID_INVALID;return false;
    }
#if DEMO_RADIO_LIVE_FALLBACK
    radio_failure channel_error={0};
#endif
    const bool have_channel=radio_get(fd,OHC_AP_GET_CHANNEL,&channel,sizeof(channel),&received RADIO_FAILURE_ARG(&channel_error));
    if(!have_channel) {
#ifdef OHC_DEMO_LOCAL_OWNER
        if(detail)*detail=(demo_radio_mode_failure){.sample=1,.ioctl_result=channel_error.rc,.error=channel_error.error,
            .length=channel_error.length,.channel_query=true};
        if(!owned || channel_error.rc!=-1 || channel_error.error!=EACCES ||
           channel_error.length!=sizeof(channel) || !demo_live_hotspot()) {
            *result=OHC_HOTSPOT_RADIO_CHANNEL_QUERY_FAILED;return false;
        }
#else
        *result=OHC_HOTSPOT_RADIO_CHANNEL_QUERY_FAILED;return false;
#endif
    } else if(received!=sizeof(channel) || channel.version!=1 || channel.channel_version!=1) {
        *result=OHC_HOTSPOT_RADIO_CHANNEL_INVALID;return false;
    }
    if(radio_index()!=before) {*result=OHC_HOTSPOT_RADIO_INTERFACE_CHANGED;return false;}
    const unsigned mhz=have_channel?frequency(channel.number,channel.flags):0;
    if(have_channel && !mhz) {*result=OHC_HOTSPOT_RADIO_BAND_UNSUPPORTED;return false;}
    *out=(ohc_hotspot_radio){.interface_index=before,.frequency_mhz=mhz};
#ifdef OHC_DEMO_LOCAL_OWNER
    out->bssid_unavailable=!have_bssid;
    out->channel_unavailable=!have_channel;
#endif
    if(have_bssid)memcpy(out->bssid,bssid.address,6);
    return true;
}

bool ohc_hotspot_radio_read(ohc_hotspot_radio *out) {
    return ohc_hotspot_radio_read_diagnostic(out,NULL MODE_DETAIL_ARG(NULL));
}

static bool read_pair(ohc_hotspot_radio *out,ohc_hotspot_radio_result *result
    MODE_DETAIL_ARG(demo_radio_mode_failure *detail) MODE_DETAIL_ARG(bool owned)) {
#ifdef OHC_DEMO_LOCAL_OWNER
    if(detail)*detail=(demo_radio_mode_failure){0};
#endif
    if(result)*result=OHC_HOTSPOT_RADIO_OPEN_FAILED;
    if(!out)return false;
    *out=(ohc_hotspot_radio){0};
    int fd=radio_open();if(fd<0)return false;
    ohc_hotspot_radio first,second;
    ohc_hotspot_radio_result failure=OHC_HOTSPOT_RADIO_OK;
    bool read=read_on(fd,&first,&failure MODE_DETAIL_ARG(detail) MODE_DETAIL_ARG(owned));
    if(read) {
#ifdef OHC_DEMO_LOCAL_OWNER
        demo_radio_mode_failure second_detail={0};
#endif
        read=read_on(fd,&second,&failure MODE_DETAIL_ARG(detail?&second_detail:NULL) MODE_DETAIL_ARG(owned));
#ifdef OHC_DEMO_LOCAL_OWNER
        if(detail && second_detail.sample) {
            *detail=second_detail;
            detail->sample=2;
        }
#endif
    }
    if(read && !same(&first,&second)) {failure=OHC_HOTSPOT_RADIO_SAMPLE_INCONSISTENT;read=false;}
    const bool closed=radio_close(fd);
    if(!closed)failure=OHC_HOTSPOT_RADIO_CLOSE_FAILED;
    if(result)*result=read && closed?OHC_HOTSPOT_RADIO_OK:failure;
    if(!closed || !read)return false;
    *out=first;
    return true;
}

bool ohc_hotspot_radio_read_diagnostic(ohc_hotspot_radio *out,ohc_hotspot_radio_result *result
    MODE_DETAIL_ARG(demo_radio_mode_failure *detail)) {
    return read_pair(out,result MODE_DETAIL_ARG(detail) MODE_DETAIL_ARG(false));
}
#ifdef OHC_DEMO_LOCAL_OWNER
bool demo_owned_radio_read(ohc_hotspot_radio *out,ohc_hotspot_radio_result *result,demo_radio_mode_failure *detail) {
    return read_pair(out,result,detail,true);
}
#endif

bool ohc_hotspot_radio_has_station(const ohc_hotspot_radio *expected,const uint8_t station[6]) {
    if(!expected || !expected->interface_index || !station_address(station) ||
       !memcmp(expected->bssid,station,6))return false;
    int fd=radio_open();if(fd<0)return false;
    ohc_hotspot_radio before,after;
    ohc_ap_stations stations={0};uint32_t received;
    ohc_hotspot_radio_result ignored;
#ifdef OHC_DEMO_LOCAL_OWNER
    const bool allow_unavailable=expected->bssid_unavailable || expected->channel_unavailable;
#endif
    bool ok=read_on(fd,&before,&ignored MODE_DETAIL_ARG(NULL) MODE_DETAIL_ARG(allow_unavailable)) && same(expected,&before) &&
        radio_get(fd,OHC_AP_GET_STATIONS,&stations,sizeof(stations),&received RADIO_FAILURE_ARG(NULL)) &&
        stations.version==1 && stations.count<OHC_AP_MAX_STATIONS &&
        (received==sizeof(stations) || received==8+stations.count*sizeof(stations.rows[0]));
    unsigned matches=0;
    if(ok) {
        for(unsigned i=0;i<stations.count;i++) {
            const ohc_ap_station *row=&stations.rows[i];
            if(row->version!=1 || !station_address(row->address) || !memcmp(row->address,before.bssid,6)) {ok=false;break;}
            for(unsigned j=0;j<i;j++)if(!memcmp(row->address,stations.rows[j].address,6)) {ok=false;break;}
            if(!ok)break;
            if(!memcmp(row->address,station,6))matches++;
        }
    }
    ok=ok && matches==1 && read_on(fd,&after,&ignored MODE_DETAIL_ARG(NULL) MODE_DETAIL_ARG(allow_unavailable)) && same(expected,&after);
    return radio_close(fd) && ok;
}
#else
bool ohc_hotspot_radio_read(ohc_hotspot_radio *out) {
    if(out)*out=(ohc_hotspot_radio){0};
    return false;
}
bool ohc_hotspot_radio_read_diagnostic(ohc_hotspot_radio *out,ohc_hotspot_radio_result *result
    MODE_DETAIL_ARG(demo_radio_mode_failure *detail)) {
#ifdef OHC_DEMO_LOCAL_OWNER
    if(detail)*detail=(demo_radio_mode_failure){0};
#endif
    if(out)*out=(ohc_hotspot_radio){0};
    if(result)*result=OHC_HOTSPOT_RADIO_OPEN_FAILED;
    return false;
}
#ifdef OHC_DEMO_LOCAL_OWNER
bool demo_owned_radio_read(ohc_hotspot_radio *out,ohc_hotspot_radio_result *result,demo_radio_mode_failure *detail) {
    return ohc_hotspot_radio_read_diagnostic(out,result,detail);
}
#endif
bool ohc_hotspot_radio_has_station(const ohc_hotspot_radio *expected,const uint8_t station[6]) {
    (void)expected;(void)station;return false;
}
#endif
