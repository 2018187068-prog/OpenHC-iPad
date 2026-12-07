#define _DARWIN_C_SOURCE 1
#include "../theos/scan-owner/ScanHotspotNeighbor.h"
#include <arpa/inet.h>
#include <assert.h>
#include <net/if_dl.h>
#include <net/route.h>
#include <stdio.h>
#include <string.h>

_Static_assert(sizeof(struct rt_msghdr)==92 && offsetof(struct rt_msghdr,rtm_errno)==24 &&
    offsetof(struct rt_msghdr,rtm_rmx)+offsetof(struct rt_metrics,rmx_expire)==48,"routing header ABI");

static const uint8_t station[6]={2,1,2,3,4,5};
static const unsigned interface=13;
static size_t record(uint8_t *bytes,unsigned index,uint32_t ipv4,int flags,int expiry,const uint8_t *mac) {
    struct sockaddr_in dst={.sin_len=sizeof(dst),.sin_family=AF_INET,.sin_addr={.s_addr=ipv4}};
    struct sockaddr_dl link={.sdl_family=AF_LINK,.sdl_index=index,.sdl_nlen=4,.sdl_alen=6};
    link.sdl_len=offsetof(struct sockaddr_dl,sdl_data)+link.sdl_nlen+link.sdl_alen;
    memcpy(link.sdl_data,"test",4);memcpy(link.sdl_data+4,mac,6);
    const size_t width=sizeof(struct rt_msghdr)+sizeof(dst)+((link.sdl_len+3u)&~3u);
    struct rt_msghdr header={.rtm_version=RTM_VERSION,.rtm_type=RTM_GET,.rtm_index=index,.rtm_msglen=width,
        .rtm_addrs=RTA_DST|RTA_GATEWAY,.rtm_flags=flags,.rtm_rmx={.rmx_expire=expiry}};
    memset(bytes,0,width);
    memcpy(bytes,&header,sizeof(header));
    memcpy(bytes+sizeof(header),&dst,sizeof(dst));
    memcpy(bytes+sizeof(header)+sizeof(dst),&link,link.sdl_len);
    return width;
}
int main(void) {
    uint32_t peer=inet_addr("192.0.2.2"),other=inet_addr("192.0.2.3");
    const int dynamic=RTF_UP|RTF_HOST|RTF_LLINFO;
    const uint8_t different[6]={6,1,2,3,4,5};
    uint8_t data[1024];
    size_t n=record(data,interface,peer,dynamic,101,station);
    assert(ohc_hotspot_neighbor_scan(data,n,interface,peer,station,100));
    assert(!ohc_hotspot_neighbor_scan(data,n-1,interface,peer,station,100));
    assert(!ohc_hotspot_neighbor_scan(data,n,interface+1,peer,station,100));
    assert(!ohc_hotspot_neighbor_scan(data,n,interface,other,station,100));
    assert(!ohc_hotspot_neighbor_scan(data,n,interface,peer,different,100));
    assert(!ohc_hotspot_neighbor_scan(data,n,interface,peer,station,101));
    size_t more=record(data+n,interface,other,dynamic,101,different);
    assert(ohc_hotspot_neighbor_scan(data,n+more,interface,peer,station,100));
    more=record(data+n,interface+1,peer,dynamic,101,different);
    assert(ohc_hotspot_neighbor_scan(data,n+more,interface,peer,station,100));
    more=record(data+n,interface,peer,dynamic,101,station);
    assert(!ohc_hotspot_neighbor_scan(data,n+more,interface,peer,station,100));
    n=record(data,interface,peer,dynamic|RTF_STATIC,101,station);
    assert(!ohc_hotspot_neighbor_scan(data,n,interface,peer,station,100));
    n=record(data,interface,peer,dynamic|RTF_GATEWAY,101,station);
    assert(!ohc_hotspot_neighbor_scan(data,n,interface,peer,station,100));
    n=record(data,interface,peer,dynamic|RTF_PROTO2,101,station);
    assert(!ohc_hotspot_neighbor_scan(data,n,interface,peer,station,100));
    n=record(data,interface,peer,dynamic,101,station);
    const uint16_t proxy=1;
    memcpy(data+sizeof(struct rt_msghdr)+14,&proxy,sizeof(proxy));
    assert(!ohc_hotspot_neighbor_scan(data,n,interface,peer,station,100));
    n=record(data,interface,peer,dynamic,0,station);
    assert(!ohc_hotspot_neighbor_scan(data,n,interface,peer,station,100));
    n=record(data,interface,peer,dynamic,101,station);
    data[sizeof(struct rt_msghdr)+sizeof(struct sockaddr_in)]=1;
    assert(!ohc_hotspot_neighbor_scan(data,n,interface,peer,station,100));
    puts("HOTSPOT_SCOPED_NEIGHBOR_MATCH_OK;SYNTHETIC_ROUTING_TABLE");
    return 0;
}
