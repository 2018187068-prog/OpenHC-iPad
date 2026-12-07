#define _DARWIN_C_SOURCE 1
#include "ScanHotspotNeighbor.h"
#include <arpa/inet.h>
#include <net/if_dl.h>
#include <net/route.h>
#include <sys/sysctl.h>
#include <string.h>
#include <sys/socket.h>
#include <time.h>

#ifdef OHC_HOTSPOT_NEIGHBOR_TEST
#define OHC_NEIGHBOR_SCOPE
#else
#define OHC_NEIGHBOR_SCOPE static
#endif

/* XNU route sysctl messages round sockaddr lengths to four bytes even for
 * LP64. Copy headers rather than assuming alignment of successive messages. */
OHC_NEIGHBOR_SCOPE bool ohc_hotspot_neighbor_scan(const void *data,size_t size,unsigned index,
        uint32_t ipv4,const uint8_t *station,int64_t now) {
    if(!data || !size || !index || index>UINT16_MAX || !ipv4 || !station || now<=0 ||
       (station[0]&1) || !memcmp(station,(const uint8_t[6]){0},6))return false;
    const uint8_t *cursor=data;
    bool found=false;
    while(size) {
        struct rt_msghdr header;
        if(size<sizeof(header))return false;
        memcpy(&header,cursor,sizeof(header));
        const size_t width=header.rtm_msglen;
        if(header.rtm_version!=RTM_VERSION || width<sizeof(header) || width>size)return false;
        const uint8_t *next=cursor+width;
        const uint8_t *address=cursor+sizeof(header);
        cursor=next;size-=width;
        if(header.rtm_index!=index)continue;
        if(!(header.rtm_addrs&RTA_DST) || (size_t)(next-address)<sizeof(struct sockaddr_in))return false;
        struct sockaddr_in dst;
        memcpy(&dst,address,sizeof(dst));
        if(dst.sin_family!=AF_INET || dst.sin_len!=sizeof(dst))return false;
        if(dst.sin_addr.s_addr!=ipv4)continue;
        if(found || header.rtm_errno || (header.rtm_addrs&(RTA_DST|RTA_GATEWAY))!=(RTA_DST|RTA_GATEWAY) ||
           (header.rtm_flags&(RTF_UP|RTF_HOST|RTF_LLINFO))!=(RTF_UP|RTF_HOST|RTF_LLINFO) ||
           (header.rtm_flags&(RTF_GATEWAY|RTF_STATIC|RTF_REJECT|RTF_BLACKHOLE)) ||
           header.rtm_rmx.rmx_expire<=now)return false;
        address+=(dst.sin_len+3u)&~3u;
        const size_t base=offsetof(struct sockaddr_dl,sdl_data);
        if((size_t)(next-address)<base)return false;
        struct sockaddr_dl link={0};
        memcpy(&link,address,base);
        const size_t mac_offset=base+link.sdl_nlen;
        if(link.sdl_family!=AF_LINK || link.sdl_index!=index || link.sdl_alen!=6 ||
           link.sdl_len>(size_t)(next-address) || mac_offset+6>link.sdl_len ||
           memcmp(address+mac_offset,station,6))return false;
        found=true;
    }
    return found;
}

bool ohc_hotspot_neighbor_matches(unsigned index,uint32_t ipv4,const uint8_t station[6]) {
    /* NET_RT_FLAGS_PRIV is 10 in XNU. A redacted or denied dump cannot match.
     * Use a bounded single snapshot. Never initiate ARP or change the cache. */
    enum { private_flags_dump=10 };
    int query[]={CTL_NET,PF_ROUTE,0,AF_INET,private_flags_dump,RTF_LLINFO};
    uint8_t snapshot[32768];size_t length=sizeof(snapshot);
    if(sysctl(query,sizeof(query)/sizeof(query[0]),snapshot,&length,NULL,0) || length>sizeof(snapshot))return false;
    return ohc_hotspot_neighbor_scan(snapshot,length,index,ipv4,station,time(NULL));
}
