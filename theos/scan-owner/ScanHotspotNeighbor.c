#define _DARWIN_C_SOURCE 1
#include "ScanHotspotNeighbor.h"
#include <arpa/inet.h>
#include <net/if_dl.h>
#include <sys/sysctl.h>
#include <string.h>
#include <sys/socket.h>
#include <time.h>

#ifdef OHC_HOTSPOT_NEIGHBOR_TEST
#define OHC_NEIGHBOR_SCOPE
#else
#define OHC_NEIGHBOR_SCOPE static
#endif

/* iPhoneOS does not export net/route.h. Decode only the stable RTM_GET
 * fields from XNU xnu-8020.140.41 bsd/net/{route.h,rtsock.c}. A macOS test
 * cross-checks these offsets with the actual SDK struct. */
enum {
    route_header_size=92, route_version=5, route_get=4,
    route_dst=1, route_gateway=2,
    flag_up=1, flag_gateway=2, flag_host=4, flag_reject=8,
    flag_neighbor=0x400, flag_static=0x800, flag_blackhole=0x1000, flag_announce=0x4000,
    flag_local=0x200000, flag_condemned=0x2000000, flag_proxy=0x8000000, flag_dead=0x20000000
};
static uint16_t u16(const uint8_t *wire) {uint16_t n;memcpy(&n,wire,sizeof(n));return n;}
static uint32_t u32(const uint8_t *wire) {uint32_t n;memcpy(&n,wire,sizeof(n));return n;}

/* XNU route sysctl messages round sockaddr lengths to four bytes even for
 * LP64. Read fields without assuming alignment of successive messages. */
OHC_NEIGHBOR_SCOPE bool ohc_hotspot_neighbor_scan(const void *data,size_t size,unsigned index,
        uint32_t ipv4,const uint8_t *station,int64_t now) {
    if(!data || !size || !index || index>UINT16_MAX || !ipv4 || !station || now<=0 ||
       (station[0]&1) || !memcmp(station,(const uint8_t[6]){0},6))return false;
    const uint8_t *cursor=data;
    bool found=false;
    while(size) {
        if(size<route_header_size)return false;
        const size_t width=u16(cursor);
        if(cursor[2]!=route_version || cursor[3]!=route_get || width<route_header_size || width>size)return false;
        const uint8_t *next=cursor+width;
        const uint8_t *address=cursor+route_header_size;
        const unsigned entry_index=u16(cursor+4);
        const uint32_t flags=u32(cursor+8), addresses=u32(cursor+12), error=u32(cursor+24);
        const int32_t expiry=(int32_t)u32(cursor+48);
        cursor=next;size-=width;
        if(entry_index!=index)continue;
        if(!(addresses&route_dst) || (size_t)(next-address)<sizeof(struct sockaddr_in))return false;
        struct sockaddr_in dst;
        memcpy(&dst,address,sizeof(dst));
        if(dst.sin_family!=AF_INET || dst.sin_len!=sizeof(dst))return false;
        if(dst.sin_addr.s_addr!=ipv4)continue;
        const unsigned required=flag_up|flag_host|flag_neighbor;
        const unsigned forbidden=flag_gateway|flag_static|flag_reject|flag_blackhole|flag_announce|
            flag_local|flag_condemned|flag_proxy|flag_dead;
        if(found || error || (addresses&(route_dst|route_gateway))!=(route_dst|route_gateway) ||
           (flags&required)!=required || (flags&forbidden) || expiry<=now || (u16(address+14)&1))return false;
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
    int query[]={CTL_NET,PF_ROUTE,0,AF_INET,private_flags_dump,flag_neighbor};
    uint8_t snapshot[32768];size_t length=sizeof(snapshot);
    if(sysctl(query,sizeof(query)/sizeof(query[0]),snapshot,&length,NULL,0) || length>sizeof(snapshot))return false;
    return ohc_hotspot_neighbor_scan(snapshot,length,index,ipv4,station,time(NULL));
}
