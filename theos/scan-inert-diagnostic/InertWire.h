#ifndef OHC_INERT_WIRE_H
#define OHC_INERT_WIRE_H
#include <stdbool.h>
#include <stdint.h>
#include <string.h>

/* Fixed-size byte protocol, with a separate eight-byte synthetic snapshot.
 * Snapshot: schema=1, test pattern 0x53/0xA7, sample count=3, hold ms (BE), reserved=0. */
enum { ID_META=40, ID_FRAME=48, ID_NONCE=16, ID_FD=3, ID_WORK_MS=3000, ID_CLEAN_MS=1200, ID_HOLD_MS=1800 };
enum { ID_PIN=1, ID_CONFIG=2, ID_STAGED=3, ID_RECEIPT=4, ID_FINISH=0x46 };
static inline uint64_t id_u64(const uint8_t *p) {
    uint64_t v=0;for(int i=0;i<8;i++)v=(v<<8)|p[i];return v;
}
static inline void id_put(uint8_t *p,uint64_t v) {
    for(int i=7;i>=0;i--){p[i]=(uint8_t)v;v>>=8;}
}
static inline void id_frame(uint8_t *p,uint8_t role,const uint8_t *nonce,uint64_t generation,int64_t deadline) {
    memcpy(p,"OID2",4);p[4]=role;p[5]=1;p[6]=0;p[7]=0;
    memcpy(p+8,nonce,ID_NONCE);id_put(p+24,generation);id_put(p+32,(uint64_t)deadline);
    memset(p+ID_META,0,ID_FRAME-ID_META);
    if(role==ID_CONFIG) {
        const uint8_t snapshot[]={1,0x53,0xA7,3,ID_HOLD_MS>>8,ID_HOLD_MS&255,0,0};
        memcpy(p+ID_META,snapshot,sizeof(snapshot));
    }
}
static inline bool id_time(int64_t *last,int64_t now,int64_t end) {
    if(now<0 || now<*last || now>=end)return false;
    *last=now;return true;
}
static inline bool id_pin(const uint8_t *p,int64_t now) {
    unsigned bits=0;for(int i=8;i<24;i++)bits|=p[i];
    uint64_t end=id_u64(p+32);
    return !memcmp(p,"OID2\1\1\0\0",8) && !memcmp(p+ID_META,"\0\0\0\0\0\0\0\0",8) &&
           bits && id_u64(p+24) && now>=0 && end<=INT64_MAX && end>(uint64_t)now && end-(uint64_t)now<=ID_WORK_MS;
}
static inline bool id_fields(const uint8_t *frame,const uint8_t *other,uint8_t role,unsigned size) {
    return other[4]==role && !memcmp(frame,other,4) && !memcmp(frame+5,other+5,size-5);
}
static inline bool id_config(const uint8_t *pin,const uint8_t *config) {
    const uint8_t *v=config+ID_META;
    return id_fields(pin,config,ID_CONFIG,ID_META) && v[0]==1 && v[1]==0x53 && v[2]==0xA7 && v[3]==3 &&
           (unsigned)(v[4]*256+v[5])==ID_HOLD_MS && !v[6] && !v[7];
}
static inline bool id_match(const uint8_t *config,const uint8_t *reply,uint8_t role) {
    return id_fields(config,reply,role,ID_FRAME);
}
#endif
