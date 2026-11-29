#include "ScanVideoChannel.h"
#include <limits.h>
#include <string.h>
static void put64(uint8_t *b,uint64_t n) {for(int i=7;i>=0;i--){b[i]=(uint8_t)n;n>>=8;}}
static uint64_t get64(const uint8_t *b) {uint64_t n=0;for(int i=0;i<8;i++)n=(n<<8)|b[i];return n;}
static void put32(uint8_t *b,uint32_t n) {b[0]=(uint8_t)(n>>24);b[1]=(uint8_t)(n>>16);b[2]=(uint8_t)(n>>8);b[3]=(uint8_t)n;}
static uint32_t get32(const uint8_t *b) {return ((uint32_t)b[0]<<24)|((uint32_t)b[1]<<16)|((uint32_t)b[2]<<8)|b[3];}
static bool any(const uint8_t *b,size_t n) {uint8_t v=0;for(size_t i=0;i<n;i++)v|=b[i];return v!=0;}
void ohc_video_channel_close(ohc_video_channel *s) {
    if(s->bytes && s->capacity)memset(s->bytes,0,s->capacity);
    s->closed=true;s->used=s->expected=s->offset=0;s->awaiting_result=false;
}
static bool tick(ohc_video_channel *s,int64_t now) {
    if(s->closed)return false;
    if(now<0 || now<s->last_now || now>=s->binding.deadline) {ohc_video_channel_close(s);return false;}
    s->last_now=now;return true;
}
bool ohc_video_channel_init(ohc_video_channel *s,const ohc_video_binding *b,uint8_t *bytes,size_t n,bool writer,int64_t now) {
    *s=(ohc_video_channel){.closed=true};
    if(!b || !bytes || n<=OHC_VIDEO_CHANNEL_HEADER || n>OHC_VIDEO_CHANNEL_HEADER+OHC_VIDEO_MAX_AU ||
       now<0 || !b->generation || b->deadline<=now || b->deadline-now>240000 ||
       !any(b->instance,16) || !any(b->peer,32) || !any(b->profile,32))return false;
    s->binding=*b;s->bytes=bytes;s->capacity=n;s->last_now=now;s->closed=false;s->writer=writer;memset(bytes,0,n);return true;
}
static bool annex(const uint8_t *b,size_t n) {
    ohc_h264_nal ranges[OHC_VIDEO_MAX_NALS];size_t count=0;return ohc_h264_nals(b,n,ranges,&count)!=0;
}
static void header(uint8_t *b,const ohc_video_binding *v,uint64_t seq,int64_t pts,bool gap,size_t size) {
    memset(b,0,OHC_VIDEO_CHANNEL_HEADER);memcpy(b,"OHVA",4);b[4]=1;b[5]=gap?1:0;
    memcpy(b+8,v->instance,16);put64(b+24,v->generation);put64(b+32,(uint64_t)v->deadline);
    memcpy(b+40,v->peer,32);memcpy(b+72,v->profile,32);put64(b+104,seq);put64(b+112,(uint64_t)pts);
    b[120]=(uint8_t)(size>>24);b[121]=(uint8_t)(size>>16);b[122]=(uint8_t)(size>>8);b[123]=(uint8_t)size;
}
bool ohc_video_channel_queue(ohc_video_channel *s,const uint8_t *b,size_t n,int64_t pts,bool gap,int64_t now) {
    if(!tick(s,now) || !s->writer || s->used || s->awaiting_result || !b || !n || n>s->capacity-OHC_VIDEO_CHANNEL_HEADER ||
       pts<0 || s->sequence==UINT64_MAX || !annex(b,n))return false;
    header(s->bytes,&s->binding,++s->sequence,pts,gap,n);memcpy(s->bytes+OHC_VIDEO_CHANNEL_HEADER,b,n);
    s->used=n+OHC_VIDEO_CHANNEL_HEADER;s->offset=0;return true;
}
const uint8_t *ohc_video_channel_pending(ohc_video_channel *s,size_t *n,int64_t now) {
    *n=0;if(!tick(s,now) || !s->writer || !s->used)return NULL;*n=s->used-s->offset;return s->bytes+s->offset;
}
bool ohc_video_channel_written(ohc_video_channel *s,size_t n,int64_t now) {
    if(!tick(s,now) || !s->writer || !n || n>s->used-s->offset)return false;
    memset(s->bytes+s->offset,0,n);s->offset+=n;
    if(s->offset==s->used){s->offset=s->used=0;s->awaiting_result=true;}
    return true;
}
bool ohc_video_channel_acknowledged(ohc_video_channel *s,uint64_t sequence,int64_t now) {
    if(!tick(s,now) || !s->writer || !s->awaiting_result || !sequence || sequence!=s->sequence)return false;
    s->awaiting_result=false;return true;
}
static bool validate(ohc_video_channel *s) {
    const uint8_t *b=s->bytes;uint8_t wanted[OHC_VIDEO_CHANNEL_HEADER];
    uint64_t pts=get64(b+112);size_t n=((size_t)b[120]<<24)|((size_t)b[121]<<16)|((size_t)b[122]<<8)|b[123];
    if(b[5]>1 || !n || n>s->capacity-OHC_VIDEO_CHANNEL_HEADER || pts>INT64_MAX || s->sequence==UINT64_MAX)return false;
    header(wanted,&s->binding,s->sequence+1,(int64_t)pts,b[5]!=0,n);
    if(memcmp(b,wanted,sizeof(wanted)))return false;
    s->expected=OHC_VIDEO_CHANNEL_HEADER+n;return true;
}
bool ohc_video_channel_feed(ohc_video_channel *s,const uint8_t *b,size_t n,int64_t now,ohc_video_unit sink,void *context) {
    if(!tick(s,now))return false;
    if(s->writer || !b || !n || n>65536 || !sink || s->offset)goto failed;
    while(n) {
        size_t target=s->expected?s->expected:OHC_VIDEO_CHANNEL_HEADER;
        size_t take=target-s->used;if(take>n)take=n;
        memcpy(s->bytes+s->used,b,take);s->used+=take;b+=take;n-=take;
        if(s->used==OHC_VIDEO_CHANNEL_HEADER && !s->expected && !validate(s))goto failed;
        if(s->expected && s->used==s->expected) {
            size_t size=s->used-OHC_VIDEO_CHANNEL_HEADER;
            if(!annex(s->bytes+OHC_VIDEO_CHANNEL_HEADER,size) ||
               !sink(context,s->bytes+OHC_VIDEO_CHANNEL_HEADER,size,(int64_t)get64(s->bytes+112),s->bytes[5]!=0) || s->closed)goto failed;
            s->sequence++;memset(s->bytes,0,s->used);s->used=s->expected=0;
        }
    }return true;
failed:ohc_video_channel_close(s);return false;
}
bool ohc_video_result_encode(const ohc_video_result *r,uint8_t out[OHC_VIDEO_RESULT_FRAME]) {
    if(!r || !out || !r->binding.generation || r->binding.deadline<=0 ||
       !any(r->binding.instance,16) || !any(r->binding.peer,32) || !any(r->binding.profile,32) ||
       !r->sequence || r->displayed_frames>r->decoded_frames ||
       r->decoded_frames>r->enqueued_frames ||
       (r->state!=OHC_VIDEO_RESULT_ENQUEUED && r->state!=OHC_VIDEO_RESULT_REJECTED &&
        r->state!=OHC_VIDEO_RESULT_TERMINAL) ||
       (r->state==OHC_VIDEO_RESULT_ENQUEUED && r->enqueued_frames==0) ||
       (r->state!=OHC_VIDEO_RESULT_TERMINAL && r->reason!=0) ||
       (r->state==OHC_VIDEO_RESULT_TERMINAL && r->reason==0))return false;
    memset(out,0,OHC_VIDEO_RESULT_FRAME);memcpy(out,"OHVR",4);out[4]=1;out[5]=(uint8_t)r->state;
    memcpy(out+8,r->binding.instance,16);put64(out+24,r->binding.generation);
    put64(out+32,(uint64_t)r->binding.deadline);memcpy(out+40,r->binding.peer,32);
    memcpy(out+72,r->binding.profile,32);put64(out+104,r->sequence);
    put64(out+112,r->decoded_frames);put64(out+120,r->enqueued_frames);
    put64(out+128,r->displayed_frames);put32(out+136,r->reason);return true;
}
void ohc_video_result_channel_close(ohc_video_result_channel *s) {
    if(!s)return;memset(s->bytes,0,sizeof(s->bytes));s->used=0;s->closed=true;
}
bool ohc_video_result_channel_init(ohc_video_result_channel *s,const ohc_video_binding *b,int64_t now) {
    if(!s)return false;memset(s,0,sizeof(*s));s->closed=true;
    if(!b || now<0 || !b->generation || b->deadline<=now || b->deadline-now>240000 ||
       !any(b->instance,16) || !any(b->peer,32) || !any(b->profile,32))return false;
    s->binding=*b;s->last_now=now;s->closed=false;return true;
}
static bool resultTick(ohc_video_result_channel *s,int64_t now) {
    if(s->closed)return false;
    if(now<0 || now<s->last_now || now>=s->binding.deadline) {ohc_video_result_channel_close(s);return false;}
    s->last_now=now;return true;
}
bool ohc_video_result_channel_feed(ohc_video_result_channel *s,const uint8_t *bytes,size_t n,int64_t now,
    ohc_video_result_sink sink,void *context) {
    if(!resultTick(s,now) || !bytes || !n || n>OHC_VIDEO_RESULT_FRAME-s->used || !sink)goto resultFailed;
    memcpy(s->bytes+s->used,bytes,n);s->used+=n;
    if(s->used<OHC_VIDEO_RESULT_FRAME)return true;
    const uint8_t *b=s->bytes;ohc_video_result r={0};
    if(memcmp(b,"OHVR",4) || b[4]!=1 || b[6] || b[7] ||
       memcmp(b+8,s->binding.instance,16) || get64(b+24)!=s->binding.generation ||
       get64(b+32)!=(uint64_t)s->binding.deadline || memcmp(b+40,s->binding.peer,32) ||
       memcmp(b+72,s->binding.profile,32) || get64(b+104)!=s->sequence+1 ||
       get64(b+112)<s->decoded_frames || get64(b+120)<s->enqueued_frames ||
       get64(b+128)<s->displayed_frames || get64(b+128)>get64(b+112) ||
       get64(b+112)>get64(b+120) || get32(b+140)!=0)goto resultFailed;
    r.binding=s->binding;r.sequence=get64(b+104);r.decoded_frames=get64(b+112);
    r.enqueued_frames=get64(b+120);r.displayed_frames=get64(b+128);r.reason=get32(b+136);
    r.state=(ohc_video_result_state)b[5];
    if((r.state!=OHC_VIDEO_RESULT_ENQUEUED && r.state!=OHC_VIDEO_RESULT_REJECTED &&
        r.state!=OHC_VIDEO_RESULT_TERMINAL) ||
       (r.state==OHC_VIDEO_RESULT_ENQUEUED && !r.enqueued_frames) ||
       (r.state!=OHC_VIDEO_RESULT_TERMINAL && r.reason) ||
       (r.state==OHC_VIDEO_RESULT_TERMINAL && !r.reason) || !sink(context,&r))goto resultFailed;
    s->sequence=r.sequence;s->decoded_frames=r.decoded_frames;
    s->enqueued_frames=r.enqueued_frames;s->displayed_frames=r.displayed_frames;
    memset(s->bytes,0,sizeof(s->bytes));s->used=0;return true;
resultFailed:ohc_video_result_channel_close(s);return false;
}
