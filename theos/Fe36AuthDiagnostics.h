/* Test/Simulator observation only. Never included in a production translation
 * unit. No IO during SEND/close waits: fixed-size numeric records flush only
 * after teardown. errno is preserved; records never participate in decisions. */
#ifndef OPENHC_FE36_AUTH_DIAGNOSTICS_H
#define OPENHC_FE36_AUTH_DIAGNOSTICS_H
#if !defined(OPENHC_BTSTACK_TEST) && !defined(OPENHC_FE35_SIMULATOR_TEST)
#error FE36 diagnostics require the existing test or Simulator branch
#endif
enum { FE36_D_NONE, FE36_D_TIMEOUT, FE36_D_RESET, FE36_D_EOF,
       FE36_D_OTHER, FE36_D_CANCEL, FE36_D_REJECTED, FE36_D_UNEXPECTED, FE36_D_CAP };
enum { FE36_D_SEND_BEGIN, FE36_D_SEND_END, FE36_D_CLOSE_WRITE,
       FE36_D_CLOSE_READ_BEGIN, FE36_D_CLOSE_READ_END, FE36_D_CLOSE_END };
typedef struct {
    unsigned operation, reason, length, count, type, event, match;
    int result;
    int64_t elapsed;
} fe36_diag_record;
typedef struct {
    unsigned packet, stage, wanted, bytes, waits;
    int result, reason, wait_result;
    int64_t begin, end, wait_begin, wait_end;
} fe36_diag_progress;
/* One last subread and one terminal record, regardless of event count. */
static _Thread_local struct {
    bool active, accept_attempted;
    int64_t accept_before, accept_returned;
    int64_t start, deadline, end;
    unsigned count, type, event, outcome;
    int received;
    fe36_diag_progress last;
} fe35_open_diag;
static _Thread_local struct {
    fe36_diag_record records[256];
    unsigned used, overflow, active, io_reason, sends, fragments, reads;
    int64_t base;
    fe36_diag_progress progress[256];
    unsigned progress_used, progress_overflow, stage;
    fe36_diag_progress *reading;
} fe36_diag;
static void fe36_diag_progress_begin(size_t size,int sending) {
    int saved=errno;
    fe36_diag.reading=NULL;
    if(fe35_open_diag.active && !sending) {
        fe36_diag_progress *p=&fe35_open_diag.last;
        *p=(fe36_diag_progress){.stage=fe36_diag.stage,.wanted=(unsigned)size};
        fe36_diag.reading=p;
        return;
    }
    if(fe36_diag.active!=2 || sending) return;
    if(fe36_diag.progress_used==256) {fe36_diag.progress_overflow=1;return;}
    fe36_diag_progress *p=&fe36_diag.progress[fe36_diag.progress_used++];
    *p=(fe36_diag_progress){0};p->packet=fe36_diag.reads;p->stage=fe36_diag.stage;
    p->wanted=(unsigned)size;p->begin=now_ms()-fe36_diag.base;
    fe36_diag.reading=p;errno=saved;
}
static void fe36_diag_progress_end(int result,unsigned reason) {
    if(!fe36_diag.reading) return;
    int saved=errno;
    fe36_diag.reading->result=result;fe36_diag.reading->reason=(int)reason;
    if(!fe35_open_diag.active) fe36_diag.reading->end=now_ms()-fe36_diag.base;
    fe36_diag.reading=NULL;errno=saved;
}
static void fe36_diag_wait(int ending,int result) {
    if(!fe36_diag.reading || fe35_open_diag.active) return;
    int saved=errno;
    if(ending) {fe36_diag.reading->wait_end=now_ms()-fe36_diag.base;fe36_diag.reading->wait_result=result;}
    else {if(fe36_diag.reading->waits<65535) ++fe36_diag.reading->waits;fe36_diag.reading->wait_begin=now_ms()-fe36_diag.base;}
    errno=saved;
}
static void fe36_diag_reset(void) {
    int saved=errno;
    memset(&fe35_open_diag,0,sizeof(fe35_open_diag));
    memset(&fe36_diag,0,sizeof(fe36_diag));fe36_diag.base=now_ms();errno=saved;
}
static void fe36_diag_record_add(unsigned op,int result,unsigned reason,size_t length,
                                  unsigned count,unsigned type,unsigned event,unsigned match) {
    int saved=errno;
    if(fe36_diag.used<256) {
        int64_t now=now_ms();
        fe36_diag_record *r=&fe36_diag.records[fe36_diag.used++];
        *r=(fe36_diag_record){op,reason,(unsigned)(length>4096?4096:length),
            count,type,event,match,result,now>=fe36_diag.base?now-fe36_diag.base:-1};
    } else fe36_diag.overflow=1;
    errno=saved;
}
static int fe36_diag_io_failure(unsigned reason,int code) {
    if(fe36_diag.active || fe35_open_diag.active) {
        if(code==ECONNRESET || code==EPIPE) reason=FE36_D_RESET;
        else if(code==ETIMEDOUT) reason=FE36_D_TIMEOUT;
        fe36_diag.io_reason=reason;
    }
    fe36_diag_progress_end(-1,reason);
    return -1;
}
static void fe36_diag_send_begin(size_t length) {
    fe36_diag.active=1;fe36_diag.io_reason=FE36_D_NONE;fe36_diag.fragments=0;
    if(fe36_diag.sends<4096) ++fe36_diag.sends;
    fe36_diag_record_add(FE36_D_SEND_BEGIN,0,0,length,fe36_diag.sends,0,0,0);
}
static int fe36_diag_send_end(int result,size_t length) {
    unsigned reason=result?(fe36_diag.io_reason?fe36_diag.io_reason:FE36_D_OTHER):0;
    fe36_diag_record_add(FE36_D_SEND_END,result,reason,length,fe36_diag.fragments,0,0,0);
    fe36_diag.active=0;return result;
}
static int fe36_diag_close_command(int fd,uint8_t ocf,const uint8_t *params,size_t size,int64_t deadline) {
    fe36_diag.active=2;fe36_diag.io_reason=0;fe36_diag.reads=0;
    int result=command(fd,ocf,params,size,deadline);
    fe36_diag_record_add(FE36_D_CLOSE_WRITE,result,result?FE36_D_OTHER:0,size,0,1,ocf,0);
    return result;
}
static int fe36_diag_close_receive(int fd,uint16_t cid,uint16_t *type,uint16_t *channel,
                                     uint8_t *body,size_t *size,int64_t deadline,const char *dir) {
    fe36_diag.io_reason=0;
    unsigned count=++fe36_diag.reads;
    fe36_diag_record_add(FE36_D_CLOSE_READ_BEGIN,0,0,0,count,0,0,0);
    int result=receive_transport_packet(fd,cid,type,channel,body,size,deadline,dir);
    /* Parsed output is read only after successful complete packet validation. */
    unsigned match=!result && *type==4 && *channel==0 && *size==4 && body[0]==0x81 && le16(body+2)==cid;
    unsigned reason=result==-2?FE36_D_REJECTED:result?fe36_diag.io_reason:match?0:FE36_D_UNEXPECTED;
    if(result && !reason) reason=FE36_D_OTHER;
    fe36_diag.io_reason=reason;
    fe36_diag_record_add(FE36_D_CLOSE_READ_END,result,reason,result?0:*size,count,
        result?0:*type,!result && *type==4?body[0]:0,match);
    return result;
}
static void fe36_diag_close_end(int confirmed) {
    fe36_diag_record_add(FE36_D_CLOSE_END,confirmed?0:-1,
        confirmed?0:fe36_diag.reads==64?FE36_D_CAP:fe36_diag.io_reason,0,fe36_diag.reads,0,0,confirmed!=0);
    fe36_diag.active=0;
}
static void fe36_diag_flush(void) {
    int saved=errno;
    static const char *const operations[]={"send-begin","send-end","close-write","close-read-begin","close-read-end","close-end"};
    static const char *const reasons[]={"none","timeout","reset","eof","other","cancel","rejected","unexpected","cap"};
    for(unsigned i=0;i<fe36_diag.used;i++) {
        const fe36_diag_record *r=&fe36_diag.records[i];
        printf("FE36_AUTH_IO op=%s result=%d reason=%s elapsed_ms=%lld length=%u count=%u type=%u event=%u match=%u\n",
            operations[r->operation],r->result,reasons[r->reason],(long long)r->elapsed,
            r->length,r->count,r->type,r->event,r->match);
    }
    printf("FE36_AUTH_IO_SUMMARY records=%u overflow=%u\n",fe36_diag.used,fe36_diag.overflow);
    for(unsigned i=0;i<fe36_diag.progress_used;i++) {
        const fe36_diag_progress *p=&fe36_diag.progress[i];
        printf("FE36_AUTH_READ packet=%u stage=%u wanted=%u bytes=%u waits=%u result=%d reason=%d begin_ms=%lld end_ms=%lld wait_begin_ms=%lld wait_end_ms=%lld wait_result=%d\n",
            p->packet,p->stage,p->wanted,p->bytes,p->waits,p->result,p->reason,
            (long long)p->begin,(long long)p->end,(long long)p->wait_begin,(long long)p->wait_end,p->wait_result);
    }
    printf("FE36_AUTH_READ_SUMMARY records=%u overflow=%u clock_domain=native-monotonic-unmapped\n",fe36_diag.progress_used,fe36_diag.progress_overflow);
    errno=saved;
}
#endif
