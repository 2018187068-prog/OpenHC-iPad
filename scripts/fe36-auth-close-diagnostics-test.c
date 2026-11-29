/* Deterministic clock/IO injection; actual probe parser, SEND, cleanup block
 * and certainty predicate execute. No sockets or Apple runtime are claimed. */
#if defined(__linux__) && !defined(_POSIX_C_SOURCE)
#define _POSIX_C_SOURCE 200809L
#endif
#define OPENHC_BTSTACK_TEST 1
#define OPENHC_FE35_SIMULATOR_TEST 1
#define OPENHC_TRANSPORT_TEST_TIMEOUTS 1
#include <errno.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#ifdef OPENHC_WINDOWS_SOCKET_TEST
#include "fe35-windows-socket-test.h"
#undef poll
#undef send
#undef recv
#undef clock_gettime
#else
#include <poll.h>
#include <sys/socket.h>
#include <time.h>
#include <unistd.h>
#endif
static int64_t virtual_ms, available_ms;
static uint8_t wire[4096], sent[8192];
static size_t wire_size, wire_at, sent_size, chunk;
static int read_error, end_eof, write_error, poll_error, partial_write;
static int fake_clock(int id,struct timespec *out) {
    (void)id;out->tv_sec=(time_t)(virtual_ms/1000);
    out->tv_nsec=(long)(virtual_ms%1000)*1000000;return 0;
}
static int fake_poll(struct pollfd *fds,unsigned long count,int timeout) {
    if(count!=1 || timeout<0) abort();
    if(poll_error) {errno=poll_error;return -1;}
    fds[0].revents=0;
    if(fds[0].events&POLLOUT) {fds[0].revents=POLLOUT;return 1;}
    if((wire_at<wire_size || read_error || end_eof) && available_ms<=virtual_ms+timeout) {
        if(available_ms>virtual_ms) virtual_ms=available_ms;
        fds[0].revents=POLLIN;return 1;
    }
    virtual_ms+=timeout;return 0;
}
static ssize_t fake_recv(int fd,void *out,size_t size,int flags) {
    (void)fd;(void)flags;
    if(read_error) {errno=read_error;return -1;}
    size_t count=wire_size-wire_at;
    if(count>size) count=size;
    if(chunk && count>chunk) count=chunk;
    if(!count && !end_eof) abort();
    memcpy(out,wire+wire_at,count);wire_at+=count;return (ssize_t)count;
}
static ssize_t fake_send(int fd,const void *bytes,size_t size,int flags) {
    (void)fd;(void)flags;
    if(write_error) {errno=write_error;return -1;}
    if(partial_write && sent_size>=3) {errno=ECONNRESET;return -1;}
    if(partial_write && size>3) size=3;
    if(size>sizeof(sent)-sent_size) abort();
    memcpy(sent+sent_size,bytes,size);sent_size+=size;return (ssize_t)size;
}
#define poll fake_poll
#define recv fake_recv
#define send fake_send
#define clock_gettime fake_clock
#define main unused_probe_main
#include "../theos/btstack-probe.c"
#undef main

static unsigned cases;
#define REQUIRE(x) do {if(!(x)) {fprintf(stderr,"FE36_AUTH_DIAG_FAIL line=%d case=%u\n",__LINE__,cases+1);exit(1);}} while(0)
static void reset(void) {
    virtual_ms=1000;available_ms=1020;wire_size=wire_at=sent_size=chunk=0;
    read_error=end_eof=write_error=poll_error=partial_write=0;
    current_scan=NULL;scan_ended=0;fe36_diag_reset();
}
static void packet(uint16_t type,uint16_t channel,const uint8_t *body,size_t size) {
    REQUIRE(wire_size+size+6<=sizeof(wire));
    uint8_t header[]={type&255,type>>8,channel&255,channel>>8,size&255,(size>>8)&255};
    memcpy(wire+wire_size,header,6);wire_size+=6;
    memcpy(wire+wire_size,body,size);wire_size+=size;
}
static void ack(uint16_t cid) {uint8_t body[]={0x81,2,cid&255,cid>>8};packet(4,0,body,4);}
static int run_cleanup(int *disconnected,int *stage) {
    int fd=123,auth_disconnected=0,cleanup_ok=1,cleanup_failure_stage=0;
    uint16_t auth_cid=0x65,packet_type=0,packet_channel=0;
    uint8_t body[1024];size_t size=0;int64_t deadline=now_ms()+4000;
    const char *run_dir="unused-no-files";
    /* Generated verbatim from the current probe. No alternate predicate. */
#include "fe36-auth-close-block.h"
    *disconnected=auth_disconnected;*stage=cleanup_failure_stage;
    return openhc_fe35_cleanup_confirmed(cleanup_ok,1,0,0,1,1,1,1,auth_disconnected);
}
static const fe36_diag_record *last_read(void) {
    for(unsigned i=fe36_diag.used;i;i--) if(fe36_diag.records[i-1].operation==FE36_D_CLOSE_READ_END)
        return &fe36_diag.records[i-1];
    abort();
}
static void close_case(int expected,int disconnected,int reason,unsigned reads) {
    int actual_disconnected,stage;
    REQUIRE(run_cleanup(&actual_disconnected,&stage)==expected);
    REQUIRE(actual_disconnected==disconnected);
    REQUIRE(stage==(expected?0:5));
    static const uint8_t command_bytes[]={1,0,0,0,6,0,0x41,0xf4,3,0x65,0,0};
    REQUIRE(sent_size==sizeof(command_bytes) && !memcmp(sent,command_bytes,sizeof(command_bytes)));
    REQUIRE(fe36_diag.reads==reads && !fe36_diag.overflow);
    REQUIRE(last_read()->reason==(unsigned)reason);
    REQUIRE(fe36_diag.records[fe36_diag.used-1].operation==FE36_D_CLOSE_END);
    REQUIRE(fe36_diag.records[0].operation==FE36_D_CLOSE_WRITE);
    REQUIRE(fe36_diag.records[0].length==3 && !fe36_diag.active);
    fe36_diag_flush();
    ++cases;
}
static size_t cancel_after_bytes;
static int cancel_notify(void *context,int64_t generation,const char *kind,int channel,int64_t now) {
    (void)context;(void)generation;(void)kind;(void)channel;(void)now;
    /* Reentrant cancellation from a callback must not emit success. */
    if(sent_size<cancel_after_bytes) return 0;
    scan_ended=1;return -1;
}
int main(void) {
#ifdef OPENHC_WINDOWS_SOCKET_TEST
    /* Adapter functions replaced by deterministic IO remain deliberately linked. */
    (void)ohc_windows_poll;(void)ohc_windows_send;(void)ohc_windows_recv;(void)ohc_windows_clock;
#endif
    reset();ack(0x65);close_case(1,1,FE36_D_NONE,1);
    REQUIRE(last_read()->match==1 && last_read()->type==4 && last_read()->event==0x81);
    REQUIRE(last_read()->elapsed==20 && wire_at==wire_size);
    reset();ack(0x65);chunk=1;close_case(1,1,FE36_D_NONE,1);
    reset();ack(0x65);available_ms=1151;close_case(0,0,FE36_D_TIMEOUT,1);
    REQUIRE(virtual_ms==1150 && wire_at==0);
    reset();ack(0x65);available_ms=1150;close_case(0,0,FE36_D_TIMEOUT,1);
    reset();close_case(0,0,FE36_D_TIMEOUT,1);REQUIRE(virtual_ms==1150);
    reset();ack(0x65);wire_size=3;end_eof=1;close_case(0,0,FE36_D_EOF,1);
    REQUIRE(fe36_diag.progress_used==1 && fe36_diag.progress[0].stage==1 &&
        fe36_diag.progress[0].wanted==6 && fe36_diag.progress[0].bytes==3 &&
        fe36_diag.progress[0].reason==FE36_D_EOF && fe36_diag.progress[0].result==-1);
    reset();ack(0x65);wire_size=9;end_eof=1;close_case(0,0,FE36_D_EOF,1);
    REQUIRE(fe36_diag.progress_used==3 && fe36_diag.progress[2].stage==3 &&
        fe36_diag.progress[2].wanted==2 && fe36_diag.progress[2].bytes==1 &&
        fe36_diag.progress[2].reason==FE36_D_EOF && !last_read()->match);
    reset();ack(0x66);ack(0x65);close_case(0,1,FE36_D_NONE,2);
    REQUIRE(fe36_diag.records[2].reason==FE36_D_UNEXPECTED && !fe36_diag.records[2].match);
    reset();{uint8_t state[]={0x60,1,2};packet(4,0,state,3);}ack(0x65);
    close_case(0,1,FE36_D_NONE,2);
    reset();ack(0x65);wire[0]=3;close_case(0,0,FE36_D_REJECTED,1);
    reset();ack(0x65);wire[2]=1;close_case(0,0,FE36_D_REJECTED,1);
    reset();ack(0x65);wire[6]=0x99;close_case(0,0,FE36_D_REJECTED,1);
    reset();ack(0x65);wire[7]=3;close_case(0,0,FE36_D_REJECTED,1);
    reset();ack(0x65);wire[4]=5;close_case(0,0,FE36_D_REJECTED,1);
    reset();for(unsigned i=0;i<64;i++) ack(0x66);ack(0x65);
    close_case(0,0,FE36_D_UNEXPECTED,64);
    REQUIRE(wire_at==640 && wire_size==650 && fe36_diag.records[fe36_diag.used-1].reason==FE36_D_CAP);
    reset();read_error=ECONNRESET;close_case(0,0,FE36_D_RESET,1);
    reset();read_error=EACCES;close_case(0,0,FE36_D_OTHER,1);
    reset();read_error=ETIMEDOUT;close_case(0,0,FE36_D_TIMEOUT,1);
    reset();poll_error=ECONNRESET;
    {int disconnected,stage;REQUIRE(!run_cleanup(&disconnected,&stage) && !disconnected && stage==4);
     REQUIRE(fe36_diag.reads==0 && fe36_diag.records[0].result==-1);++cases;}
    reset();{uint8_t data[7]={11,12,13,14,15,16,17};auth_writer w={123,0x65,3,1200,NULL};
     REQUIRE(!auth_send(&w,data,sizeof(data)) && fe36_diag.fragments==3 && sent_size==25);
     size_t at=0,offset=0;while(at<sent_size) {size_t n=le16(sent+at+4);
       REQUIRE(le16(sent+at)==7 && le16(sent+at+2)==0x65 && n<=3 && n>0);
       REQUIRE(!memcmp(sent+at+6,data+offset,n));offset+=n;at+=n+6;}
     REQUIRE(offset==7 && fe36_diag.records[1].result==0 && fe36_diag.records[1].count==3);++cases;}
    reset();partial_write=1;{uint8_t data[]={11};auth_writer w={123,0x65,3,1200,NULL};
     REQUIRE(auth_send(&w,data,1)==-1 && sent_size==3 && fe36_diag.fragments==0);
     REQUIRE(fe36_diag.records[1].reason==FE36_D_RESET);++cases;}
    for(unsigned boundary=0;boundary<2;boundary++) {
     reset();uint8_t data[]={11};auth_writer w={123,0x65,3,1200,NULL};
     cancel_after_bytes=boundary?7:0;
     fe35_scan_transport scan={0};scan.notify=cancel_notify;scan.stop_fd=-1;
     current_scan=&scan;REQUIRE(auth_send(&w,data,1)==-1 && sent_size==cancel_after_bytes && scan_ended);
     REQUIRE(fe36_diag.fragments==boundary);
     REQUIRE(fe36_diag.records[1].reason==FE36_D_CANCEL && !fe36_diag.active);current_scan=NULL;
    }
    ++cases;
    reset();errno=EACCES;
    for(unsigned i=0;i<300;i++) fe36_diag_record_add(FE36_D_SEND_BEGIN,0,0,8192,1,0,0,0);
    REQUIRE(errno==EACCES && fe36_diag.used==256 && fe36_diag.overflow && fe36_diag.records[0].length==4096);
    fe36_diag_flush();REQUIRE(errno==EACCES);++cases;
    reset();REQUIRE(!fe36_diag.used && !fe36_diag.active && !fe36_diag.overflow);++cases;
    /* Separate bounded progress buffer: numeric counts only, no content. */
    reset();fe36_diag.active=2;fe36_diag.reads=1;fe36_diag.stage=1;
    for(unsigned i=0;i<300;i++) {fe36_diag_progress_begin(6,0);fe36_diag_progress_end(-1,FE36_D_TIMEOUT);}
    REQUIRE(fe36_diag.progress_used==256 && fe36_diag.progress_overflow && !fe36_diag.reading);
    printf("FE36_AUTH_CLOSE_DIAGNOSTIC_CASES_OK=%u\n",cases);
    return 0;
}
