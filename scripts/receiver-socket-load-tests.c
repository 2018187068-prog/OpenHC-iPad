/* Controlled delayed drain through the ACTUAL production socket queue/flush
 * and private AU parser. Withhold reads until real EAGAIN, then odd fragments.
 * No sleep, time-based race expectation, test admission or network device. */
#ifdef _WIN32
#define OPENHC_RECEIVER_SOCKET_TEST 1
#endif
#include "../theos/NearbyReceiverSockets.h"
#include "../theos/scan-owner/ScanVideoChannel.h"
#include <assert.h>
#include <stdio.h>
#include <time.h>
static int64_t now(void) {
#ifdef _WIN32
    LARGE_INTEGER n,f;assert(QueryPerformanceCounter(&n)&&QueryPerformanceFrequency(&f));
    return n.QuadPart*1000/f.QuadPart;
#else
    struct timespec t;assert(!clock_gettime(CLOCK_MONOTONIC,&t));return (int64_t)t.tv_sec*1000+t.tv_nsec/1000000;
#endif
}
static void ready(int fd,short events) {
    struct pollfd p={fd,events,0};assert(poll(&p,1,1000)==1 && (p.revents&events) && !(p.revents&(POLLERR|POLLNVAL)));
}
static int connect_to(int port) {
    int fd=socket(AF_INET,SOCK_STREAM,0);assert(fd>=0);
    struct sockaddr_in a={0};a.sin_family=AF_INET;a.sin_addr.s_addr=htonl(INADDR_LOOPBACK);a.sin_port=htons((uint16_t)port);
    assert(!connect(fd,(struct sockaddr *)&a,sizeof(a)));return fd;
}
static unsigned units;
static unsigned results,ackReads;
static bool consume(void *ctx,const uint8_t *b,size_t n,int64_t pts,bool gap) {
    assert(ctx==&units && n==65408 && !gap && pts==90000+(int64_t)units);
    assert(!b[0] && !b[1] && !b[2] && b[3]==1 && b[4]==0x41);
    for(size_t i=5;i<n;i++)assert(b[i]==0x53);
    units++;return true;
}
static bool consumeResult(void *ctx,const ohc_video_result *r) {
    assert(ctx==&results && r->sequence==results+1 && r->state==OHC_VIDEO_RESULT_ENQUEUED);
    assert(r->decoded_frames==r->sequence && r->enqueued_frames==r->sequence && r->displayed_frames==0);
    results++;return true;
}
static void sendAndReadResult(int peer,int original,const ohc_video_binding *binding,
    ohc_video_result_channel *reader,ohc_video_channel *writer,unsigned sequence) {
    uint8_t wire[OHC_VIDEO_RESULT_FRAME],fragment[17];
    ohc_video_result r={.binding=*binding,.sequence=sequence,.decoded_frames=sequence,
        .enqueued_frames=sequence,.displayed_frames=0,.state=OHC_VIDEO_RESULT_ENQUEUED};
    assert(ohc_video_result_encode(&r,wire));
    for(size_t at=0;at<sizeof(wire);) {
        size_t part=sizeof(wire)-at;if(part>5)part=5;
        ssize_t n=send(peer,wire+at,part,0);assert(n==(ssize_t)part);at+=(size_t)n;
    }
    size_t got=0;
    while(got<sizeof(wire)) {
        ready(original,POLLIN);ssize_t n=recv(original,fragment,sizeof(fragment),0);
        if(n<0){assert(errno==EAGAIN||errno==EWOULDBLOCK);continue;}
        assert(n>0);assert(ohc_video_result_channel_feed(reader,fragment,(size_t)n,now(),consumeResult,&results));
        got+=(size_t)n;ackReads++;
    }
    assert(ohc_video_channel_acknowledged(writer,sequence,now()));
}
int main(void) {
#ifdef _WIN32
    WSADATA data;assert(!WSAStartup(MAKEWORD(2,2),&data));
#else
    alarm(10);
#endif
    const int64_t until=now()+8000;
    static ohc_receiver_sockets s;ohc_receiver_init(&s);s.local=s.peer=htonl(INADDR_LOOPBACK);
    int port=ohc_receiver_listen(&s,1);assert(port>0 && ohc_receiver_accept(&s,1)==0);
    int peer=connect_to(port);ready(s.listener[0],POLLIN);assert(ohc_receiver_accept(&s,1)==1);
    int original=s.connection[0];int small=1024;
    assert(!setsockopt(original,SOL_SOCKET,SO_SNDBUF,(const char *)&small,sizeof(small)));
    static uint8_t fill[65536],au[65408],tx[65536],rx[65536];memset(fill,0x53,sizeof(fill));
    size_t prefill=0;bool pressured=false;
    for(unsigned i=0;i<1024;i++) {
        assert(now()<until);int flags=0;
#ifdef MSG_NOSIGNAL
        flags=MSG_NOSIGNAL;
#endif
        ssize_t n=send(original,fill,sizeof(fill),flags);
        if(n<0){assert(errno==EAGAIN || errno==EWOULDBLOCK);pressured=true;break;}
        assert(n>0);prefill+=(size_t)n;
    }
    assert(pressured && prefill>0); // controlled delayed reader, not a sleep
    memset(au,0x53,sizeof(au));au[0]=au[1]=au[2]=0;au[3]=1;au[4]=0x41;
    ohc_video_binding binding={.generation=7,.deadline=until};binding.instance[0]=1;binding.peer[0]=2;binding.profile[0]=3;
    ohc_video_channel sender,receiver;
    assert(ohc_video_channel_init(&sender,&binding,tx,sizeof(tx),true,now()));
    assert(ohc_video_channel_init(&receiver,&binding,rx,sizeof(rx),false,now()));
    ohc_video_result_channel invalidReader;
    assert(ohc_video_result_channel_init(&invalidReader,&binding,now()));
    ohc_video_result_channel_close(&invalidReader);
    ohc_video_result_channel resultReader;assert(ohc_video_result_channel_init(&resultReader,&binding,now()));
    assert(ohc_video_channel_queue(&sender,au,sizeof(au),90000,false,now()));
    size_t n=0;const uint8_t *b=ohc_video_channel_pending(&sender,&n,now());assert(n==65536);
    assert(ohc_receiver_queue(&s,1,b,n));assert(ohc_video_channel_written(&sender,n,now()));
    assert(!ohc_video_channel_queue(&sender,au,sizeof(au),90001,false,now()));
    assert(ohc_receiver_prepare(peer));
    size_t got=0;unsigned short_reads=0;
    while(got<prefill+65536) {
        assert(now()<until);assert(ohc_receiver_flush(&s,1));
        uint8_t fragment[37];size_t want=got==prefill?1:sizeof(fragment);
        ssize_t n=recv(peer,fragment,want,0);
        if(n<0) {
            assert(errno==EAGAIN || errno==EWOULDBLOCK);
            /* Wait for either remaining output capacity or incoming bytes;
             * bounded, errors are fatal, no arbitrary fixed sleep. */
            struct pollfd p[2]={{peer,POLLIN,0},{original,s.count[0]?POLLOUT:0,0}};
            assert(poll(p,2,1000)>0);
            assert(!(p[0].revents&(POLLERR|POLLNVAL)) && !(p[1].revents&(POLLERR|POLLNVAL)));continue;
        }
        assert(n>0);size_t skip=got<prefill?prefill-got:0;if(skip>(size_t)n)skip=(size_t)n;
        for(size_t i=0;i<skip;i++)assert(fragment[i]==0x53);
        if(skip<(size_t)n){assert(ohc_video_channel_feed(&receiver,fragment+skip,(size_t)n-skip,now(),consume,&units));short_reads++;}
        got+=(size_t)n;
    }
    assert(units==1 && short_reads>2 && s.count[0]==0);
    sendAndReadResult(peer,original,&binding,&resultReader,&sender,1);
    assert(ohc_video_channel_queue(&sender,au,sizeof(au),90001,false,now()));
    b=ohc_video_channel_pending(&sender,&n,now());assert(n==65536 && ohc_receiver_queue(&s,1,b,n));
    assert(ohc_video_channel_written(&sender,n,now()));got=0;
    while(got<65536) {
        assert(now()<until);assert(ohc_receiver_flush(&s,1));
        uint8_t fragment[37];ssize_t amount=recv(peer,fragment,sizeof(fragment),0);
        if(amount<0) {
            assert(errno==EAGAIN || errno==EWOULDBLOCK);
            struct pollfd p[2]={{peer,POLLIN,0},{original,s.count[0]?POLLOUT:0,0}};
            assert(poll(p,2,1000)>0);assert(!(p[0].revents&(POLLERR|POLLNVAL)) && !(p[1].revents&(POLLERR|POLLNVAL)));continue;
        }
        assert(amount>0 && ohc_video_channel_feed(&receiver,fragment,(size_t)amount,now(),consume,&units));
        got+=(size_t)amount;short_reads++;
    }
    assert(units==2 && short_reads>5 && s.count[0]==0);
    sendAndReadResult(peer,original,&binding,&resultReader,&sender,2);
    assert(results==2 && ackReads>2);
    int duplicate=connect_to(port);ready(s.listener[0],POLLIN);assert(ohc_receiver_accept(&s,1)==-1);
    assert(s.connection[0]==original && s.connected[0]);ready(duplicate,POLLIN);
    uint8_t byte;assert(recv(duplicate,&byte,1,0)==0);close(duplicate);
    close(peer);ready(original,POLLIN);assert(recv(original,&byte,1,0)==0);
    ohc_video_channel_close(&sender);ohc_video_channel_close(&receiver);ohc_video_result_channel_close(&resultReader);
    assert(ohc_receiver_close(&s));assert(ohc_receiver_close(&s));
    for(size_t i=0;i<sizeof(rx);i++)assert(!rx[i]);
    puts("RECEIVER_SOCKET_LOAD_OK=1;ACTUAL_BACKPRESSURE=1;FRAGMENTED_UNITS=2;DUPLICATE_REJECTED=1;ORIGINAL_RETAINED=1;EOF_CLEANUP=1;NO_DEVICE_CLAIM");
#ifdef _WIN32
    WSACleanup();
#endif
    return 0;
}
