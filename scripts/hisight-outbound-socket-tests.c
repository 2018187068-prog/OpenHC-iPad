/* Production receiver socket helpers, actual host TCP. No phone/media mock. */
#ifdef _WIN32
#define OPENHC_RECEIVER_SOCKET_TEST 1
#endif
#include "../theos/NearbyReceiverSockets.h"
#include <assert.h>
#include <stdio.h>
static void init(ohc_receiver_sockets *s) {
    ohc_receiver_init(s);s->local=s->peer=htonl(INADDR_LOOPBACK);
}
static int listener(int *port) {
    int fd=socket(AF_INET,SOCK_STREAM,0);assert(fd>=0);
    struct sockaddr_in a={0};a.sin_family=AF_INET;a.sin_addr.s_addr=htonl(INADDR_LOOPBACK);
    assert(!bind(fd,(struct sockaddr *)&a,sizeof(a)));assert(!listen(fd,4));socklen_t n=sizeof(a);
    assert(!getsockname(fd,(struct sockaddr *)&a,&n));*port=ntohs(a.sin_port);return fd;
}
static int finish(ohc_receiver_sockets *s,int endpoint) {
    /* Host test watchdog only, not the enclosing production lease/deadline. */
    struct pollfd p={s->connection[endpoint-1],POLLOUT,0};int ready=poll(&p,1,10000);
    if(ready<=0)fprintf(stderr,"HISIGHT_TEST_CONNECT_WAIT endpoint=%d ready=%d errno=%d\n",endpoint,ready,errno);
    assert(ready>0);
    return ohc_receiver_finish_connect(s,endpoint);
}
static void nonreplayable_backpressure(void) {
    ohc_receiver_sockets s;init(&s);int port,server=listener(&port);
    assert(ohc_receiver_connect(&s,5,port));assert(finish(&s,5)==1);
    int peer=(int)accept(server,NULL,NULL);assert(peer>=0);
    int small=4096;
    assert(!setsockopt(s.connection[4],SOL_SOCKET,SO_SNDBUF,(const char *)&small,sizeof(small)));
    assert(!setsockopt(peer,SOL_SOCKET,SO_RCVBUF,(const char *)&small,sizeof(small)));
    uint8_t chunk[65536];memset(chunk,0x91,sizeof(chunk));
    size_t delivered=0;bool refused=false,partial=false;
    for(int n=0;n<256;n++) {
        assert(ohc_receiver_queue(&s,5,chunk,sizeof(chunk)));
        if(!ohc_receiver_flush_once_complete(&s,5)) {
            assert(s.count[4]==sizeof(chunk) && s.at[4]<s.count[4]);
            delivered+=s.at[4];partial=s.at[4]>0;refused=true;break;
        }
        delivered+=sizeof(chunk);
    }
    assert(refused && ohc_receiver_close(&s));
    assert(s.count[4]==0 && s.at[4]==0 && s.connection[4]==-1);
    uint8_t bytes[16384];size_t received=0;ssize_t n;
    for(;;) {
        struct pollfd p={peer,POLLIN,0};assert(poll(&p,1,2000)>0);
        n=recv(peer,bytes,sizeof(bytes),0);if(n<=0)break;
        received+=(size_t)n;assert(received<=delivered);
        for(ssize_t i=0;i<n;i++)assert(bytes[i]==0x91);
    }
    assert(n==0 && received==delivered);assert(!close(peer));assert(!close(server));
    printf("HISIGHT_OUTBOUND_ENDPOINT5_NO_RETRY_OK=1;PARTIAL_WRITE=%d\n",partial);
}
static void bounded_control_frame_order(void) {
    ohc_receiver_sockets s;init(&s);int port,server=listener(&port);
    int client=socket(AF_INET,SOCK_STREAM,0);assert(client>=0);
    struct sockaddr_in address={0};address.sin_family=AF_INET;address.sin_addr.s_addr=htonl(INADDR_LOOPBACK);address.sin_port=htons((uint16_t)port);
    assert(!connect(client,(struct sockaddr *)&address,sizeof(address)));
    int peer=(int)accept(server,NULL,NULL);assert(peer>=0 && ohc_receiver_prepare(client));
    s.connection[1]=client;s.connected[1]=true;
    static const uint8_t setup[]="SETUP frame";static const uint8_t after[]="later control";
    assert(ohc_receiver_queue(&s,2,setup,sizeof(setup)-1));
    assert(ohc_receiver_queue(&s,2,after,sizeof(after)-1));
    size_t sent=0;assert(ohc_receiver_flush_count_limit(&s,2,sizeof(setup)-1,&sent));
    assert(sent==sizeof(setup)-1 && s.count[1]-s.at[1]==sizeof(after)-1);
    uint8_t bytes[32];struct pollfd ready={peer,POLLIN,0};assert(poll(&ready,1,2000)>0);
    assert(recv(peer,bytes,sizeof(bytes),0)==(ssize_t)(sizeof(setup)-1));assert(!memcmp(bytes,setup,sizeof(setup)-1));
    assert(ohc_receiver_flush(&s,2));assert(poll(&ready,1,2000)>0);
    assert(recv(peer,bytes,sizeof(bytes),0)==(ssize_t)(sizeof(after)-1));assert(!memcmp(bytes,after,sizeof(after)-1));
    assert(s.count[1]==0 && s.at[1]==0 && ohc_receiver_close(&s));
    assert(recv(peer,bytes,1,0)==0);assert(!close(peer));assert(!close(server));
    puts("HISIGHT_OUTBOUND_REAL_SOCKET_CASE_OK=endpoint2_bounded_frame_order");
}
static void backpressure(void) {
    ohc_receiver_sockets s;init(&s);int port,server=listener(&port);
    assert(ohc_receiver_connect(&s,3,port));assert(finish(&s,3)==1);
    int peer=(int)accept(server,NULL,NULL);assert(peer>=0);assert(ohc_receiver_prepare(peer));
    int small=4096;
    assert(!setsockopt(s.connection[2],SOL_SOCKET,SO_SNDBUF,(const char *)&small,sizeof(small)));
    assert(!setsockopt(peer,SOL_SOCKET,SO_RCVBUF,(const char *)&small,sizeof(small)));
    uint8_t chunk[65536];for(size_t i=0;i<sizeof(chunk);i++)chunk[i]=(uint8_t)(i%251);
    size_t sent=0;bool blocked=false,partial=false;
    for(int n=0;n<256;n++) {
        assert(ohc_receiver_queue(&s,3,chunk,sizeof(chunk)));sent+=sizeof(chunk);
        assert(ohc_receiver_flush(&s,3));
        if(s.count[2]!=s.at[2]) {partial=s.at[2]>0;blocked=true;break;}
    }
    assert(blocked);size_t pending=s.count[2]-s.at[2];
    /* One more actual write with a nonreading peer must preserve any unsent
     * suffix. Appending after it exercises compaction without an injected send. */
    assert(ohc_receiver_flush(&s,3));
    uint8_t marker[97];memset(marker,0xfe,sizeof(marker));
    assert(ohc_receiver_queue(&s,3,marker,sizeof(marker)));
    assert(!ohc_receiver_queue(&s,3,chunk,sizeof(s.pending[2]))); // bounded rejection
    size_t received=0;uint8_t bytes[16384];
    for(int turns=0;received<sent+sizeof(marker) && turns<5000;turns++) {
        assert(ohc_receiver_flush(&s,3));
        struct pollfd p={peer,POLLIN,0};assert(poll(&p,1,10)>=0);
        ssize_t n=recv(peer,bytes,sizeof(bytes),0);
        if(n<0) {assert(errno==EAGAIN || errno==EWOULDBLOCK || errno==EINTR);continue;}
        assert(n>0);
        for(ssize_t i=0;i<n;i++,received++)
            assert(bytes[i]==(received<sent?(uint8_t)((received%sizeof(chunk))%251):0xfe));
    }
    assert(received==sent+sizeof(marker));assert(s.count[2]==0 && s.at[2]==0);
    printf("HISIGHT_OUTBOUND_BACKPRESSURE_BYTES=%zu;INITIAL_PENDING=%zu;PARTIAL_WRITE=%d\n",received,pending,partial);
    assert(ohc_receiver_close(&s));assert(!close(peer));assert(!close(server));
    puts("HISIGHT_OUTBOUND_REAL_SOCKET_CASE_OK=backpressure_order_compaction_drain");
}
int main(void) {
    setbuf(stdout,NULL);
#ifdef _WIN32
    WSADATA data;assert(!WSAStartup(MAKEWORD(2,2),&data));
#else
    alarm(15);
#endif
    ohc_receiver_sockets s;init(&s);int port,server=listener(&port),peers[3];
    for(int endpoint=3;endpoint<=5;endpoint++) {
        assert(ohc_receiver_connect(&s,endpoint,port));
        assert(!s.connected[endpoint-1]);assert(!ohc_receiver_queue(&s,endpoint,(const uint8_t *)"x",1));
        assert(finish(&s,endpoint)==1);assert(ohc_receiver_finish_connect(&s,endpoint)==0);
        assert(!ohc_receiver_connect(&s,endpoint,port));
        peers[endpoint-3]=(int)accept(server,NULL,NULL);assert(peers[endpoint-3]>=0);
        assert(ohc_receiver_queue(&s,endpoint,(const uint8_t *)"hello",5));
        assert(endpoint==5 ? ohc_receiver_flush_once_complete(&s,endpoint) : ohc_receiver_flush(&s,endpoint));
        struct pollfd p={peers[endpoint-3],POLLIN,0};assert(poll(&p,1,2000)>0);
        char got[5];assert(recv(peers[endpoint-3],got,5,0)==5 && !memcmp(got,"hello",5));
        assert(s.count[endpoint-1]==0);
    }
    assert(ohc_receiver_close(&s));assert(ohc_receiver_close(&s));
    for(int i=0;i<3;i++){char b;assert(recv(peers[i],&b,1,0)==0);assert(!close(peers[i]));}assert(!close(server));
    puts("HISIGHT_OUTBOUND_REAL_SOCKET_CASE_OK=three_endpoints_order_write_eof");
    init(&s);server=listener(&port);assert(ohc_receiver_connect(&s,3,port));
    assert(ohc_receiver_close(&s));assert(!s.connected[2] && !s.connecting[2]);
    assert(ohc_receiver_finish_connect(&s,3)==0);
    for(int endpoint=3;endpoint<=5;endpoint++)assert(!ohc_receiver_connect(&s,endpoint,port));
    assert(ohc_receiver_listen(&s,1)==-1);assert(ohc_receiver_listen(&s,2)==-1);
    assert(!close(server));
    puts("HISIGHT_OUTBOUND_REAL_SOCKET_CASE_OK=cancel_pending_connect");
    init(&s);server=listener(&port);assert(!close(server));
    bool opened=ohc_receiver_connect(&s,3,port);assert(!opened || finish(&s,3)==-1);assert(!s.connected[2]);assert(ohc_receiver_close(&s));
    puts("HISIGHT_OUTBOUND_REAL_SOCKET_CASE_OK=refused_connect_not_ready");
    init(&s);assert(!ohc_receiver_connect(&s,2,1));assert(!ohc_receiver_connect(&s,3,0));assert(!ohc_receiver_connect(&s,6,1));
    s.peer=0;assert(!ohc_receiver_connect(&s,3,1));assert(ohc_receiver_close(&s));
    puts("HISIGHT_OUTBOUND_REAL_SOCKET_CASE_OK=invalid_endpoint_port_peer");
    init(&s);server=listener(&port);s.local=inet_addr("192.0.2.99");
    assert(!ohc_receiver_connect(&s,3,port));assert(s.connection[2]==-1);assert(ohc_receiver_close(&s));assert(!close(server));
    puts("HISIGHT_OUTBOUND_REAL_SOCKET_CASE_OK=bind_failure_closes_socket");
    init(&s);server=listener(&port);assert(ohc_receiver_connect(&s,3,port));assert(finish(&s,3)==1);
    int peer=(int)accept(server,NULL,NULL);assert(peer>=0);
    assert(!close(s.connection[2]));assert(!ohc_receiver_close(&s));assert(!ohc_receiver_close(&s));assert(!close(peer));assert(!close(server));
    puts("HISIGHT_OUTBOUND_REAL_SOCKET_CASE_OK=close_failure_sticky");
    bounded_control_frame_order();
    backpressure();
    nonreplayable_backpressure();
    puts("HISIGHT_OUTBOUND_REAL_SOCKET_CASES_OK=8;BOUNDARY=actual-host-TCP-not-phone-or-Darwin-proof");
#ifdef _WIN32
    assert(!WSACleanup());
#endif
    return 0;
}
