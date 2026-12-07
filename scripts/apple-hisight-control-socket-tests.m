/* Existing owner/UI carrier, synthetic PREAUTHENTICATED peer only. No production
 * admission, network provider, Bluetooth, identity or device acceptance. Every
 * media byte enters the real transport's same-peer socket reader. */
#import "../theos/NearbyWifiTransport.h"
#import "../theos/OHCAppleVideoSink.h"
#import "../theos/OHCAppleSpeakerSink.h"
#include "../theos/scan-owner/ScanOwner.h"
#import <CommonCrypto/CommonCryptor.h>
#import <CommonCrypto/CommonHMAC.h>
#include <arpa/inet.h>
#include <sys/socket.h>
#include <sys/ioctl.h>
#include <fcntl.h>
#include <poll.h>
#include <unistd.h>
#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdbool.h>

extern NSData *OHCAppleVideoTestAnnexB(void);
extern NSData *OHCAppleVideoTestPacket(NSData *,uint16_t);
static unsigned assertions,cases,decodeEnqueue;
static const char *caseName="fixture";
static void checked(BOOL ok,int line) {
    assertions++;if(!ok){fprintf(stderr,"HISIGHT_APPLE_CONTROL_SOCKET_FAILED=%s:%d;assertion=%u;errno=%d\n",caseName,line,assertions,errno);fflush(stderr);exit(2);}
}
#define T(x) checked((x),__LINE__)
static NSData *ascii(NSString *s){NSData *d=[s dataUsingEncoding:NSASCIIStringEncoding];T(d!=nil);return d;}
static void byte(NSMutableData *d,uint8_t b){[d appendBytes:&b length:1];}
static void ea(NSMutableData *d,unsigned n){do{uint8_t b=n&127;n>>=7;byte(d,b|(n?0:128));}while(n);}
static unsigned unea(NSData *d,NSUInteger *at){unsigned n=0;for(int i=0;i<4;i++){T(*at<d.length);uint8_t b=((const uint8_t *)d.bytes)[(*at)++];n|=(b&127)<<(7*i);if(b&128)return n;}T(NO);return 0;}
static uint16_t crc(NSData *d){uint16_t c=0;const uint8_t *p=d.bytes;for(NSUInteger i=0;i<d.length;i++){c^=p[i];for(int b=0;b<8;b++)c=(c>>1)^((c&1)?0xa001:0);}return c;}
static void appendCRC(NSMutableData *d){uint16_t c=crc(d);byte(d,c&255);byte(d,c>>8);}
static NSData *tlv(unsigned tag,NSData *value){NSMutableData *d=[NSMutableData data];ea(d,tag);ea(d,(unsigned)value.length);[d appendData:value];return d;}
/* Independent CommonCrypto peer: CFB128 for Nearby; CTR BE128 for DMSDP/HiSight. */
static NSData *peerCrypt(NSData *input,const uint8_t *key,const uint8_t *iv,CCMode mode,BOOL decrypt){
    CCCryptorRef c=NULL;T(CCCryptorCreateWithMode(decrypt?kCCDecrypt:kCCEncrypt,mode,kCCAlgorithmAES,ccNoPadding,iv,key,16,NULL,0,0,mode==kCCModeCTR?kCCModeOptionCTR_BE:0,&c)==kCCSuccess);
    NSMutableData *out=[NSMutableData dataWithLength:input.length];size_t moved=0;
    T(CCCryptorUpdate(c,input.bytes,input.length,out.mutableBytes,out.length,&moved)==kCCSuccess && moved==input.length);T(CCCryptorRelease(c)==kCCSuccess);return out;
}
static NSData *nearbyCrypt(NSData *d,NSData *seed,BOOL decrypt){
    T(seed.length==8);uint8_t h1[16],root[16],material[32];
    for(int i=0;i<16;i++)h1[i]=(uint8_t)((0x10+(i+3)%16)^(0x20+i));
    for(int i=0;i<16;i++)root[i]=h1[(i-5+16)%16];
    CCHmac(kCCHmacAlgSHA256,root,16,seed.bytes,8,material);
    NSData *out=peerCrypt(d,material,material+16,kCCModeCFB,decrypt);memset(material,0,32);memset(root,0,16);memset(h1,0,16);return out;
}
static NSData *nearby(unsigned outer,NSData *plain){
    const uint8_t s[8]={0xd1,0xd2,0xd3,0xd4,0xd5,0xd6,0xd7,0xd8};NSData *seed=[NSData dataWithBytes:s length:8];
    NSData *cipher=nearbyCrypt(plain,seed,NO);NSMutableData *d=[NSMutableData data];byte(d,0x7f);ea(d,outer);ea(d,1);ea(d,10);ea(d,1);ea(d,8);[d appendData:seed];ea(d,(unsigned)cipher.length);[d appendData:cipher];appendCRC(d);return d;
}
static NSData *seal(NSData *plain){uint8_t key[16],iv[16];for(int i=0;i<16;i++){key[i]=i;iv[i]=0x60+i;}NSMutableData *d=[NSMutableData dataWithBytes:iv length:16];[d appendData:peerCrypt(plain,key,iv,kCCModeCTR,NO)];return d;}
static NSData *openSeal(NSData *sealed){T(sealed.length>16);uint8_t key[16];for(int i=0;i<16;i++)key[i]=i;return peerCrypt([sealed subdataWithRange:NSMakeRange(16,sealed.length-16)],key,sealed.bytes,kCCModeCTR,YES);}
static NSData *hsFrame(NSData *d){uint32_t n=htonl((uint32_t)d.length);NSMutableData *out=[NSMutableData dataWithBytes:&n length:4];[out appendData:d];return out;}
static NSData *dmsFrame(NSData *d,BOOL encrypted){NSMutableData *out=[NSMutableData data];byte(out,encrypted?0xab:0);byte(out,d.length>>8);byte(out,d.length&255);[out appendData:d];return out;}
static NSString *request(NSString *method,int seq,NSString *body){return [NSString stringWithFormat:@"%@ * RTSP/1.0\r\nCSeq: %d\r\n%@\r\n%@",method,seq,body.length?[NSString stringWithFormat:@"Content-Type: text/parameters\r\nContent-Length: %lu\r\n",(unsigned long)ascii(body).length]:@"",body];}
static void nonblock(int fd){int f=fcntl(fd,F_GETFL);T(f>=0 && !fcntl(fd,F_SETFL,f|O_NONBLOCK));int yes=1;T(!setsockopt(fd,SOL_SOCKET,SO_NOSIGPIPE,&yes,sizeof(yes)));}
static int listener(void){int fd=socket(AF_INET,SOCK_STREAM,0);T(fd>=0);nonblock(fd);struct sockaddr_in a={0};a.sin_family=AF_INET;a.sin_addr.s_addr=htonl(INADDR_LOOPBACK);T(!bind(fd,(struct sockaddr *)&a,sizeof(a)) && !listen(fd,1));return fd;}
static int portOf(int fd){struct sockaddr_in a={0};socklen_t n=sizeof(a);T(!getsockname(fd,(struct sockaddr *)&a,&n) && n==sizeof(a));return ntohs(a.sin_port);}
static int connectPeer(int port){int fd=socket(AF_INET,SOCK_STREAM,0);T(fd>=0);struct sockaddr_in a={0};a.sin_family=AF_INET;a.sin_addr.s_addr=htonl(INADDR_LOOPBACK);a.sin_port=htons(port);T(!connect(fd,(struct sockaddr *)&a,sizeof(a)));nonblock(fd);return fd;}
static double wall(void);
/* Fixture only: a nonblocking stream send need not complete a whole frame.
 * Keep the exact bytes/offset and one absolute test watchdog; never close a
 * borrowed endpoint or extend an owner deadline while waiting for readiness. */
static bool sendReady(int fd,const uint8_t *bytes,size_t size,double end){
    size_t at=0;
    while(at<size){
        if(wall()>=end){errno=ETIMEDOUT;return false;}
        ssize_t n=send(fd,bytes+at,size-at,0);
        if(n>0){at+=(size_t)n;continue;}
        if(!n){errno=EIO;return false;}
        if(errno==EINTR)continue;
        if(errno!=EAGAIN && errno!=EWOULDBLOCK)return false;
        struct pollfd p={fd,POLLOUT,0};int ready=poll(&p,1,1);
        if(ready<0){if(errno==EINTR)continue;return false;}
        if(p.revents&(POLLERR|POLLHUP|POLLNVAL)){errno=(p.revents&POLLNVAL)?EBADF:EIO;return false;}
    }
    return true;
}
static void sendAll(int fd,NSData *d){T(sendReady(fd,d.bytes,d.length,wall()+3));}
static void closedFD(int fd){if(fd<0)return;errno=0;T(fcntl(fd,F_GETFD)==-1 && errno==EBADF);}

@interface IHNetwork:NSObject<OHCNearbyNetwork>
@property(nonatomic) int fd;
@property(nonatomic) unsigned closes;
@property(nonatomic) BOOL denySpeaker, denyAssociation;
@property(nonatomic) uint16_t deniedPeerPort;
@end
@implementation IHNetwork
- (OHCBWifiNetworkConfig *)poll{return nil;}
- (int)openListener{return self.fd;}
- (NSString *)acceptedPeerIPv4{return @"127.0.0.1";}
- (BOOL)bindReportedStationMAC:(NSString *)mac generation:(int64_t)g deadline:(int64_t)d {
    (void)mac;(void)g;(void)d;abort(); // This fixture starts after Nearby bootstrap accept.
}
- (BOOL)permitsNearbySocket:(int)fd generation:(int64_t)generation deadline:(int64_t)deadline {
    struct sockaddr_in peer={0};socklen_t size=sizeof(peer);
    return !self.denyAssociation && fd>=0 && generation==1 && deadline==240010 &&
        !getpeername(fd,(struct sockaddr *)&peer,&size) && size==sizeof(peer) &&
        peer.sin_family==AF_INET && peer.sin_addr.s_addr==htonl(INADDR_LOOPBACK) &&
        (!self.deniedPeerPort || ntohs(peer.sin_port)!=self.deniedPeerPort);
}
- (BOOL)permitsSpeakerSocket:(int)fd generation:(int64_t)generation deadline:(int64_t)deadline
    ticket:(int32_t)ticket dataSessionId:(NSString *)session listener:(int64_t)listener accepted:(int64_t)accepted {
    if(self.denySpeaker || generation!=1 || deadline!=240010)return NO;
    if(!ticket)return fd==-1 && !session.length && !listener && !accepted;
    if(ticket!=1 || ![session isEqualToString:@"314"])return NO;
    if(!accepted)return fd==-1 && (listener==0 || listener==2);
    struct sockaddr_in peer={0};socklen_t size=sizeof(peer);
    return fd>=0 && listener==2 && accepted==3 && !getpeername(fd,(struct sockaddr *)&peer,&size) &&
        size==sizeof(peer) && peer.sin_family==AF_INET && peer.sin_addr.s_addr==htonl(INADDR_LOOPBACK);
}
- (BOOL)close {self.closes++;if(self.fd<0)return YES;int fd=self.fd;self.fd=-1;return close(fd)==0;}
@end
@interface IHSpeakerProvider:NSObject<OHCNearbySpeakerSetupProvider>
@property(nonatomic) int64_t deadline;
@property(nonatomic) unsigned claims,releases;
@end
@implementation IHSpeakerProvider
- (BOOL)permitsSpeakerSetupGeneration:(int64_t)generation connection:(int64_t)connection
    deadlineMillis:(int64_t)deadline ticket:(int32_t)ticket dataSessionId:(NSString *)dataSessionId
    port:(int32_t)port listener:(int64_t)listener {
    return generation==1 && connection==1 && deadline==self.deadline && ticket==1 &&
        [dataSessionId isEqualToString:@"314"] &&
        ((port==0 && listener==0) || (port==3456 && listener==777));
}
- (BOOL)claimSpeakerListenerGeneration:(int64_t)generation connection:(int64_t)connection
    deadline:(int64_t)deadline ticket:(int32_t)ticket port:(int32_t *)port handle:(int64_t *)handle {
    if(generation!=1 || connection!=1 || deadline!=self.deadline || ticket!=1 || !port || !handle)return NO;
    self.claims++;*port=3456;*handle=777;return YES;
}
- (BOOL)releaseSpeakerListener:(int64_t)handle {if(handle!=777)return NO;self.releases++;return YES;}
@end
@interface IHSink:OHCAppleVideoSink
@property(nonatomic,copy) void (^afterConsume)(void);
@property(nonatomic) unsigned calls;
@end
@implementation IHSink
- (BOOL)acceptUnit:(OHCBAccessUnit *)unit {self.calls++;BOOL ok=[super acceptUnit:unit];if(self.afterConsume)self.afterConsume();return ok;}
@end
@interface IHPlaybackSink : OHCAppleSpeakerSink
@property(nonatomic) unsigned copies, begins, ends, closes;
@end
@implementation IHPlaybackSink
- (BOOL)beginGeneration:(uint64_t)generation ticket:(uint64_t)ticket {
    BOOL ok=[super beginGeneration:generation ticket:ticket];if(ok)self.begins++;return ok;
}
- (OHCAudioResult)offerGeneration:(uint64_t)generation ticket:(uint64_t)ticket lane:(int64_t)lane
    route:(OHCAudioRoute)route encoding:(OHCAudioEncoding)encoding rate:(unsigned)rate channels:(unsigned)channels
    bytes:(const uint8_t *)bytes length:(size_t)length {
    OHCAudioResult result=[super offerGeneration:generation ticket:ticket lane:lane route:route
        encoding:encoding rate:rate channels:channels bytes:bytes length:length];
    if(result==OHC_AUDIO_COPIED)self.copies++;return result;
}
- (void)endGeneration:(uint64_t)generation ticket:(uint64_t)ticket {
    if(ticket)self.ends++;[super endGeneration:generation ticket:ticket];
}
- (void)close {self.closes++;[super close];}
@end

@interface IHRun:NSObject {
@public ohc_owner owner;ohc_owner_connection command;ohc_owner_peer peer;
    fe35_wifi_transport binding;int mainFD,mainPeer,sessionPeer,dmsPeer,controlPeer,videoPeer,remotePeer;
    int controlListener,videoListener,remoteListener;BOOL mainEOF,done,cleanupOK;
    int64_t now;unsigned sinkCloses;BOOL throwClose,touchOptIn,touchSelected;int capabilitySize;
}
@property(nonatomic,strong) OHCNearbyWifiTransport *transport;
@property(nonatomic,strong) IHNetwork *network;
@property(nonatomic,strong) IHSink *sink;
@property(nonatomic,strong) IHSpeakerProvider *speakerProvider;
@property(nonatomic,strong) NSMutableArray<NSString *> *events;
- (void)pump;
- (void)cleanup;
- (void)stop:(const char *)text;
- (void)expireOriginalOwner;
@end
static bool admitSynthetic(const ohc_owner_peer *p){return p->connection==17;}
static void ownerEffect(void *context,ohc_owner_effect e,uint64_t g,int64_t deadline){
    (void)g;(void)deadline;IHRun *r=(__bridge IHRun *)context;
    if(e==OHC_CANCEL_WORKER)[r.transport revoke];
}
@implementation IHRun
- (void)cleanup {
    if(done)return;done=YES;NSDictionary *before=[self.transport testSocketState];int networkFD=self.network.fd,accepted=mainFD;
    cleanupOK=binding.cancel(binding.context);
    if(mainFD>=0){T(close(mainFD)==0);mainFD=-1;}
    closedFD(accepted);closedFD(networkFD);
    for(NSDictionary *e in before[@"endpoints"]){closedFD([e[@"fd"] intValue]);closedFD([e[@"listener"] intValue]);}
    NSDictionary *after=[self.transport testSocketState];T([after[@"closed"] boolValue] && [after[@"cancelled"] boolValue]);
    for(NSDictionary *e in after[@"endpoints"])T([e[@"fd"] intValue]==-1 && [e[@"listener"] intValue]==-1 && ![e[@"connecting"] boolValue] && ![e[@"connected"] boolValue] && [e[@"pending"] unsignedIntegerValue]==0);
    T(self.sink.closed && sinkCloses==1 && self.network.fd==-1);T(cleanupOK==!throwClose);
    T(binding.cancel(binding.context)==!throwClose && sinkCloses==1);
    T([after[@"mediaCleanupFailed"] boolValue]==throwClose);
    T(binding.tcp_step(binding.context,accepted,NULL,0,now)==NULL);
    T([[self.transport testSocketState][@"endpoints"] isEqual:after[@"endpoints"]]);
}
- (void)pump {
    if(done)return;if(owner.cancelled){[self cleanup];return;}
    uint8_t bytes[4096];const uint8_t *p=NULL;size_t size=0;
    if(!mainEOF){ssize_t n=recv(mainFD,bytes,sizeof(bytes),0);if(n>0){p=bytes;size=(size_t)n;}else if(!n){mainEOF=YES;size=SIZE_MAX;}else T(errno==EAGAIN || errno==EWOULDBLOCK || errno==EINTR);}
    fe35_bridge_batch batch=binding.tcp_step(binding.context,mainFD,p,size,now);
    if(!batch){[self.events addObject:@"NATIVE_REJECTED"];[self cleanup];return;}
    BOOL terminal=NO;for(size_t i=0;i<fe35_bridge_event_count(batch);i++){fe35_bridge_event e;T(fe35_bridge_copy_event(batch,i,&e)==0);NSString *kind=[NSString stringWithUTF8String:e.kind];[self.events addObject:kind];
        if(!strcmp(e.kind,"SEND_FRAME"))sendAll(mainFD,[NSData dataWithBytes:e.frame length:e.frame_size]);
        if([@[@"TCP_REJECTED",@"TCP_DISCONNECT",@"TCP_CLOSED",@"DMSDP_CAPABILITY_REQUIRED",@"DMSDP_CONFIG_REQUIRED",@"DMSDP_HISIGHT_REQUIRED"] containsObject:kind])terminal=YES;
    }fe35_bridge_release_batch(batch);if(terminal || owner.cancelled)[self cleanup];
}
- (void)stop:(const char *)text {T(ohc_owner_feed(&owner,&command,&peer,text,strlen(text),now));T(owner.cancelled);[self pump];T(done);}
- (void)expireOriginalOwner {
    T(!done && !owner.cancelled && mainFD>=0 && now<owner.deadline);
    const int64_t originalDeadline=owner.deadline;
    now=originalDeadline;
    // The transport can reject before invoking accept. The independent Owner
    // timer, not a TCP callback, must still revoke at the original deadline.
    T(binding.tcp_step(binding.context,mainFD,NULL,0,now)==NULL);
    ohc_owner_tick(&owner,now);
    T(owner.cancelled && owner.deadline==originalDeadline);
    [self pump];T(done);
}
@end

static NSDictionary *speakerState(IHRun *r){return [r.transport testSocketState];}
static void speakerTerminalCheck(IHRun *r,int line){
    NSDictionary *s=speakerState(r);NSArray *eps=s[@"endpoints"];
    assertions++;if(!r->done || r.speakerProvider.claims!=1 || r.speakerProvider.releases!=1 || [eps[1][@"fd"] intValue]!=-1){fprintf(stderr,"HISIGHT_APPLE_CONTROL_SOCKET_FAILED=%s:%d;assertion=%u;errno=%d;speakerOffset=%lu;speakerSize=%lu;claims=%u;releases=%u;done=%d;cleanupOK=%d;endpoint2fd=%d\n",caseName,line,assertions,errno,(unsigned long)[s[@"speakerOffset"] unsignedIntegerValue],(unsigned long)[s[@"speakerSize"] unsignedIntegerValue],r.speakerProvider.claims,r.speakerProvider.releases,r->done,r->cleanupOK,[eps[1][@"fd"] intValue]);fflush(stderr);exit(2);}
}
static void speakerCheck(IHRun *r,NSUInteger offset,BOOL pending,int line){
    NSDictionary *s=speakerState(r);NSUInteger actualOffset=[s[@"speakerOffset"] unsignedIntegerValue],actualSize=[s[@"speakerSize"] unsignedIntegerValue];
    assertions++;if(actualOffset!=offset || ((actualSize>0)!=pending)){fprintf(stderr,"HISIGHT_APPLE_CONTROL_SOCKET_FAILED=%s:%d;assertion=%u;errno=%d;speakerOffset=%lu;speakerSize=%lu;claims=%u;releases=%u;done=%d\n",caseName,line,assertions,errno,(unsigned long)actualOffset,(unsigned long)actualSize,r.speakerProvider.claims,r.speakerProvider.releases,r->done);fflush(stderr);exit(2);}
}
/* Three-second TEST watchdog only, never a production clock/lease extension. */
static double wall(void){return NSProcessInfo.processInfo.systemUptime;}
/* Test-only listener wait. Readiness is advisory: accept may still return
 * EAGAIN or EINTR, and neither retry renews the original watchdog. Ownership
 * transfers only on success; this helper never closes the borrowed listener. */
static int acceptReady(int server,double end){
    while(wall()<end){
        struct pollfd p={server,POLLIN,0};int ready=poll(&p,1,1);
        if(ready<0){if(errno==EINTR)continue;return -1;}
        if(!ready)continue;
        if(p.revents&(POLLERR|POLLHUP|POLLNVAL)){errno=(p.revents&POLLNVAL)?EBADF:EIO;return -1;}
        if(!(p.revents&POLLIN))continue;
        int fd=accept(server,NULL,NULL);if(fd>=0)return fd;
        if(errno!=EAGAIN && errno!=EWOULDBLOCK && errno!=EINTR)return -1;
    }
    errno=ETIMEDOUT;return -1;
}
static NSData *readN(IHRun *r,int fd,NSUInteger n){NSMutableData *d=[NSMutableData dataWithLength:n];NSUInteger at=0;double end=wall()+3;while(at<n){[r pump];ssize_t got=recv(fd,(uint8_t *)d.mutableBytes+at,n-at,0);if(got>0)at+=(NSUInteger)got;else{T(got<0 && (errno==EAGAIN || errno==EWOULDBLOCK || errno==EINTR));T(wall()<end);struct pollfd p={fd,POLLIN,0};T(poll(&p,1,1)>=0);}}return d;}
static void peerEnd(IHRun *r,int fd,BOOL allowReset){
    if(fd<0)return;
    double end=wall()+3;uint8_t b;
    for(;;){
        [r pump];ssize_t n=recv(fd,&b,1,0);
        if(!n || (allowReset && n<0 && errno==ECONNRESET))return;
        T(n<0 && (errno==EAGAIN || errno==EWOULDBLOCK || errno==EINTR));
        T(wall()<end);struct pollfd p={fd,POLLIN,0};T(poll(&p,1,1)>=0);
    }
}
static void fin(IHRun *r,int fd){peerEnd(r,fd,NO);}
static unsigned readEA(IHRun *r,int fd,NSMutableData *capture){unsigned value=0;for(int i=0;i<4;i++){NSData *d=readN(r,fd,1);[capture appendData:d];uint8_t b=((const uint8_t *)d.bytes)[0];value|=(b&127)<<(i*7);if(b&128)return value;}T(NO);return 0;}
static NSData *readNearby(IHRun *r){
    NSMutableData *wire=[readN(r,r->mainPeer,1) mutableCopy];T(((const uint8_t *)wire.bytes)[0]==0x7f);(void)readEA(r,r->mainPeer,wire);
    unsigned flag=readEA(r,r->mainPeer,wire),flags=readEA(r,r->mainPeer,wire);NSData *metadata=readN(r,r->mainPeer,flags);[wire appendData:metadata];
    unsigned n=readEA(r,r->mainPeer,wire);T(n<=65536);NSData *payload=readN(r,r->mainPeer,n);[wire appendData:payload];NSData *tail=readN(r,r->mainPeer,2);const uint8_t *b=tail.bytes;T(crc(wire)==(b[0]|b[1]<<8));
    if(!flag)return payload;T(flag==1 && metadata.length==10);NSUInteger at=0;T(unea(metadata,&at)==1 && unea(metadata,&at)==8);return nearbyCrypt(payload,[metadata subdataWithRange:NSMakeRange(at,8)],YES);
}
static NSString *readHS(IHRun *r,BOOL encrypted){NSData *head=readN(r,r->controlPeer,4);uint32_t n;memcpy(&n,head.bytes,4);n=ntohl(n);T(n>0 && n<=65536);NSData *d=readN(r,r->controlPeer,n);if(encrypted)d=openSeal(d);NSString *s=[[NSString alloc] initWithData:d encoding:NSASCIIStringEncoding];T(s!=nil);return s;}
static void sendHS(IHRun *r,NSString *s,BOOL encrypted){NSData *d=ascii(s);sendAll(r->controlPeer,hsFrame(encrypted?seal(d):d));}
static NSString *readDMS(IHRun *r){const uint8_t *p;NSData *head=readN(r,r->dmsPeer,3);p=head.bytes;T(p[0]==0);NSData *d=readN(r,r->dmsPeer,(p[1]<<8)|p[2]);NSString *s=[[NSString alloc] initWithData:d encoding:NSASCIIStringEncoding];T(s!=nil);return s;}
static int acceptPeer(IHRun *r,int server){double end=wall()+3;for(;;){[r pump];struct sockaddr_in p={0};socklen_t n=sizeof(p);int fd=accept(server,(struct sockaddr *)&p,&n);if(fd>=0){T(n==sizeof(p) && p.sin_family==AF_INET && p.sin_addr.s_addr==htonl(INADDR_LOOPBACK));nonblock(fd);return fd;}T(errno==EAGAIN || errno==EWOULDBLOCK || errno==EINTR);T(wall()<end);struct pollfd poller={server,POLLIN,0};T(poll(&poller,1,1)>=0);}}
static void ack(NSString *s,int seq){NSString *prefix=@"RTSP/1.0 200 OK\r\nDate: ";NSString *suffix=[NSString stringWithFormat:@"\r\nCseq: %d\r\n\r\n",seq];T([s hasPrefix:prefix] && [s hasSuffix:suffix]);NSString *date=[s substringWithRange:NSMakeRange(prefix.length,s.length-prefix.length-suffix.length)];NSRegularExpression *regex=[NSRegularExpression regularExpressionWithPattern:@"^[0-9]{4}-[0-9]{2}-[0-9]{2} [0-9]{2}:[0-9]{2}:[0-9]{2} (AM|PM) (Sun|Mon|Tue|Wed|Thu|Fri|Sat)$" options:0 error:NULL];T([regex numberOfMatchesInString:date options:0 range:NSMakeRange(0,date.length)]==1);}
static void noAccept(int server){struct sockaddr_in a;socklen_t n=sizeof(a);int fd=accept(server,(struct sockaddr *)&a,&n);T(fd<0 && (errno==EAGAIN || errno==EWOULDBLOCK));}
static IHRun *beginProfileWithSpeaker(CALayer *parent,BOOL throwing,int size,BOOL touchOptIn,BOOL touchSelected,
                                      IHSpeakerProvider *speakerProvider,OHCAppleSpeakerSink *playback){
    IHRun *r=[IHRun new];r->mainFD=r->mainPeer=r->sessionPeer=r->dmsPeer=r->controlPeer=r->videoPeer=r->remotePeer=-1;r->controlListener=r->videoListener=r->remoteListener=-1;r->now=20;r->throwClose=throwing;r->touchOptIn=touchOptIn;r->touchSelected=touchSelected;r->capabilitySize=size;r.events=[NSMutableArray array];
    r->peer=(ohc_owner_peer){.connection=17,.endpoint_device=1,.endpoint_inode=2,.policy_epoch=3,.kernel_verified=true,.endpoint_verified=true};r->peer.token[0]=7;
    ohc_owner_init(&r->owner,ownerEffect,(__bridge void *)r);r->owner.test_admit=admitSynthetic;T(ohc_owner_open(&r->command,&r->peer));
    T(ohc_owner_feed(&r->owner,&r->command,&r->peer,"START\n",6,10));ohc_owner_guard_ready(&r->owner,1,true,11);ohc_owner_working(&r->owner,1,true,12);
    T(ohc_owner_transport_event(&r->owner,1,"RFCOMM_READY",13));T(ohc_owner_transport_event(&r->owner,1,"SDP_READY",14));T(ohc_owner_pairing(&r->owner,1));T(ohc_owner_transport_event(&r->owner,1,"ACCEPTED",15));T(ohc_owner_handoff(&r->owner,1));T(r->owner.state==OHC_RUNNING && !r->owner.cancelled && r->owner.deadline==240010);
    r.network=[IHNetwork new];r.network.fd=listener();r->mainPeer=connectPeer(portOf(r.network.fd));r->mainFD=acceptReady(r.network.fd,wall()+3);T(r->mainFD>=0);nonblock(r->mainFD);
    __weak IHRun *weak=r;
    r.transport=[[OHCNearbyWifiTransport alloc] initWithNetwork:r.network accept:^BOOL(OHCNearbyWifiTransport *adapter,int fd,int64_t now){IHRun *s=weak;if(!s)return NO;ohc_owner_tick(&s->owner,now);return adapter==s.transport && fd==s->mainFD && s->owner.generation==1 && s->owner.state==OHC_RUNNING && !s->owner.cancelled && now<s->owner.deadline;}];T(r.transport!=nil);
    fe35_bridge_input input={0};strcpy(input.device_id,"SYNTHETIC");input.root_key_size=input.const_a_size=input.const_b_size=16;for(int i=0;i<16;i++){input.const_a[i]=0x10+i;input.const_b[i]=0x20+i;}
    OHCBHostIdentity *host=[[OHCBHostIdentity alloc] initWithModelId:@"A1B2C3" subModelId:@"D4" brand:@"Synthetic" deviceName:@"Synthetic"];
    OHCBScanReceiverConfig *config=[[OHCBScanReceiverConfig alloc] initWithHost:host bluetoothAddress:@"A0:B1:C2:D3:E4:F5" supportsUsb:NO lifetimeMillis:240000];
    T([r.transport enableLiveControl:&input receiverConfig:config]);
    T([r.transport requireOriginalNetworkAssociation]);
    if(speakerProvider){speakerProvider.deadline=r->owner.deadline;r.speakerProvider=speakerProvider;T([r.transport enableSpeakerSetup:speakerProvider]);}
    if(playback)T([r.transport enableSpeakerPlayback:playback]);
    AVSampleBufferDisplayLayer *layer=[AVSampleBufferDisplayLayer new];layer.frame=CGRectMake(0,0,32,32);[parent addSublayer:layer];r.sink=[[IHSink alloc] initWithLayer:layer maximumWidth:size maximumHeight:size];T(r.sink!=nil);
    OHCBHiSightConfig *hi=[[OHCBHiSightConfig alloc] initWithScreenWidth:size screenHeight:size videoWidth:size videoHeight:size fps:30 dpi:160 gop:nil bitrate:nil touchInput:touchOptIn keyInput:NO mediaKeyInput:NO textInput:NO deviceType:4];
    T([r.transport enableHiSight:hi consumer:r.sink closeSink:^{IHRun *s=weak;T(s!=nil);s->sinkCloses++;[s.sink close];if(s->throwClose)[NSException raise:@"SyntheticCloseFailure" format:@"after real sink close"];}]);
    T([r.transport handoffGeneration:1 deadline:r->owner.deadline]);uint8_t key[16];for(int i=0;i<16;i++)key[i]=i;T([r.transport storeKey:key]);memset(key,0,16);r->binding=[r.transport binding];T(r->binding.tcp_step!=NULL);
    [r pump];(void)readNearby(r);(void)readNearby(r);
    uint8_t version=2,encryption=1;NSMutableData *hello=[tlv(2,[NSData dataWithBytes:&version length:1]) mutableCopy];
    [hello appendData:tlv(4,ascii(@"SYNTHETIC-PHONE"))];[hello appendData:tlv(6,[NSData dataWithBytes:&encryption length:1])];sendAll(r->mainPeer,nearby(0,hello));
    NSMutableData *resource=[NSMutableData data];ea(resource,3);ea(resource,20);ea(resource,5);[resource appendData:ascii(@"DMSDP")];ea(resource,1);sendAll(r->mainPeer,nearby(4,tlv(3,resource)));
    NSData *response=readNearby(r);NSUInteger at=0;T(unea(response,&at)==4);unsigned length=unea(response,&at);T(length==response.length-at);T(unea(response,&at)==0);unsigned port=unea(response,&at);T(port>0 && port<=65535);T(unea(response,&at)==3 && unea(response,&at)==20 && unea(response,&at)==5);T(at+5<response.length && [[response subdataWithRange:NSMakeRange(at,5)] isEqual:ascii(@"DMSDP")]);at+=5;T(unea(response,&at)==1 && at==response.length);
    T(shutdown(r->mainPeer,SHUT_WR)==0);
    r->sessionPeer=connectPeer(port);NSMutableData *negotiation=[NSMutableData dataWithBytes:(uint8_t[]){0x7f,0x81,0x90} length:3];[negotiation increaseLengthBy:16];appendCRC(negotiation);sendAll(r->sessionPeer,negotiation);
    NSData *reply=readN(r,r->sessionPeer,21);const uint8_t *p=reply.bytes;T(p[0]==0x7f && p[1]==0x81 && p[2]==0x90 && p[3]==0 && crc([reply subdataWithRange:NSMakeRange(0,19)])==(p[19]|p[20]<<8));
    r->dmsPeer=connectPeer((p[4]<<8)|p[5]);
    T([readDMS(r) isEqualToString:@"OPTIONS * DMSDP/1.0\r\nCryptoVer: 1\r\nCryptoAbility: 222\r\nCryptoAlg: aes128-ctr\r\nUdpKA: 0\r\nKaRetry: 160\r\nLowDelay: 1\r\nCSeq: 1\r\n\r\n"]);
    sendAll(r->dmsPeer,dmsFrame(ascii(@"SET_PARAMETER * DMSDP/1.0\r\nCSeq: 2\r\nCryptoVer: 1\r\nCryptoSwitch: 222\r\nCryptoAlg: aes128-ctr\r\nUdpKA: 0\r\n\r\n"),NO));
    T([readDMS(r) isEqualToString:@"DMSDP/1.0 200 OK\r\nCSeq: 2\r\nCryptoVer: 1\r\nCryptoSwitch: 222\r\nCryptoAlg: aes128-ctr\r\nPlatform: 0\r\n\r\n"]);T([r.events containsObject:@"TCP_CONTROL_DETACHED"] && !r->done);
    return r;
}
static IHRun *beginProfile(CALayer *parent,BOOL throwing,int size,BOOL touchOptIn,BOOL touchSelected){
    return beginProfileWithSpeaker(parent,throwing,size,touchOptIn,touchSelected,nil,nil);
}
static void announcePort(IHRun *r,int port){
    NSMutableData *payload=[NSMutableData data];ea(payload,101);ea(payload,port);NSMutableData *record=[NSMutableData dataWithBytes:(uint8_t[]){0x24,0,0,0,5,0xff,0xff,0xff,0xff} length:9];byte(record,payload.length>>8);byte(record,payload.length&255);[record appendData:payload];sendAll(r->dmsPeer,dmsFrame(seal(record),YES));
}
static NSData *readEncryptedDMSBytes(IHRun *r){NSData *head=readN(r,r->dmsPeer,3);const uint8_t *p=head.bytes;
    T(p[0]==0xab);NSUInteger n=(p[1]<<8)|p[2];T(n>16 && n<=65535);return openSeal(readN(r,r->dmsPeer,n));}
static NSString *readEncryptedDMS(IHRun *r){return [[NSString alloc] initWithData:readEncryptedDMSBytes(r) encoding:NSASCIIStringEncoding];}
static NSString *readServiceJSON(IHRun *r){
    NSData *record=readEncryptedDMSBytes(r);T(record.length>12);
    const uint8_t *p=record.bytes;T(p[0]==0x24 && p[4]==3 && p[5]==0xff && p[8]==0xff &&
        (NSUInteger)((p[9]<<8)|p[10])==record.length-11);
    NSUInteger at=11;unsigned cmd=unea(record,&at);T(cmd==101 || cmd==102);
    return [[NSString alloc] initWithData:[record subdataWithRange:NSMakeRange(at,record.length-at)] encoding:NSUTF8StringEncoding];
}
static void deviceMessage(IHRun *r,uint8_t module,int32_t type,NSData *payload){
    uint32_t wire=(uint32_t)type;
    uint8_t header[]={0x24,0,0,0,module,(uint8_t)(wire>>24),(uint8_t)(wire>>16),(uint8_t)(wire>>8),
        (uint8_t)wire,(uint8_t)(payload.length>>8),(uint8_t)payload.length};
    NSMutableData *record=[NSMutableData dataWithBytes:header length:sizeof(header)];[record appendData:payload];
    sendAll(r->dmsPeer,dmsFrame(seal(record),YES));
}
static void discoverSpeaker(IHRun *r){
    NSMutableData *info=[NSMutableData data];ea(info,101);[info appendData:ascii(@"{\"deviceId\":\"MockPhone\",\"deviceType\":1,\"properties\":{}}")];
    deviceMessage(r,3,-1,info);T([readServiceJSON(r) containsString:@"deviceId"]);
    NSMutableData *request=[NSMutableData data];ea(request,104);
    [request appendBytes:(uint8_t[]){0,0,0,4} length:4];deviceMessage(r,3,-1,request);
    NSString *service=readServiceJSON(r);
    T([service containsString:@"\"serviceType\":4,\"serviceId\":\"speaker1\""]);
    T([service containsString:@"sampleRate"] && [service containsString:@"48000"]);
    deviceMessage(r,4,1,ascii(@"1"));
}
static void speakerMessage(IHRun *r,NSString *method){
    NSString *body=[NSString stringWithFormat:@"msdp_trigger_method: %@\r\n",method];
    NSString *message=[NSString stringWithFormat:@"SET_PARAMETER * DMSDP/1.0\r\nCSeq: 21\r\nServiceID: speaker1\r\nServiceType: 3\r\nDataSessionID: 314\r\nSimple: 1\r\nParaAudio: SampleRate=48000;Format=16;ChannelNum=2;Codec=0\r\nContent-Length: %lu\r\n\r\n%@",(unsigned long)ascii(body).length,body];
    sendAll(r->dmsPeer,dmsFrame(seal(ascii(message)),YES));
}
static void ordinaryTimeSync(IHRun *r){
    NSString *message=@"SET_PARAMETER * DMSDP/1.0\r\nTimeServerPort: 1234\r\nTimeUsHigh: 1\r\nTimeUsLow: -1\r\nCSeq: 22\r\n\r\n";
    sendAll(r->dmsPeer,dmsFrame(seal(ascii(message)),YES));
}
static IHRun *begin(CALayer *parent,BOOL throwing,int size){return beginProfile(parent,throwing,size,NO,NO);}
static NSString *const touchCaps=@"his_uibc_capability: input_category_list=GENERIC;generic_cap_list=left_point_down, left_point_up, left_move;\r\n";
static void negotiate(IHRun *r){
    r->controlListener=listener();announcePort(r,portOf(r->controlListener));r->controlPeer=acceptPeer(r,r->controlListener);
    /* Literal pinned-reference byte oracles, not production template calls. */
    NSString *body=@"encrypt_description: encrypt_list=aes128ctr;version=1\r\n";
    T([body lengthOfBytesUsingEncoding:NSASCIIStringEncoding]==55);
    T([readHS(r,NO) isEqualToString:@"ANNOUNCE * RTSP/1.0\r\nCSeq: 1\r\nContent-Type: text/parameters\r\nContent-Length: 55\r\n\r\nencrypt_description: encrypt_list=aes128ctr;version=1\r\n"]);
    sendHS(r,request(@"ANNOUNCE",10,body),NO);ack(readHS(r,NO),10);
    sendHS(r,request(@"GET_PARAMETER",11,@"his_version\r\nhis_video_formats\r\nhis_audio_codecs\r\nhis_uibc_capability\r\n"),YES);
    NSString *capabilities=[NSString stringWithFormat:@"his_version: 1.1\r\nhis_video_formats: codecs 1;fps 30;dpi 160;scr-w %d;scr-h %d;width %d;height %d\r\n",r->capabilitySize,r->capabilitySize,r->capabilitySize,r->capabilitySize];
    if(r->touchOptIn)capabilities=[capabilities stringByAppendingString:touchCaps];
    NSString *expected=[NSString stringWithFormat:@"RTSP/1.0 200 OK\r\nCseq: 11\r\nContent-Type: text/parameters\r\nContent-Length: %lu\r\n\r\n%@",(unsigned long)ascii(capabilities).length,capabilities];T([readHS(r,YES) isEqualToString:expected]);
    int selected=r->capabilitySize==16?16:32;
    NSString *selection=[NSString stringWithFormat:@"his_video_formats: codecs 1;width %d;height %d;fps 30\r\n",selected,selected];
    if(r->touchSelected)selection=[selection stringByAppendingString:touchCaps];
    sendHS(r,request(@"SET_PARAMETER",12,selection),YES);ack(readHS(r,YES),12);
    sendHS(r,request(@"SET_PARAMETER",13,@"his_trigger_method: SETUP\r\n"),YES);ack(readHS(r,YES),13);
    T([readHS(r,YES) isEqualToString:@"SETUP * RTSP/1.0\r\nCSeq: 2\r\nTransport: RTP/AVP/UDP;unicast;client_port=0\r\n\r\n"]);
    T(!r->done);
}
static NSString *setupReply(IHRun *r,BOOL remote){return [NSString stringWithFormat:@"RTSP/1.0 200 OK\r\nCSeq: 2\r\nTransport: RTP/AVP/UDP;unicast;server_port=%d;remotectl_port=%d\r\n\r\n",portOf(r->videoListener),remote?portOf(r->remoteListener):-1];}
static void play(IHRun *r,BOOL remote){
    negotiate(r);r->videoListener=listener();if(remote)r->remoteListener=listener();
    sendHS(r,setupReply(r,remote),YES);r->videoPeer=acceptPeer(r,r->videoListener);if(remote)r->remotePeer=acceptPeer(r,r->remoteListener);
    T([readHS(r,YES) isEqualToString:@"PLAY * RTSP/1.0\r\nCSeq: 3\r\nTransport: RTP/AVP/UDP;unicast;client_port=-1\r\n\r\n"]);
    NSArray *e=[r.transport testSocketState][@"endpoints"];T([e[3][@"connected"] boolValue] && (!remote || [e[4][@"connected"] boolValue]));
    if(r->touchSelected)T(![r.transport stageTouchGeneration:1 deadline:r->owner.deadline action:0 x:.25 y:.5 now:r->now]);
    sendHS(r,@"RTSP/1.0 200 OK\r\nCSeq: 3\r\n\r\n",YES);
    /* The following response is a wire barrier after PLAY 200 on the same
     * ordered TCP stream, without exposing or injecting a common event. */
    sendHS(r,request(@"GET_PARAMETER",14,@""),YES);T([readHS(r,YES) isEqualToString:@"RTSP/1.0 200 OK\r\nCseq: 14\r\n\r\n"]);
}
/* Ensure a deliberately coalesced batch really is queued on the native fd
 * before a transport read; the production reader is not mocked or invoked. */
static void queued(IHRun *r,int endpoint,NSUInteger count){NSDictionary *e=[r.transport testSocketState][@"endpoints"][endpoint-1];int fd=[e[@"fd"] intValue];T(fd>=0);double end=wall()+3;for(;;){int n=0;T(ioctl(fd,FIONREAD,&n)==0);if(n>=(int)count)return;T(wall()<end);usleep(1000);}}
static void decoded(IHRun *r,NSData *annex){sendAll(r->videoPeer,OHCAppleVideoTestPacket(annex,1));double end=wall()+3;while(!r.sink.decodedFrames){[r pump];T(!r->done);T(wall()<end);}T(r.sink.decodedFrames==1 && r.sink.enqueuedFrames==1 && r.sink.lastWidth==32 && r.sink.lastHeight==32 && r.sink.lastPts90k==90000 && !r.sink.failed);decodeEnqueue++;}
static void ended(IHRun *r,NSString *terminal){double end=wall()+3;while(!r->done){[r pump];T(wall()<end);}T([r.events containsObject:terminal]);}
static void releasePeers(IHRun *r){
    T(r->done);fin(r,r->mainPeer);fin(r,r->sessionPeer);fin(r,r->dmsPeer);fin(r,r->videoPeer);fin(r,r->remotePeer);
    int fds[]={r->mainPeer,r->sessionPeer,r->dmsPeer,r->controlPeer,r->videoPeer,r->remotePeer,r->controlListener,r->videoListener,r->remoteListener};for(unsigned i=0;i<sizeof(fds)/sizeof(fds[0]);i++)if(fds[i]>=0)T(close(fds[i])==0);
    [r.sink.displayLayer removeFromSuperlayer];r.sink.afterConsume=nil;T(r->sinkCloses==1 && r.network.closes==2);cases++;printf("HISIGHT_APPLE_CONTROL_SOCKET_CASE_OK=%s\n",caseName);fflush(stdout);
}
static void teardown(IHRun *r,int seq){sendHS(r,request(@"SET_PARAMETER",seq,@"his_trigger_method: TEARDOWN\r\n"),YES);ack(readHS(r,YES),seq);T([readHS(r,YES) isEqualToString:@"TEARDOWN  RTSP/1.0\r\nCSeq: 4\r\n\r\n"]);ended(r,@"TCP_DISCONNECT");fin(r,r->controlPeer);}
void OHCCheckAppleHiSightControlSockets(CALayer *parent){
    T(NSThread.isMainThread);NSData *annex=OHCAppleVideoTestAnnexB();IHRun *r;
    caseName="same-peer-video-clean-control-eof";r=begin(parent,NO,64);play(r,NO);
    T(shutdown(r->controlPeer,SHUT_WR)==0);double controlEnd=wall()+3;
    while([[r.transport testSocketState][@"endpoints"][2][@"fd"] intValue]>=0){[r pump];T(!r->done && wall()<controlEnd);}
    T(!r->done && !r.sink.calls);decoded(r,annex);T(shutdown(r->videoPeer,SHUT_WR)==0);ended(r,@"TCP_DISCONNECT");fin(r,r->controlPeer);releasePeers(r);
    caseName="original-association-revoked-stops-media";r=begin(parent,NO,64);play(r,NO);
    T(!r->done && r->mainEOF && !r.sink.calls);
    r.network.denyAssociation=YES;
    NSData *revokedPacket=OHCAppleVideoTestPacket(annex,1);
    sendAll(r->videoPeer,revokedPacket);queued(r,4,revokedPacket.length);
    ended(r,@"NATIVE_REJECTED");T(!r.sink.calls && r->cleanupOK);
    /* Denial happens before reading the queued AU. TCP may reset this video
     * peer on close with unread data; all other peers still require FIN. */
    peerEnd(r,r->videoPeer,YES);T(close(r->videoPeer)==0);r->videoPeer=-1;
    releasePeers(r);
    caseName="video-association-denied-with-bootstrap-still-authorized";r=begin(parent,NO,64);play(r,NO);
    T(!r->done && r->mainEOF && !r.sink.calls);
    r.network.deniedPeerPort=portOf(r->videoListener);
    T(r.network.deniedPeerPort!=portOf(r->mainPeer));
    sendAll(r->videoPeer,revokedPacket);queued(r,4,revokedPacket.length);
    ended(r,@"NATIVE_REJECTED");T(!r.sink.calls && r->cleanupOK);
    peerEnd(r,r->videoPeer,YES);T(close(r->videoPeer)==0);r->videoPeer=-1;
    releasePeers(r);
    caseName="required-remote-decode-teardown-order";r=begin(parent,NO,64);play(r,YES);decoded(r,annex);teardown(r,15);releasePeers(r);
    const char *commands[]={"STOP\n","BACKGROUND\n",NULL};const char *names[]={"original-owner-stop","original-owner-background","original-owner-absolute-expiry"};
    for(int i=0;i<3;i++){caseName=names[i];r=begin(parent,NO,64);play(r,NO);if(commands[i])[r stop:commands[i]];else [r expireOriginalOwner];T(r.sink.calls==0);fin(r,r->controlPeer);releasePeers(r);}
    caseName="partial-control-eof";r=begin(parent,NO,64);play(r,NO);sendAll(r->controlPeer,[NSData dataWithBytes:(uint8_t[]){0,0} length:2]);queued(r,3,2);[r pump];T(!r->done);T(shutdown(r->controlPeer,SHUT_WR)==0);ended(r,@"TCP_REJECTED");fin(r,r->controlPeer);releasePeers(r);
    caseName="partial-video-eof";r=begin(parent,NO,64);play(r,NO);sendAll(r->videoPeer,[NSData dataWithBytes:(uint8_t[]){0,0} length:2]);queued(r,4,2);[r pump];T(!r->done);T(shutdown(r->videoPeer,SHUT_WR)==0);
    T([readHS(r,YES) isEqualToString:@"TEARDOWN  RTSP/1.0\r\nCSeq: 4\r\n\r\n"]);ended(r,@"TCP_REJECTED");fin(r,r->controlPeer);releasePeers(r);
    caseName="pending-actual-connect-owner-cancel";r=begin(parent,NO,64);r->controlListener=listener();NSMutableArray<NSNumber *> *fill=[NSMutableArray array];BOOL saturated=NO;
    for(int i=0;i<64;i++){int fd=socket(AF_INET,SOCK_STREAM,0);T(fd>=0);nonblock(fd);[fill addObject:@(fd)];struct sockaddr_in a={0};a.sin_family=AF_INET;a.sin_addr.s_addr=htonl(INADDR_LOOPBACK);a.sin_port=htons(portOf(r->controlListener));int result=connect(fd,(struct sockaddr *)&a,sizeof(a));T(result==0 || (result==-1 && errno==EINPROGRESS));struct pollfd p={fd,POLLOUT,0};int ready=poll(&p,1,1);T(ready>=0);if(!ready){saturated=YES;break;}}T(saturated);
    announcePort(r,portOf(r->controlListener));double end=wall()+3;NSDictionary *state=nil;do{[r pump];T(!r->done);state=[r.transport testSocketState][@"endpoints"][2];T(wall()<end);}while(![state[@"opened"] boolValue]);
    T([state[@"connecting"] boolValue] && ![state[@"connected"] boolValue] && [state[@"pending"] intValue]==0);[r stop:"STOP\n"];T(r.sink.calls==0);for(NSNumber *fd in fill)T(close(fd.intValue)==0);releasePeers(r);
    caseName="coalesced-terminal-forbids-media-connect";r=begin(parent,NO,64);negotiate(r);r->videoListener=listener();
    NSMutableData *batch=[hsFrame(seal(ascii(setupReply(r,NO)))) mutableCopy];[batch appendData:hsFrame(seal(ascii(request(@"SET_PARAMETER",15,@"his_trigger_method: TEARDOWN\r\n"))))];sendAll(r->controlPeer,batch);queued(r,3,batch.length);
    ack(readHS(r,YES),15);T([readHS(r,YES) isEqualToString:@"TEARDOWN  RTSP/1.0\r\nCSeq: 3\r\n\r\n"]);ended(r,@"TCP_DISCONNECT");
    T(![[r.transport testSocketState][@"endpoints"][3][@"opened"] boolValue]);noAccept(r->videoListener);fin(r,r->controlPeer);releasePeers(r);
    caseName="carry-over-reply-before-error-teardown";r=begin(parent,NO,64);play(r,NO);batch=[hsFrame(seal(ascii(request(@"GET_PARAMETER",15,@"")))) mutableCopy];[batch appendBytes:(uint8_t[]){255,255,255,255} length:4];sendAll(r->controlPeer,batch);queued(r,3,batch.length);
    T([readHS(r,YES) isEqualToString:@"RTSP/1.0 200 OK\r\nCseq: 15\r\n\r\n"]);T([readHS(r,YES) isEqualToString:@"TEARDOWN  RTSP/1.0\r\nCSeq: 4\r\n\r\n"]);ended(r,@"TCP_REJECTED");fin(r,r->controlPeer);releasePeers(r);
    caseName="consumer-reentrant-owner-stop";r=begin(parent,NO,64);play(r,NO);__weak IHRun *weak=r;r.sink.afterConsume=^{IHRun *s=weak;T(ohc_owner_feed(&s->owner,&s->command,&s->peer,"STOP\n",5,s->now));};
    batch=[OHCAppleVideoTestPacket(annex,1) mutableCopy];[batch appendData:OHCAppleVideoTestPacket(annex,2)];sendAll(r->videoPeer,batch);T(batch.length<=4096);queued(r,4,batch.length);ended(r,@"NATIVE_REJECTED");T(r.sink.calls==1 && r.sink.decodedFrames==1 && r.sink.enqueuedFrames==1 && r->owner.cancelled);decodeEnqueue++;fin(r,r->controlPeer);releasePeers(r);
    caseName="throwing-close-sticky-failure-closes-network";r=begin(parent,YES,64);play(r,NO);decoded(r,annex);[r stop:"STOP\n"];T(!r->cleanupOK && r->sinkCloses==1);fin(r,r->controlPeer);releasePeers(r);
    caseName="real-sink-bitstream-dimension-rejection";r=begin(parent,NO,16);play(r,NO);sendAll(r->videoPeer,OHCAppleVideoTestPacket(annex,1));T([readHS(r,YES) isEqualToString:@"TEARDOWN  RTSP/1.0\r\nCSeq: 4\r\n\r\n"]);ended(r,@"TCP_REJECTED");T(r.sink.calls==1 && r.sink.failed && !r.sink.decodedFrames && !r.sink.enqueuedFrames);fin(r,r->controlPeer);releasePeers(r);
    caseName="touch-same-owner-wire-order";r=beginProfile(parent,NO,64,YES,YES);
    // The actual bootstrap EOF has already detached Nearby without closing the owner.
    T(r->mainEOF && [r.events containsObject:@"TCP_CONTROL_DETACHED"]);
    T(![r.transport stageTouchGeneration:1 deadline:r->owner.deadline action:0 x:.25 y:.5 now:r->now]);
    play(r,YES);
    T(![r.transport stageTouchGeneration:2 deadline:r->owner.deadline action:0 x:.25 y:.5 now:r->now]);
    T(![r.transport stageTouchGeneration:1 deadline:r->owner.deadline+1 action:0 x:.25 y:.5 now:r->now]);
    const int actions[]={0,2,1};
    for(int i=0;i<3;i++){
        dispatch_semaphore_t settled=dispatch_semaphore_create(0);__block BOOL drained=NO;
        BOOL staged=[r.transport stageTouchGeneration:1 deadline:r->owner.deadline action:actions[i] x:.25*(i+1) y:.5 now:r->now
            completion:^(BOOL success){drained=success;dispatch_semaphore_signal(settled);}];
        if(!staged)fprintf(stderr,"HISIGHT_APPLE_TOUCH_STAGE_REJECTED index=%d;action=%d\n",i,actions[i]);
        T(staged);
        NSData *wire=readN(r,r->remotePeer,36);T(!memcmp(wire.bytes,(uint8_t[]){0,0,0,36},4));
        NSData *plain=openSeal([wire subdataWithRange:NSMakeRange(4,32)]);
        const uint8_t expected[]={255,255,255,255,255,255,(uint8_t)actions[i],0,7,1,0,0,(uint8_t)(8*(i+1)),0,16,0};
        T(plain.length==sizeof(expected) && !memcmp(plain.bytes,expected,sizeof(expected)));
        T(!dispatch_semaphore_wait(settled,dispatch_time(DISPATCH_TIME_NOW,NSEC_PER_SEC)) && drained);
        T(dispatch_semaphore_wait(settled,DISPATCH_TIME_NOW)!=0);
    }
    [r stop:"STOP\n"];releasePeers(r);
    caseName="speaker-no-provider-denies-setup-keeps-control-live";r=begin(parent,NO,64);speakerMessage(r,@"OPTIONS");
    ordinaryTimeSync(r);NSString *noProviderReply=readEncryptedDMS(r);
    T([noProviderReply isEqualToString:@"DMSDP/1.0 200 OK\r\nCSeq: 22\r\n\r\n"]);
    T([[r.transport testSocketState][@"speakerSize"] unsignedIntegerValue]==0 && !r->done);
    struct pollfd noSetup={r->dmsPeer,POLLIN,0};T(poll(&noSetup,1,5)==0);[r stop:"STOP\n"];releasePeers(r);
    caseName="speaker-setup-complete-then-normal-response";{
        IHSpeakerProvider *provider=[IHSpeakerProvider new];r=beginProfileWithSpeaker(parent,NO,64,NO,NO,provider,nil);
        speakerMessage(r,@"OPTIONS");T([readEncryptedDMS(r) containsString:@"DMSDP/1.0 200 OK"]);
        NSString *setup=readEncryptedDMS(r);T([setup hasPrefix:@"SETUP * DMSDP/1.0\r\n"] && [setup containsString:@"CSeq: 2\r\n"]);
        T(provider.claims==1 && provider.releases==0);
        ordinaryTimeSync(r);T([readEncryptedDMS(r) isEqualToString:@"DMSDP/1.0 200 OK\r\nCSeq: 22\r\n\r\n"]);
        T(provider.releases==0 && !r->done);speakerMessage(r,@"TEARDOWN");T([readEncryptedDMS(r) containsString:@"DMSDP/1.0 200 OK"]);
        T(provider.releases==1 && !r->done);[r stop:"STOP\n"];releasePeers(r);
    }
    caseName="speaker-revoke-before-write-drops-private-frame-preserves-ordinary";{
        IHSpeakerProvider *provider=[IHSpeakerProvider new];r=beginProfileWithSpeaker(parent,NO,64,NO,NO,provider,nil);
        [r.transport testSetSpeakerWriteBlocked:YES maximumBytes:0];speakerMessage(r,@"OPTIONS");
        T([readEncryptedDMS(r) containsString:@"DMSDP/1.0 200 OK"]);
        T([[r.transport testSocketState][@"speakerOffset"] unsignedIntegerValue]==0 && [[r.transport testSocketState][@"speakerSize"] unsignedIntegerValue]>0);
        speakerMessage(r,@"TEARDOWN");T([readEncryptedDMS(r) containsString:@"DMSDP/1.0 200 OK"]);
        T(provider.claims==1 && provider.releases==1 && !r->done);
        struct pollfd noFrame={r->dmsPeer,POLLIN,0};T(poll(&noFrame,1,5)==0);
        [r stop:"STOP\n"];releasePeers(r);
    }
    caseName="speaker-partial-write-revoke-closes-before-suffix-or-response";{
        IHSpeakerProvider *provider=[IHSpeakerProvider new];r=beginProfileWithSpeaker(parent,NO,64,NO,NO,provider,nil);
        [r.transport testSetSpeakerWriteBlocked:YES maximumBytes:0];speakerMessage(r,@"OPTIONS");
        T([readEncryptedDMS(r) containsString:@"DMSDP/1.0 200 OK"]);
        speakerCheck(r,0,YES,__LINE__);
        [r.transport testSetSpeakerWriteBlocked:NO maximumBytes:1];[r pump];
        speakerCheck(r,1,YES,__LINE__);
        [r.transport testSetSpeakerWriteBlocked:YES maximumBytes:0];speakerMessage(r,@"TEARDOWN");
        double settle=wall()+3;while(!r->done){[r pump];T(wall()<settle);}
        speakerTerminalCheck(r,__LINE__);
        struct pollfd prefixReady={r->dmsPeer,POLLIN,0};T(poll(&prefixReady,1,3000)>0 && (prefixReady.revents&POLLIN));
        uint8_t first=0;ssize_t n=recv(r->dmsPeer,&first,1,0);T(n==1 && first==0xab);
        struct pollfd eofReady={r->dmsPeer,POLLIN,0};T(poll(&eofReady,1,3000)>0 && (eofReady.revents&POLLIN));
        T(recv(r->dmsPeer,&first,1,0)==0);releasePeers(r);
    }
    for(unsigned mode=0;mode<4;mode++) {
        const char *names[]={"speaker-pcm-same-session-video-render-eof", "speaker-pcm-owner-stop", "speaker-pcm-original-expiry", "speaker-pcm-peer-attestation-revoked"};
        caseName=names[mode];
        AVAudioEngine *engine=[AVAudioEngine new];
        AVAudioFormat *format=[[AVAudioFormat alloc] initStandardFormatWithSampleRate:48000 channels:2];
        T([engine enableManualRenderingMode:AVAudioEngineManualRenderingModeOffline format:format maximumFrameCount:1024 error:NULL]);
        IHPlaybackSink *audio=[[IHPlaybackSink alloc] initWithGeneration:1 engine:engine];T(audio!=nil);
        r=beginProfileWithSpeaker(parent,NO,64,NO,NO,nil,audio);
        play(r,NO);
        discoverSpeaker(r);
        speakerMessage(r,@"OPTIONS");T([readEncryptedDMS(r) containsString:@"DMSDP/1.0 200 OK"]);
        NSString *setup=readEncryptedDMS(r);
        NSRange range=[setup rangeOfString:@"client_port="];T(range.location!=NSNotFound);
        int audioPort=[[setup substringFromIndex:NSMaxRange(range)] intValue];T(audioPort>0 && audioPort<=65535);
        int audioPeer=connectPeer(audioPort);
        [r pump];T([[r.transport testSocketState][@"speakerAccepted"] longLongValue]==0 && audio.begins==0);
        sendAll(r->dmsPeer,dmsFrame(seal(ascii(@"DMSDP/1.0 200 OK\r\nCSeq: 2\r\n\r\n")),YES));
        double end=wall()+3;
        while(!audio.begins){[r pump];T(!r->done && wall()<end);}
        uint8_t packet[4+12+2048]={0};unsigned body=sizeof(packet)-4;
        packet[2]=(uint8_t)(body>>8);packet[3]=(uint8_t)body;packet[4]=0x80;packet[5]=96;packet[7]=1;
        packet[14]=3;packet[15]=0xf0; // media lane 1008
        for(unsigned at=16;at<sizeof(packet);at+=2)packet[at+1]=0x40;
        sendAll(audioPeer,[NSData dataWithBytes:packet length:9]);[r pump];T(audio.copies==0);
        sendAll(audioPeer,[NSData dataWithBytes:packet+9 length:sizeof(packet)-9]);
        packet[7]=2;
        for(unsigned at=16;at<sizeof(packet);at+=2)packet[at+1]=0x20;
        sendAll(audioPeer,[NSData dataWithBytes:packet length:sizeof(packet)]);
        while(audio.copies<2){[r pump];T(!r->done && wall()<end);}
        [r pump];
        // Pump and render in packet-sized engine turns, checking both sides
        // of the boundary without allowing silence or restarting the engine.
        AVAudioPCMBuffer *render=[[AVAudioPCMBuffer alloc] initWithPCMFormat:engine.manualRenderingFormat frameCapacity:512];
        T([engine renderOffline:512 toBuffer:render error:NULL]==AVAudioEngineManualRenderingStatusSuccess);
        T(render.frameLength==512);
        const float steady=render.floatChannelData[0][256];
        const float firstTail=render.floatChannelData[0][500];
        [r pump];
        T(!r->done && [engine renderOffline:512 toBuffer:render error:NULL]==AVAudioEngineManualRenderingStatusSuccess);
        T(render.frameLength==512 && engine.manualRenderingSampleTime==1024);
        const float secondHead=render.floatChannelData[0][12];
        const float secondSteady=render.floatChannelData[0][256];
        const bool pcmOrdered=steady>.10f && firstTail>.8f*steady && secondHead>.35f*steady &&
            secondSteady>.35f*steady && secondSteady<.65f*steady;
        if(!pcmOrdered)fprintf(stderr,"SPEAKER_PCM_OFFLINE_SAMPLES=%.6f,%.6f,%.6f,%.6f;CLOCK=%lld;COPIES=%u\n",
            steady,firstTail,secondHead,secondSteady,(long long)engine.manualRenderingSampleTime,audio.copies);
        T(pcmOrdered);
        T(audio.copies==2 && audio.begins==1);
        if(!mode) {
            T(shutdown(audioPeer,SHUT_WR)==0);
            while(!audio.ends){[r pump];T(!r->done && wall()<end);}
            T([[r.transport testSocketState][@"speakerFD"] intValue]==-1 && audio.closes==0);
            decoded(r,annex); // video continues after audio EOF in the same owner session
            [r stop:"STOP\n"];
        } else if(mode==1) [r stop:"STOP\n"];
        else if(mode==2) [r expireOriginalOwner];
        else {
            r.network.denySpeaker=YES;
            [r pump];T(!r->done && audio.ends==1 && audio.closes==0);
            fin(r,audioPeer);[r stop:"STOP\n"];
        }
        T(audio.closes>=1 && audio.ends==1);
        T([[r.transport testSocketState][@"speakerFD"] intValue]==-1 &&
          [[r.transport testSocketState][@"speakerListenerFD"] intValue]==-1);
        if(mode!=3)fin(r,audioPeer);
        T(close(audioPeer)==0);releasePeers(r);
    }
    printf("SPEAKER_NATIVE_PCM_RENDER_CASES_OK=4\n");fflush(stdout);
    const char *touchCases[]={"touch-default-off","touch-not-selected","touch-staged-stop","touch-staged-expiry","touch-staged-eof","touch-write-error-no-retry","touch-overflow-no-synchronous-close"};
    for(int i=0;i<7;i++){
        caseName=touchCases[i];r=beginProfile(parent,NO,64,i!=0,i>=2);play(r,YES);
        dispatch_semaphore_t settled=dispatch_semaphore_create(0);__block BOOL drained=YES;
        T([r.transport stageTouchGeneration:1 deadline:r->owner.deadline action:0 x:.25 y:.5 now:r->now
            completion:^(BOOL success){drained=success;dispatch_semaphore_signal(settled);}] == (i>=2));
        if(i<=2)[r stop:"STOP\n"];
        else if(i==3)[r expireOriginalOwner];
        else if(i==4){
            int fd=[[r.transport testSocketState][@"endpoints"][4][@"fd"] intValue];
            T(fd>=0 && shutdown(r->remotePeer,SHUT_WR)==0);
            struct pollfd ready={fd,POLLIN,0};T(poll(&ready,1,3000)>0 && (ready.revents&POLLIN));
            T([readHS(r,YES) isEqualToString:@"TEARDOWN  RTSP/1.0\r\nCSeq: 4\r\n\r\n"]);
            ended(r,@"TCP_DISCONNECT");
        } else if(i==5){
            int fd=[[r.transport testSocketState][@"endpoints"][4][@"fd"] intValue];
            T(fd>=0 && shutdown(fd,SHUT_WR)==0);ended(r,@"NATIVE_REJECTED");
        } else {
            T(![r.transport stageTouchGeneration:1 deadline:r->owner.deadline action:1 x:.25 y:.5 now:r->now]);
            T(!r->done && r->sinkCloses==0);ended(r,@"NATIVE_REJECTED");
        }
        T(![r.transport stageTouchGeneration:1 deadline:r->owner.deadline action:0 x:.25 y:.5 now:r->now]);
        if(i>=2)T(!dispatch_semaphore_wait(settled,dispatch_time(DISPATCH_TIME_NOW,NSEC_PER_SEC)) && !drained);
        T(dispatch_semaphore_wait(settled,DISPATCH_TIME_NOW)!=0);
        releasePeers(r);
    }
    T(cases==31 && decodeEnqueue==5);printf("HISIGHT_APPLE_CONTROL_SOCKET_ASSERTIONS_OK=%u\nHISIGHT_APPLE_CONTROL_SOCKET_CASES_OK=%u\nHISIGHT_APPLE_CONTROL_SOCKET_DECODE_ENQUEUE_OK=%u\n",assertions,cases,decodeEnqueue);fflush(stdout);
}
