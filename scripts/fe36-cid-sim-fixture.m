/* Real production owner/C transport/Native authenticator. OS admission, lease,
 * config, phone and daemon are explicitly synthetic. No deployed factory. */
#import "../theos/scan-owner/ScanOwnerRuntime.h"
#import "../theos/scan-owner/ScanOwnerForeground.h"
#import "../theos/OHCAppleVideoSink.h"
#import "../theos/OHCAppleSpeakerSink.h"
#import "../theos/scan-ui/OHCProjectionSurface.h"
#import <UIKit/UIKit.h>
extern NSData *OHCAppleVideoTestAnnexB(void);
#include <arpa/inet.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <unistd.h>
#include <stdatomic.h>
#include <stdio.h>
#include <string.h>
NSData *openhc_fe36_transport_phone(OHCBScanReceiverEvent *,int,int);
NSData *openhc_fe36_transport_phone_with_identity(OHCBScanReceiverEvent *,int,int,NSString *);
/* Controlled locations through the actual UIView responder entry points. */
@interface OHCCIDTouchPoint : NSObject
@property(nonatomic) CGPoint point;
- (CGPoint)locationInView:(UIView *)view;
@end
@implementation OHCCIDTouchPoint
- (CGPoint)locationInView:(UIView *)view {(void)view;return self.point;}
@end
@interface OHCCIDLease : NSObject <OHCScanLeaseAdapter>
@property(nonatomic,copy) NSString *privateRunDirectory;
@property(nonatomic) BOOL holdRestore;
@property(nonatomic) unsigned restores;
@property(nonatomic) unsigned delegations;
@property(nonatomic) unsigned completions;
@property(nonatomic) BOOL cleanWorkerExited;
@property(nonatomic,copy) void (^pendingRestore)(BOOL);
@end
#include <fcntl.h>
/* Injected local network only. Exercises actual listen/accept ownership; never configures WiFi. */
@interface OHCCIDNetwork : NSObject <OHCNearbyNetwork>
@property(nonatomic,copy) NSString *directory;
@property(nonatomic,copy) NSString *scenario;
@property(nonatomic) int socketFD;
@property(nonatomic) int64_t speakerDeadline;
@property(nonatomic,strong) OHCBWifiNetworkConfig *info;
@end
@implementation OHCCIDNetwork
- (instancetype)init { if((self=[super init])) _socketFD=-1;return self; }
- (OHCBWifiNetworkConfig *)poll {
    if([_scenario isEqualToString:@"wifi_pending"] &&
       access([[_directory stringByAppendingPathComponent:@"network-ready"] fileSystemRepresentation],F_OK)) return nil;
    if(!_info) _info=[[OHCBWifiNetworkConfig alloc] initWithMode:OHCBWifiMode.direct phoneIp:@"127.0.0.2"
        ssid:@"SYNTHETIC" bssid:@"02:11:22:33:44:55" passphrase:@"synthetic-pass"
        frequencyMhz:2437 carIp:@"127.0.0.1"];
    return _info;
}
- (int)openListener {
    if(_socketFD>=0) return -1;
    int fd=socket(AF_INET,SOCK_STREAM,0);struct sockaddr_in local={0};
    local.sin_family=AF_INET;local.sin_addr.s_addr=htonl(INADDR_LOOPBACK);
    socklen_t size=sizeof(local);
    if(fd<0 || bind(fd,(struct sockaddr *)&local,size) || listen(fd,1) ||
       getsockname(fd,(struct sockaddr *)&local,&size) ||
       fcntl(fd,F_SETFD,FD_CLOEXEC) || fcntl(fd,F_SETFL,O_NONBLOCK)) {
        if(fd>=0)close(fd);[NSException raise:@"CIDNetwork" format:@"synthetic-listener"];return -1;
    }
    _socketFD=fd;
    [[NSString stringWithFormat:@"%u",(unsigned)ntohs(local.sin_port)] writeToFile:
        [_directory stringByAppendingPathComponent:@"tcp-port"] atomically:YES encoding:NSASCIIStringEncoding error:NULL];
    return fd;
}
- (BOOL)permitsSpeakerSocket:(int)fd generation:(int64_t)generation deadline:(int64_t)deadline
    ticket:(int32_t)ticket dataSessionId:(NSString *)session listener:(int64_t)listener accepted:(int64_t)accepted {
    if(!([_scenario isEqualToString:@"wifi_live_dmsdp_pcm_stop"] ||
         [_scenario isEqualToString:@"wifi_live_dmsdp_touch_stop"] ||
         [_scenario isEqualToString:@"wifi_live_dmsdp_touch_eof"]) || generation!=1 || deadline<=0)return NO;
    if(!_speakerDeadline && !ticket)_speakerDeadline=deadline;
    if(deadline!=_speakerDeadline)return NO;
    if(!ticket)return fd==-1 && !session.length && !listener && !accepted;
    if(ticket!=1 || ![session isEqualToString:@"314"])return NO;
    if(!accepted)return fd==-1 && listener>=0;
    struct sockaddr_in peer={0};socklen_t size=sizeof(peer);
    return fd>=0 && listener>0 && accepted>0 && !getpeername(fd,(struct sockaddr *)&peer,&size) &&
        size==sizeof(peer) && peer.sin_family==AF_INET && peer.sin_addr.s_addr==htonl(INADDR_LOOPBACK);
}
- (BOOL)close {
    BOOL result=YES;if(_socketFD>=0) {result=close(_socketFD)==0;_socketFD=-1;}_info=nil;
    return result && ![_scenario isEqualToString:@"wifi_cleanup_failure"];
}
- (NSString *)acceptedPeerIPv4 {
    /* Loopback proxy address, not the advertised phone's synthetic assigned WiFi address.
     * No loopback alias/interface mutation is needed on macOS. Wrong peer remains real C reject. */
    return [_scenario isEqualToString:@"wifi_tcp_failure"]?@"192.0.2.99":@"127.0.0.1";
}
@end
/* Render on the same serialized transport turn that pumps the real PCM sink. */
@interface OHCCIDPlaybackSink : OHCAppleSpeakerSink
@property(nonatomic,strong) AVAudioEngine *testEngine;
@property(nonatomic,copy) NSString *directory;
@property(nonatomic) unsigned copies;
@property(nonatomic) BOOL rendered;
@end
@implementation OHCCIDPlaybackSink
- (OHCAudioResult)offerGeneration:(uint64_t)generation ticket:(uint64_t)ticket lane:(int64_t)lane
    route:(OHCAudioRoute)route encoding:(OHCAudioEncoding)encoding rate:(unsigned)rate channels:(unsigned)channels
    bytes:(const uint8_t *)bytes length:(size_t)length {
    OHCAudioResult result=[super offerGeneration:generation ticket:ticket lane:lane route:route
        encoding:encoding rate:rate channels:channels bytes:bytes length:length];
    if(result==OHC_AUDIO_COPIED)self.copies++;
    return result;
}
- (BOOL)pump {
    if(![super pump])return NO;
    if(self.copies!=2 || self.rendered)return YES;
    AVAudioPCMBuffer *buffer=[[AVAudioPCMBuffer alloc] initWithPCMFormat:self.testEngine.manualRenderingFormat frameCapacity:1024];
    if([self.testEngine renderOffline:1024 toBuffer:buffer error:NULL]!=AVAudioEngineManualRenderingStatusSuccess ||
       buffer.frameLength!=1024)return NO;
    const float *left=buffer.floatChannelData[0];float steady=left[256];
    if(!(steady>.10f && left[500]>.8f*steady && left[524]>.35f*steady &&
         left[768]>.35f*steady && left[768]<.65f*steady))return NO;
    self.rendered=YES;
    return [@"PCM_RENDERED\n" writeToFile:[self.directory stringByAppendingPathComponent:@"pcm-rendered"]
        atomically:YES encoding:NSASCIIStringEncoding error:NULL];
}
@end
@implementation OHCCIDLease
- (void)arm:(uint64_t)g deadline:(int64_t)d result:(void (^)(BOOL))r { (void)g;(void)d;r(YES); }
- (void)takeover:(uint64_t)g result:(void (^)(BOOL))r { (void)g;r(YES); }
- (void)heartbeat:(uint64_t)g { (void)g; }
- (void)stopHeartbeat:(uint64_t)g { (void)g; }
- (void)requestRestore:(uint64_t)g result:(void (^)(BOOL))r {
    (void)g;self.restores++;
    if(self.holdRestore)self.pendingRestore=r;else r(YES);
}
- (void)delegateOnce:(uint64_t)g { (void)g;self.delegations++; }
- (void)workerCompletion:(fe35_scan_completion)c generation:(uint64_t)g executionExited:(BOOL)exited {
    self.completions++;self.cleanWorkerExited=g==1 && c.returned && c.cleanup_confirmed && exited;
}
@end
#define CID_CHECK(c,label) do { if(!(c)) { invalid=1;fprintf(trace,"CID_ASSERT_FAIL=%s line=%d\n",label,__LINE__);fflush(trace); } } while(0)
static int rejectSend(void *context,const uint8_t *bytes,size_t size) {
    (void)bytes;(void)size;(*(int *)context)++;return -1;
}
/* Test-only handoff of the synthetic phone's derived FE36 key to the external
 * protocol peer. The production owner key never crosses this boundary. */
static BOOL relaySyntheticPhoneKey(NSString *directory,NSData *key) {
    if(key.length!=16)return NO;
    int port=[[NSString stringWithContentsOfFile:[directory stringByAppendingPathComponent:@"test-key-port"]
        encoding:NSASCIIStringEncoding error:NULL] intValue];
    if(port<=0||port>65535)return NO;
    int fd=socket(AF_INET,SOCK_STREAM,0);if(fd<0)return NO;
    int one=1;struct timeval bound={3,0};
    struct sockaddr_in address={0};address.sin_family=AF_INET;address.sin_addr.s_addr=htonl(INADDR_LOOPBACK);
    address.sin_port=htons((uint16_t)port);
    BOOL ok=!setsockopt(fd,SOL_SOCKET,SO_NOSIGPIPE,&one,sizeof(one)) &&
        !setsockopt(fd,SOL_SOCKET,SO_SNDTIMEO,&bound,sizeof(bound)) &&
        !connect(fd,(struct sockaddr *)&address,sizeof(address));
    uint8_t message[24]={0};memcpy(message,"OHCKEY01",8);memcpy(message+8,key.bytes,16);
    size_t at=0;
    while(ok&&at<sizeof(message)) {ssize_t n=send(fd,message+at,sizeof(message)-at,0);if(n<=0)ok=NO;else at+=(size_t)n;}
    memset(message,0,sizeof(message));close(fd);return ok;
}
int openhc_fe36_cid_fixture(const char *run_dir,const char *scenario) {
    NSString *name=[NSString stringWithUTF8String:scenario],*directory=[NSString stringWithUTF8String:run_dir];
    BOOL wifiCase=[name hasPrefix:@"wifi_"];
    BOOL liveCase=[name hasPrefix:@"wifi_live_"];
    BOOL peerEOFCase=[name isEqualToString:@"wifi_live_dmsdp_touch_eof"];
    BOOL touchCase=[name isEqualToString:@"wifi_live_dmsdp_touch_stop"] || peerEOFCase;
    BOOL pcmCase=[name isEqualToString:@"wifi_live_dmsdp_pcm_stop"] || touchCase;
    BOOL videoCase=[name isEqualToString:@"wifi_live_dmsdp_video_stop"] || pcmCase;
    BOOL boundaryCase=[@[@"wifi_success",@"wifi_pending",@"wifi_duplicate",@"wifi_cleanup_failure"] containsObject:name];
    BOOL cryptoCase=wifiCase || [@[@"success",@"wrong_pin",@"forged_signature",@"cleanup_failure",@"pending_stop",@"late_cleanup_data"] containsObject:name];
    __block _Atomic int invalid=0;
    FILE *trace=fopen([[directory stringByAppendingPathComponent:@"scan-events"] fileSystemRepresentation],"w");
    if(!trace) return 91;
    OHCCIDLease *lease=[OHCCIDLease new];lease.privateRunDirectory=directory;lease.holdRestore=peerEOFCase;
    OHCBHostIdentity *host=[[OHCBHostIdentity alloc] initWithModelId:@"A1B2C3" subModelId:@"D4" brand:@"Synthetic" deviceName:@"Synthetic"];
    /* DMSDP setup and media cases cross several independent TCP connections.
     * Give both the same bounded budget for hosted Simulator scheduling stalls.
     * Expiry cases still exercise their original deadline. */
    BOOL extendedDmsdpCase=videoCase || [name isEqualToString:@"wifi_live_dmsdp_setup"];
    BOOL expiryCase=[@[@"deadline",@"wifi_expiry",@"wifi_live_expiry"] containsObject:name];
    int64_t lifetimeMillis=expiryCase?2000:(extendedDmsdpCase?20000:8000);
    OHCBScanReceiverConfig *config=[[OHCBScanReceiverConfig alloc] initWithHost:host bluetoothAddress:@"A0:B1:C2:D3:E4:F5" supportsUsb:NO lifetimeMillis:lifetimeMillis];
    fe35_bridge_input input={0};
    strcpy(input.device_id,"CD1C73F369C5FE0B80808D3D0335EAF7D99B2AB9FE15403DC621C166FBADCB6F");
    input.root_key_size=input.const_a_size=input.const_b_size=16;
    for(int i=0;i<16;i++) { input.const_a[i]=(uint8_t)(0x10+i);input.const_b[i]=(uint8_t)(0x20+i); }
    OHCScanOwnerRuntime *runtime=[[OHCScanOwnerRuntime alloc] initWithConfig:config bridgeInput:&input lease:lease];
    memset(&input,0,sizeof(input));
    OHCBAuthServiceIdentity *service=[[OHCBAuthServiceIdentity alloc] initWithPackageName:@"org.example.auth" serviceType:@"EXAMPLE"];
    OHCBFe36AuthConfig *auth=[[OHCBFe36AuthConfig alloc] initWithService:service selfAuthId:(videoCase?@"CD1C73F369C5FE0B80808D3D0335EAF7D99B2AB9FE15403DC621C166FBADCB6F":@"SYNTHETIC_CAR") envelopeVersion:@"X_0@00000000000000" deviceInfo:@{@"model":@"SYNTHETIC"}];
    OHCBInMemoryTrustStore *trust=[[OHCBInMemoryTrustStore alloc] initWithInitial:[[OHCBTrustStoreSnapshot alloc] initWithIdentities:@[] peers:@[]]];
    dispatch_semaphore_t done=dispatch_semaphore_create(0),phoneDone=dispatch_semaphore_create(0);
    NSLock *secretLock=[NSLock new];
    __block NSData *receivedKey=nil,*expectedKey=nil;
    __block int keys=0,handed=0,cleared=0;
    __block BOOL completed=NO;
    OHCScanOwnerKeySink recordKey=^(uint64_t ownerGeneration,int64_t generation,int64_t incarnation,const uint8_t key[16]) {
        CID_CHECK(ownerGeneration==1 && generation==1 && incarnation==1,"trusted_generation_incarnation");
        CID_CHECK(cleared>=1 && handed==1,"authority_cleared_before_key_callback");
        [secretLock lock];keys++;receivedKey=[NSData dataWithBytes:key length:16];[secretLock unlock];
        fprintf(trace,"TRUSTED_KEY_CALLBACK\n");fflush(trace);
    };
    UIWindow *videoWindow=nil;
    OHCAppleVideoSink *videoSink=nil;
    OHCProjectionSurface *touchSurface=nil;
    OHCCIDPlaybackSink *speakerSink=nil;
    if(videoCase) {
        CID_CHECK(NSThread.isMainThread,"video_fixture_main_thread");
        videoWindow=[[UIWindow alloc] initWithFrame:CGRectMake(0,0,64,64)];
        videoWindow.rootViewController=[UIViewController new];
        [videoWindow makeKeyAndVisible];
        AVSampleBufferDisplayLayer *layer;
        if(touchCase) {
            touchSurface=[[OHCProjectionSurface alloc] initWithFrame:CGRectMake(0,0,64,64)];
            [videoWindow.rootViewController.view addSubview:touchSurface];
            layer=(AVSampleBufferDisplayLayer *)touchSurface.layer;
        } else {
            layer=[AVSampleBufferDisplayLayer new];
            layer.frame=CGRectMake(0,0,64,64);
            [videoWindow.rootViewController.view.layer addSublayer:layer];
        }
        videoSink=[[OHCAppleVideoSink alloc] initWithLayer:layer maximumWidth:64 maximumHeight:64];
        CID_CHECK(videoSink!=nil,"actual_video_sink");
        CID_CHECK([OHCAppleVideoTestAnnexB() writeToFile:[directory stringByAppendingPathComponent:@"phone-video-annexb"] atomically:YES],"synthetic_phone_encoded_frame");
    }
    if(wifiCase) {
        OHCCIDNetwork *network=[OHCCIDNetwork new];network.directory=directory;network.scenario=name;
        if(liveCase) {
            if(videoCase) {
                OHCBHiSightConfig *profile=[[OHCBHiSightConfig alloc] initWithScreenWidth:64 screenHeight:64
                    videoWidth:64 videoHeight:64 fps:30 dpi:160 gop:nil bitrate:nil
                    touchInput:touchCase keyInput:NO mediaKeyInput:NO textInput:NO deviceType:4];
                CID_CHECK([runtime configureVideoAuthentication:auth trust:trust network:network
                    profile:profile sink:videoSink],"same_fe36_owner_video_configuration");
            } else CID_CHECK([runtime configureLiveAuthentication:auth trust:trust network:network],"explicit_live_configuration");
        } else CID_CHECK([runtime configureContinuingAuthentication:auth trust:trust network:network
            boundary:^BOOL(uint64_t ownerGeneration,int64_t generation,int64_t incarnation,int fd,const uint8_t key[16]) {
                struct sockaddr_in address={0};socklen_t size=sizeof(address);
                CID_CHECK(!getpeername(fd,(struct sockaddr *)&address,&size) && address.sin_family==AF_INET,
                    "actual_owned_tcp_accept");
                CID_CHECK(!completed,"tcp_boundary_before_worker_completion");
                recordKey(ownerGeneration,generation,incarnation,key);
                /* Actual private adapter replay/revoke contract, on the serial executor.
                 * This probe has synthetic bytes and does not grant another auth/lease. */
                OHCNearbyWifiTransport *probe=[[OHCNearbyWifiTransport alloc] initWithNetwork:network
                    accept:^BOOL(OHCNearbyWifiTransport *p,int f,int64_t n) {(void)p;(void)f;(void)n;return NO;}];
                CID_CHECK([probe handoffGeneration:1 deadline:100],"continuation_probe_captured_deadline");
                CID_CHECK(![probe handoffGeneration:2 deadline:200],"continuation_handoff_replay_rejected");
                CID_CHECK([probe storeKey:key] && ![probe storeKey:key],"continuation_key_transfer_one_shot");
                __block int calls=0;
                OHCWifiBoundary once=^BOOL(uint64_t o,int64_t g,int64_t c,int f,const uint8_t k[16]) {
                    (void)o;(void)g;(void)c;(void)f;(void)k;calls++;return YES;
                };
                CID_CHECK([probe deliverTo:once owner:1 descriptor:fd] &&
                    ![probe deliverTo:once owner:1 descriptor:fd] && calls==1,"continuation_key_delivery_one_shot");
                [probe revoke];
                CID_CHECK(![probe storeKey:key] && ![probe deliverTo:once owner:1 descriptor:fd],
                    "continuation_cancel_denies_late_transfer_and_callback");
                fprintf(trace,"OWNED_TCP_CONTROL_BOUNDARY\n");fflush(trace);return YES;
            }],"explicit_continuing_configuration");
    } else CID_CHECK([runtime configureAuthentication:auth trust:trust keySink:recordKey],"explicit_trusted_configuration");
    if(pcmCase) {
        AVAudioEngine *engine=[AVAudioEngine new];
        AVAudioFormat *format=[[AVAudioFormat alloc] initStandardFormatWithSampleRate:48000 channels:2];
        CID_CHECK([engine enableManualRenderingMode:AVAudioEngineManualRenderingModeOffline format:format
            maximumFrameCount:1024 error:NULL],"same_fe36_offline_audio_engine");
        speakerSink=[[OHCCIDPlaybackSink alloc] initWithGeneration:1 engine:engine];
        speakerSink.testEngine=engine;speakerSink.directory=directory;
        CID_CHECK([runtime configureSpeakerPlayback:speakerSink],"same_fe36_speaker_configuration");
    }
    __block NSString *originalPIN=nil;
    runtime.events=^(NSArray<OHCBScanReceiverEvent *> *events) {
        for(OHCBScanReceiverEvent *event in events) {
            fprintf(trace,"EVENT=%s\n",event.kind.UTF8String);
            if([event.kind isEqualToString:@"PAIRING_READY"]) originalPIN=[event.pinCode copy];
            if([event.kind isEqualToString:@"CLEAR_PAIRING"]) cleared++;
            if([event.kind isEqualToString:@"AUTH_HANDOFF"]) {
                handed++;CID_CHECK([event.pinCode isEqualToString:originalPIN],"original_pin_handoff");
                if([name isEqualToString:@"success"]) {
                    /* Exact adapter SEND failure, injected callback only. The
                     * separate reset case executes actual C socket failure. */
                    OHCFe36AuthTransport *probe=[[OHCFe36AuthTransport alloc] initWithConfig:auth trust:trust
                        commit:^BOOL(OHCFe36AuthTransport *a,int64_t c,int64_t n) { (void)a;(void)c;(void)n;return NO; }];
                    CID_CHECK([probe handoff:event now:10 deadline:20000],"send_failure_probe_handoff");
                    fe36_auth_transport binding=[probe binding];int sends=0;
                    CID_CHECK(binding.step(binding.context,FE36_IO_CONNECTED,1,NULL,0,11,rejectSend,&sends)==0,"probe_connected");
                    NSData *hello=[@"{\"oper_type\":1,\"data\":\"{\\\"deviceId\\\":\\\"SYNTHETIC_PHONE\\\",\\\"has_pin\\\":true,\\\"usb_connection\\\":false}\",\"version\":\"SYNTHETIC_PHONE_VERSION\"}" dataUsingEncoding:NSUTF8StringEncoding];
                    CID_CHECK(binding.step(binding.context,FE36_IO_DATA,1,hello.bytes,hello.length,12,rejectSend,&sends)<0&&sends==1,"send_failure_cancels_adapter");
                    CID_CHECK(![probe deliver:1 now:13 sink:^(int64_t g,int64_t c,const uint8_t k[16]) { (void)g;(void)c;(void)k;CID_CHECK(NO,"failed_send_no_key_sink"); }],"failed_send_no_key");
                    CID_CHECK(![probe handoff:event now:13 deadline:20000],"adapter_handoff_one_shot");
                    fprintf(trace,"FE36_ADAPTER_INJECTED_SEND_FAILURE_OK\n");
                }
                if(cryptoCase) dispatch_async(dispatch_get_global_queue(QOS_CLASS_USER_INITIATED,0),^{ @autoreleasepool {
                    int fd=-1;
                    @try {
                        int port=[[NSString stringWithContentsOfFile:[directory stringByAppendingPathComponent:@"phone-port"] encoding:NSASCIIStringEncoding error:NULL] intValue];
                        CID_CHECK(port>0&&port<=65535,"test_proxy_port");
                        fd=socket(AF_INET,SOCK_STREAM,0);struct sockaddr_in address={0};
                        address.sin_family=AF_INET;address.sin_addr.s_addr=htonl(INADDR_LOOPBACK);address.sin_port=htons((uint16_t)port);
                        struct timeval bound={6,0};int one=1;
                        CID_CHECK(fd>=0&&!setsockopt(fd,SOL_SOCKET,SO_RCVTIMEO,&bound,sizeof(bound))&&
                            !setsockopt(fd,SOL_SOCKET,SO_SNDTIMEO,&bound,sizeof(bound))&&
                            !setsockopt(fd,SOL_SOCKET,SO_NOSIGPIPE,&one,sizeof(one))&&
                            !connect(fd,(struct sockaddr *)&address,sizeof(address)),"test_proxy_connect");
                        int mode=[name isEqualToString:@"wrong_pin"]?1:([name isEqualToString:@"forged_signature"]?2:0);
                        NSData *expected=videoCase?openhc_fe36_transport_phone_with_identity(event,fd,mode,auth.selfAuthId):
                            openhc_fe36_transport_phone(event,fd,mode);
                        [secretLock lock];expectedKey=expected;[secretLock unlock];
                        if(([name isEqualToString:@"wifi_live_dmsdp_setup"] || videoCase) && expected.length==16)
                            CID_CHECK(relaySyntheticPhoneKey(directory,expected),"synthetic_phone_key_receipt");
                    } @catch(NSException *e) {
                        BOOL known=[e.name isEqualToString:@"AuthFixture"];
                        fprintf(trace,"CID_PHONE_EXCEPTION name=%s reason=%s\n",
                            known?"AuthFixture":"redacted-external",
                            known?"static-assertion":"redacted-external");fflush(trace);
                        CID_CHECK(NO,"phone_real_crypto_exchange");
                    }
                    @finally { if(fd>=0) close(fd);dispatch_semaphore_signal(phoneDone); }
                }});
            }
        } fflush(trace);
    };
    runtime.finished=^(fe35_scan_completion c,BOOL delegated) {
        BOOL success=[name isEqualToString:@"success"] || peerEOFCase ||
            [@[@"wifi_success",@"wifi_pending",@"wifi_duplicate",@"wifi_live_disconnect",@"wifi_live_remote_close"] containsObject:name];
        /* The known auth-CID close fails the protocol exchange; cleanup certainty
         * comes from the transport's separate final resource predicate. */
        BOOL uncertain=[@[@"send_failure",@"cleanup_failure",@"pending_stop",@"late_cleanup_data",
            @"auth_cid_close_failure",@"auth_listener_barrier_failure",
            @"control_cid_close_failure",@"final_cleanup_barrier_failure",@"wrong_peer",
            @"wrong_cid",@"control_cid_reuse",@"extra_connection",@"wrong_listener",@"wrong_data_cid",@"reopened_cid",
            @"wifi_cleanup_failure"] containsObject:name];
        CID_CHECK(c.returned && c.status==(success?0:1),"typed_protocol_completion");
        CID_CHECK(c.cleanup_confirmed==!uncertain,"independent_cleanup_certainty");
        CID_CHECK(delegated==uncertain,"uncertainty_delegates");
        CID_CHECK(handed==1 && cleared>=1,"one_handoff_pairing_revoked");
        fprintf(trace,"CID_COMPLETION=%d,%d,%d,%d\n",c.returned,c.cleanup_confirmed,c.status,delegated);fflush(trace);
        completed=YES;dispatch_semaphore_signal(done);
    };
    int fds[2];if(socketpair(AF_UNIX,SOCK_STREAM,0,fds)) {fclose(trace);return 91;}
    OHCScanOwnerForeground *foreground=[[OHCScanOwnerForeground alloc] initWithConnectedDescriptor:fds[1]];
    ohc_owner_peer peer={0};peer.connection=1;peer.endpoint_device=1;peer.endpoint_inode=1;peer.policy_epoch=0x54455354;
    peer.kernel_verified=peer.endpoint_verified=true;peer.token[1]=peer.token[2]=501;peer.token[5]=123;peer.token[7]=10;
    [runtime acceptTestDescriptor:fds[0] evidence:peer];
    int64_t touchDeadline=0;
    CID_CHECK(![runtime submitTouchGeneration:1 deadline:1 action:0 x:.25 y:.5 completion:nil],"touch_before_start_denied");
    __block BOOL touchReady=NO;
    if(touchCase)foreground.publication=^(NSString *kind,uint64_t generation,NSString *qr,NSString *pin) {
        (void)generation;(void)qr;(void)pin;
        if([kind isEqualToString:@"TOUCH_READY"])touchReady=YES;
        if([@[@"CONTROL_CONNECTED",@"FE36_AUTHENTICATED",@"NETWORK_CONNECTED",@"FIRST_FRAME_ENQUEUED",@"TOUCH_READY"] containsObject:kind]) {
            fprintf(trace,"CID_TOUCH_PUBLICATION=%s\n",kind.UTF8String);fflush(trace);
        }
    };
    [foreground start];
    NSDate *limit=[NSDate dateWithTimeIntervalSinceNow:extendedDmsdpCase?25:15];
    BOOL frameObserved=NO,touchEvidence=NO;unsigned touchCount=0;
    __block unsigned touchSubmissions=0,touchDrained=0;
    __block BOOL touchActive=NO;
    OHCCIDTouchPoint *finger=[OHCCIDTouchPoint new];
    NSSet *gesture=(NSSet *)[NSSet setWithObject:finger];
    NSString *stop=[directory stringByAppendingPathComponent:@"stop"];BOOL stopped=NO;
    while(dispatch_semaphore_wait(done,DISPATCH_TIME_NOW) && limit.timeIntervalSinceNow>0) {
        if(videoCase && !frameObserved && videoSink.enqueuedFrames && (!touchCase || touchReady)) {
            CID_CHECK(videoSink.decodedFrames==1 && videoSink.enqueuedFrames==1 &&
                videoSink.lastWidth==32 && videoSink.lastHeight==32 && !videoSink.failed,"same_fe36_actual_decode_enqueue");
            frameObserved=YES;
            if(touchCase) {
                touchDeadline=runtime.testPublicationDeadline;touchActive=YES;
                const int64_t originalTouchDeadline=touchDeadline;
                CID_CHECK([touchSurface bindInputWithRect:^CGRect{return CGRectMake(0,0,64,64);}
                    ready:^BOOL{return touchActive;}
                    submit:^(int32_t action,double x,double y,void (^complete)(BOOL)) {
                        touchSubmissions++;
                        [foreground submitTouchForGeneration:1 deadline:originalTouchDeadline
                            action:action x:x y:y completion:^(BOOL drained) {
                                if(drained)touchDrained++;
                                CID_CHECK(drained,"same_fe36_touch_transport_drain");
                                complete(drained);
                            }];
                    } revoke:^{touchActive=NO;}],"same_fe36_bind_actual_projection_input");
            }
            CID_CHECK([@"FRAME_ENQUEUED\n" writeToFile:[directory stringByAppendingPathComponent:@"video-enqueued"]
                atomically:YES encoding:NSASCIIStringEncoding error:NULL],"video_evidence_write");
        }
        if(touchCase && touchCount<3 && !access([[directory stringByAppendingPathComponent:
            [NSString stringWithFormat:@"touch-request-%u",touchCount]] fileSystemRepresentation],F_OK)) {
            touchDeadline=runtime.testPublicationDeadline;
            CID_CHECK(touchDeadline>0 &&
                ![runtime submitTouchGeneration:2 deadline:touchDeadline action:0 x:.25 y:.5 completion:nil] &&
                ![runtime submitTouchGeneration:1 deadline:touchDeadline+1 action:0 x:.25 y:.5 completion:nil] &&
                ![runtime submitTouchGeneration:1 deadline:touchDeadline action:3 x:.25 y:.5 completion:nil] &&
                ![runtime submitTouchGeneration:1 deadline:touchDeadline action:0 x:-.25 y:.5 completion:nil],
                "touch_original_owner_fences");
            finger.point=CGPointMake(16*(touchCount+1),32);
            fprintf(trace,"CID_TOUCH_REQUEST=%u enabled=%d admitted=%d submissions=%u drained=%u\n",
                touchCount,touchSurface.userInteractionEnabled,[touchSurface pointInside:finger.point withEvent:nil],
                touchSubmissions,touchDrained);fflush(trace);
            if(touchCount==0)[touchSurface touchesBegan:gesture withEvent:nil];
            else if(touchCount==1)[touchSurface touchesMoved:gesture withEvent:nil];
            else [touchSurface touchesEnded:gesture withEvent:nil];
            touchCount++;
        }
        if(touchCase && touchDrained==3 && !touchEvidence) {
            touchEvidence=YES;
            CID_CHECK([@"TOUCH_DRAINED\n" writeToFile:[directory stringByAppendingPathComponent:@"touch-drained"]
                atomically:YES encoding:NSASCIIStringEncoding error:NULL],"same_fe36_actual_touch_drain_evidence");
        }
        if(!stopped && !access(stop.fileSystemRepresentation,F_OK)) {
            [touchSurface revokeInput];
            if([name isEqualToString:@"background"] || [name isEqualToString:@"wifi_live_background"]) [foreground background];
            else if([name isEqualToString:@"wifi_live_owner_eof"]) shutdown(fds[1],SHUT_RDWR);
            else [foreground stop];
            stopped=YES;
        }
        [[NSRunLoop currentRunLoop] runUntilDate:[NSDate dateWithTimeIntervalSinceNow:.005]];
    }
    if(!completed) _exit(95);
    if(peerEOFCase)[touchSurface revokeInput];
    if(videoCase) {
        CID_CHECK(frameObserved && stopped==!peerEOFCase && videoSink.closed,"same_fe36_video_terminal_closes_sink");
        if(!peerEOFCase)fprintf(trace,"FE36_SAME_SESSION_VIDEO_DECODE_ENQUEUE_STOP_OK=%d\n",invalid?0:1);
        if(pcmCase) {
            CID_CHECK(speakerSink.rendered && speakerSink.copies==2 && speakerSink.closed,"same_fe36_pcm_render_stop");
            if(!peerEOFCase)fprintf(trace,"FE36_SAME_SESSION_PCM_RENDER_STOP_OK=%d\n",invalid?0:1);
        }
        if(touchCase) {
            CID_CHECK(touchCount==3 && touchSubmissions==3 && touchDrained==3 && !touchSurface.userInteractionEnabled &&
                ![runtime submitTouchGeneration:1 deadline:touchDeadline action:0 x:.25 y:.5 completion:nil],
                "touch_stop_denies_late_submission");
            if(!peerEOFCase)fprintf(trace,"FE36_SAME_SESSION_TOUCH_WIRE_STOP_OK=%d\n",invalid?0:1);
        }
        videoWindow.hidden=YES;
    }
    if(peerEOFCase) {
        CID_CHECK(access(stop.fileSystemRepresentation,F_OK)!=0,"peer_eof_without_foreground_stop");
        CID_CHECK(runtime.testAwaitingRecovery && lease.completions==1 && lease.cleanWorkerExited &&
            lease.restores==1 && lease.delegations==0 && lease.pendingRestore!=nil,
            "peer_eof_cleanup_before_held_synthetic_restore");
        CID_CHECK(!runtime.testRecoveryVerified,"worker_return_alone_keeps_recovery_fence");
        fprintf(trace,"FE36_SAME_SESSION_MEDIA_EOF_CLEANUP_OK=%d\n",invalid?0:1);
        void (^restore)(BOOL)=[lease.pendingRestore copy];lease.pendingRestore=nil;
        if(restore)restore(YES);
        CID_CHECK(runtime.testRecoveryVerified,"synthetic_restore_result_releases_owner");
        fprintf(trace,"FE36_SAME_SESSION_SYNTHETIC_RESTORE_FENCE_OK=%d\n",invalid?0:1);
    }
    if(cryptoCase) CID_CHECK(!dispatch_semaphore_wait(phoneDone,dispatch_time(DISPATCH_TIME_NOW,8*NSEC_PER_SEC)),"phone_completed");
    CID_CHECK(runtime.testHandoffCount==1,"final_executor_barrier");
    [secretLock lock];
    BOOL success=[name isEqualToString:@"success"] || boundaryCase;
    CID_CHECK(keys==(success?1:0),"key_once_only_on_verified_current_success");
    if(success) CID_CHECK(expectedKey.length==16 && [expectedKey isEqual:receivedKey],"actual_transport_same_pin_key_matches_phone");
    else CID_CHECK(receivedKey==nil,"cancelled_no_key");
    if(liveCase) CID_CHECK(expectedKey.length==16 && keys==0,"live_auth_key_private_no_detached_callback");
    receivedKey=nil;expectedKey=nil;[secretLock unlock];
    if(success || liveCase) CID_CHECK(trust.snapshot.peers.count==1 && trust.snapshot.identities.count==1,"verified_pairing_trust_commit");
    if([@[@"wrong_pin",@"forged_signature"] containsObject:name])
        CID_CHECK(trust.snapshot.peers.count==0 && trust.snapshot.identities.count==0,"rejected_peer_not_trusted");
    runtime.events=nil;runtime.finished=nil;foreground.publication=nil;[foreground stop];
    fprintf(trace,"FE36_CID_BOUNDARY=real-owner-C-transport-ObjC-Native-auth;synthetic-daemon-phone-config-admission-lease\n");
    fclose(trace);return invalid?96:0;
}
