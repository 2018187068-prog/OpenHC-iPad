/* Linked ONLY into Simulator fixture, never the candidate/deployment package.
 * Real runtime/config/video/process-lease assembly; inert issuer and lease ACK.
 * TAKEOVER is refused, so no radio/service/daemon/native worker can begin. */
#import "../theos/scan-owner/ScanOwnerConfiguration.h"
#import "../theos/scan-owner/OHCForegroundVideoPipe.h"
#include "../theos/scan-owner/ScanOwnerConfigurationGate.h"
#include "../theos/scan-owner/ScanPrivateDescriptors.h"
#include <errno.h>
#include <fcntl.h>
#include <sys/socket.h>
#include <unistd.h>
#include <string.h>
#include <stdio.h>
struct ohc_native_authority {ohc_native_binding binding;int control,media,lease;};
static struct ohc_native_authority fixture;
static OHCScanOwnerConfiguration *snapshot;
static unsigned checks,providerCalls,roleChecks,failRoleAt;static BOOL rejectRole;
#define VERIFY(x) do {if(!(x)) {fprintf(stderr,"OWNER_ASSEMBLY_ASSERT_FAIL line=%u check=%u",__LINE__,checks);fputc(10,stderr);return NO;}checks++;} while(0)
ohc_native_authority *ohc_native_authority_acquire(void) {return NULL;}
bool ohc_native_authority_binding(ohc_native_authority *a,ohc_native_binding *b) {
    if(a!=&fixture || !b)return false;*b=a->binding;return true;
}
bool ohc_native_authority_owner_validate(ohc_native_authority *a,const ohc_native_binding *b,
        int c,int m,int l,int64_t now,ohc_owner_peer *p) {
    roleChecks++;
    if(rejectRole || (failRoleAt && roleChecks>=failRoleAt) || a!=&fixture || !p || !ohc_native_bindings_equal(b,&a->binding) ||
       c!=a->control || m!=a->media || l!=a->lease || now>=b->launch.deadline)return false;
    *p=(ohc_owner_peer){.connection=b->launch.connection,.policy_epoch=b->launch.policy_epoch,
        .kernel_verified=true,.endpoint_verified=true};memcpy(p->token,b->launch.caller_token,32);return true;
}
OHCScanOwnerConfiguration *ohc_owner_configuration_acquire(ohc_native_authority *a,const ohc_native_binding *b) {
    (void)b;providerCalls++;return a==&fixture?snapshot:nil;
}
bool ohc_native_authority_sample(ohc_native_authority *a,uint64_t q,ohc_native_sample *s) {(void)a;(void)q;(void)s;return false;}
bool ohc_native_fixed_apply(ohc_native_authority *a,ohc_native_effect e) {(void)a;(void)e;return false;}
ohc_native_child ohc_native_fixed_original_state(ohc_native_authority *a) {(void)a;return OHC_N_CHILD_UNKNOWN;}
@interface OHCAssemblyNetwork : NSObject <OHCNearbyNetwork>
@property(nonatomic) unsigned calls;
@end
@implementation OHCAssemblyNetwork
- (OHCBWifiNetworkConfig *)poll {self.calls++;return nil;}
- (int)openListener {self.calls++;return -1;}
- (NSString *)acceptedPeerIPv4 {self.calls++;return @"";}
- (BOOL)close {self.calls++;return YES;}
@end
static BOOL closed(int fd) {return fcntl(fd,F_GETFD)<0 && errno==EBADF;}
/* Called only after failure. Capture fixed role facts without numbers or bytes.
 * Peer EOF can distinguish a closed original endpoint from a now-reused slot.
 * The control queue is bounded to 8192 bytes; consume at most that much here. */
static const char *peerState(int fd) {
    char bytes[1024];
    for(unsigned i=0;i<=8;i++) {
        ssize_t n=recv(fd,bytes,i==8?1:sizeof(bytes),MSG_DONTWAIT | (i==8?MSG_PEEK:0));
        if(n==0)return "eof";
        if(n<0)return (errno==EAGAIN || errno==EWOULDBLOCK)?"pending":"unknown";
    }
    return "buffered";
}
static BOOL drainUntil(BOOL (^condition)(void)) {
    int64_t deadline=ohc_lease_now()+2500;
    do {
        if(condition())return YES;
        [[NSRunLoop currentRunLoop] runUntilDate:[NSDate dateWithTimeIntervalSinceNow:0.002]];
    } while(ohc_lease_now()<deadline);
    return condition();
}
static BOOL checkPipeLastRelease(BOOL onPump) {
    int pair[2];VERIFY(!socketpair(AF_UNIX,SOCK_STREAM,0,pair));int owned=pair[0];
    ohc_video_binding binding={0};memset(binding.instance,1,16);memset(binding.peer,2,32);memset(binding.profile,3,32);
    binding.generation=77;binding.deadline=ohc_lease_now()+10000;
    NSObject *lock=[NSObject new];
    __block unsigned revoked=0,terminals=0;__block BOOL releasedLive=NO,sameGeneration=YES;
    __block OHCForegroundVideoPipe *pipe=nil;
    pipe=[[OHCForegroundVideoPipe alloc] initWithDescriptor:owned binding:binding writer:YES sink:nil
        authorize:^BOOL(uint64_t generation,int64_t deadline) {
            if(onPump) {
                @synchronized(lock) {releasedLive=revoked==0 && terminals==0;}
                pipe=nil; /* handler holds the last live receiver until return on pump queue */
            }
            return generation==binding.generation && deadline==binding.deadline;
        } revoke:^(uint64_t generation) {
            @synchronized(lock) {revoked++;sameGeneration&=generation==binding.generation;}
        } ownerQueue:dispatch_queue_create("org.openhc.pipe-final-release.results",DISPATCH_QUEUE_SERIAL)
        result:^(uint64_t generation,uint64_t units,uint64_t decoded,uint64_t enqueued,BOOL terminal) {
            (void)units;(void)decoded;(void)enqueued;
            @synchronized(lock) {if(terminal)terminals++;sameGeneration&=generation==binding.generation;}
        }];
    VERIFY(pipe!=nil);__weak OHCForegroundVideoPipe *weakPipe=pipe;
    VERIFY([pipe bindOwnerGeneration:binding.generation deadline:binding.deadline
        profileCommitment:[NSData dataWithBytes:binding.profile length:32]]);
    if(onPump) {char partial='O';VERIFY(send(pair[1],&partial,1,0)==1);}
    else {
        @synchronized(lock) {releasedLive=revoked==0 && terminals==0;}
        pipe=nil; /* direct final release, without close */
    }
    VERIFY(drainUntil(^BOOL{
        @synchronized(lock) {return weakPipe==nil && closed(owned) && releasedLive &&
            revoked==1 && terminals==1 && sameGeneration;}
    }));
    int anchor=open("/dev/null",O_RDONLY);VERIFY(anchor>=0);
    int reused=anchor==owned?anchor:fcntl(anchor,F_DUPFD,owned);VERIFY(reused==owned);
    [[NSRunLoop currentRunLoop] runUntilDate:[NSDate dateWithTimeIntervalSinceNow:0.03]];
    VERIFY(fcntl(reused,F_GETFD)>=0);
    @synchronized(lock) {VERIFY(revoked==1 && terminals==1 && sameGeneration);}
    if(reused!=anchor)close(reused);close(anchor);close(pair[1]);return YES;
}
BOOL OHCCheckOwnerAssembly(void) {
    checks=providerCalls=0;
    OHCBHostIdentity *host=[[OHCBHostIdentity alloc] initWithModelId:@"A1B2C3" subModelId:@"D4" brand:@"Synthetic" deviceName:@"Synthetic"];
    OHCBScanReceiverConfig *receiver=[[OHCBScanReceiverConfig alloc] initWithHost:host
        bluetoothAddress:@"A0:B1:C2:D3:E4:F5" supportsUsb:NO lifetimeMillis:240000];
    OHCBAuthServiceIdentity *service=[[OHCBAuthServiceIdentity alloc] initWithPackageName:@"org.example.auth" serviceType:@"EXAMPLE"];
    OHCBFe36AuthConfig *auth=[[OHCBFe36AuthConfig alloc] initWithService:service selfAuthId:@"SYNTHETIC_CAR"
        envelopeVersion:@"X_0@00000000000000" deviceInfo:@{}];
    OHCBInMemoryTrustStore *trust=[[OHCBInMemoryTrustStore alloc] initWithInitial:[[OHCBTrustStoreSnapshot alloc] initWithIdentities:@[] peers:@[]]];
    OHCBHiSightConfig *profile=[[OHCBHiSightConfig alloc] initWithScreenWidth:32 screenHeight:32 videoWidth:32 videoHeight:32
        fps:30 dpi:160 gop:nil bitrate:nil touchInput:NO keyInput:NO mediaKeyInput:NO textInput:NO deviceType:4];
    for(unsigned mode=0;mode<15;mode++) {@autoreleasepool {
        fixture=(struct ohc_native_authority){0};rejectRole=NO;roleChecks=failRoleAt=0;
        ohc_native_binding *b=&fixture.binding;
        memset(b->launch.instance,1,16);memset(b->launch.caller_token,2,32);memset(b->launch.guard_token,3,32);
        b->launch.generation=41;b->launch.connection=11;b->launch.policy_epoch=13;b->launch.deadline=ohc_lease_now()+10000;
        memcpy(b->video.instance,b->launch.instance,16);memset(b->video.peer,4,32);memset(b->video.profile,5,32);
        b->video.generation=41;b->video.deadline=b->launch.deadline;
        int control[2],media[2],lease[2];
        VERIFY(!socketpair(AF_UNIX,SOCK_STREAM,0,control));VERIFY(!socketpair(AF_UNIX,SOCK_STREAM,0,media));
        VERIFY(!socketpair(AF_UNIX,SOCK_STREAM,0,lease));
        fixture.control=control[0];fixture.media=media[0];fixture.lease=lease[0];
        fe35_bridge_input input={0};strcpy(input.device_id,"SYNTHETIC_CAR");
        input.root_key_size=input.const_a_size=input.const_b_size=16;
        OHCAssemblyNetwork *network=[OHCAssemblyNetwork new];
        ohc_native_binding configBinding=*b;
        if(mode==2)configBinding.launch.generation++;
        if(mode==3)configBinding.video.profile[31]++;
        if(mode==4)strcpy(input.device_id,"OTHER_CAR");
        if(mode==5)input.root_key_size=0;
        if(mode==6)memset(input.device_id,1,sizeof(input.device_id));
        if(mode==7)rejectRole=YES;
        if(mode==12)failRoleAt=4; /* revoke after pipe/adapter allocation, before ARM */
        id absent=nil;
        snapshot=[[OHCScanOwnerConfiguration alloc] initWithBinding:configBinding receiver:receiver input:input
            authentication:auth trust:mode==8?absent:trust network:mode==9?absent:network
            profile:mode==10?absent:profile runDirectory:@"/inert-never-opened"];
        if(mode==1)snapshot=nil;
        if(mode==11) {b->launch.deadline=ohc_lease_now();b->video.deadline=b->launch.deadline;}
        BOOL good=mode==0 || mode>=13;
        VERIFY(ohc_owner_configuration_preflight(&fixture,b,ohc_lease_now())==(good || mode==7 || mode==12));
        __weak OHCScanOwnerRuntime *releasedRuntime=nil;
        @autoreleasepool {
        OHCScanOwnerRuntime *runtime=ohc_owner_assemble(&fixture,control[0],media[0],lease[0]);
        releasedRuntime=runtime;
        VERIFY((runtime!=nil)==good);
        if(good) {
            ohc_lease_frame request;
            VERIFY(ohc_lease_read(lease[1],&request,1000));
            VERIFY(request.op==OHC_L_ARM && request.generation==41 && request.deadline==b->launch.deadline);
            if(mode==13) {
                [runtime stopOriginal];VERIFY(drainUntil(^BOOL{return [runtime originalCanExit];}));
                int fd=media[1];
                VERIFY(drainUntil(^BOOL{char byte;return recv(fd,&byte,1,MSG_DONTWAIT)==0;}));
            }
            request.op=OHC_L_OK;VERIFY(ohc_lease_write(lease[1],&request,1000));
            if(mode!=13) {
            VERIFY(ohc_lease_read(lease[1],&request,1000));
            if(request.op==OHC_L_BEAT) {
                request.op=OHC_L_OK;VERIFY(ohc_lease_write(lease[1],&request,1000));
                VERIFY(ohc_lease_read(lease[1],&request,1000));
            }
            VERIFY(request.op==OHC_L_TAKEOVER && request.generation==41 && request.deadline==b->launch.deadline);
            if(mode==14) {
                [runtime stopOriginal];VERIFY(drainUntil(^BOOL{return [runtime originalCanExit];}));
                int fd=media[1];
                VERIFY(drainUntil(^BOOL{char byte;return recv(fd,&byte,1,MSG_DONTWAIT)==0;}));
            }
            request.op=mode==14?OHC_L_OK:OHC_L_DENIED;VERIFY(ohc_lease_write(lease[1],&request,1000));
            }
            VERIFY(drainUntil(^BOOL{return [runtime originalCanExit];}));
            runtime=nil;
        }
        }
        int c=control[0],m=media[0],l=lease[0];
        BOOL released=drainUntil(^BOOL{return closed(c) && closed(m) && closed(l);});
        if(!released)fprintf(stderr,
            "OWNER_ASSEMBLY_RELEASE mode=%u runtime_alive=%d control_closed=%d media_closed=%d lease_closed=%d "
            "control_peer=%s media_peer=%s lease_peer=%s\n",mode,releasedRuntime!=nil,closed(c),closed(m),closed(l),
            peerState(control[1]),peerState(media[1]),peerState(lease[1]));
        VERIFY(released);
        int reused[3];
        for(unsigned i=0;i<3;i++) {reused[i]=open("/dev/null",O_RDONLY);VERIFY(reused[i]>=0);}
        VERIFY(reused[0]==m || reused[1]==m || reused[2]==m);
        [[NSRunLoop currentRunLoop] runUntilDate:[NSDate dateWithTimeIntervalSinceNow:0.03]];
        for(unsigned i=0;i<3;i++) {VERIFY(fcntl(reused[i],F_GETFD)>=0);close(reused[i]);}
        if(!good) {char byte=0;VERIFY(recv(lease[1],&byte,1,MSG_DONTWAIT)==0);}
        VERIFY(network.calls==0); /* no provider/native/network effects before takeover */
        close(control[1]);close(media[1]);close(lease[1]);snapshot=nil;
    }}
    VERIFY(checkPipeLastRelease(NO));VERIFY(checkPipeLastRelease(YES));
    printf("OWNER_ORIGINAL_ASSEMBLY_SIMULATOR_CHECKS=%u;INERT_ISSUER_AND_TAKEOVER_ONLY",checks);puts("");return YES;
}
