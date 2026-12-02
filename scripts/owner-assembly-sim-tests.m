/* Linked ONLY into Simulator fixture, never the candidate/deployment package.
 * Real runtime/config/video/process-lease assembly; inert issuer and lease ACK.
 * TAKEOVER is refused, so no radio/service/daemon/native worker can begin. */
#import "../theos/scan-owner/ScanOwnerConfiguration.h"
#import "../theos/scan-owner/OHCForegroundVideoPipe.h"
#include "../theos/scan-owner/ScanOwnerConfigurationGate.h"
#include "../theos/scan-owner/ScanPrivateDescriptors.h"
#include <errno.h>
#include <fcntl.h>
#include <sys/event.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <unistd.h>
#include <string.h>
#include <stdio.h>
struct ohc_native_authority {ohc_native_binding binding;int control,media,lease;};
static struct ohc_native_authority fixture;
static OHCScanOwnerConfiguration *snapshot;
static unsigned checks,providerCalls,roleChecks,failRoleAt;static BOOL rejectRole,changeBindingOnAcquire;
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
    (void)b;providerCalls++;
    if(a!=&fixture)return nil;
    if(changeBindingOnAcquire)a->binding.video.profile[31]^=1;
    return snapshot;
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
static NSMutableData *syntheticBridgeRecord(const fe35_bridge_input *input) {
    if(!input)return nil;
    NSMutableData *record=[NSMutableData data];uint8_t header[]={1,(uint8_t)strlen(input->device_id)};
    [record appendBytes:header length:sizeof(header)];[record appendBytes:input->device_id length:header[1]];
    const uint8_t *parts[]={input->root_key,input->const_a,input->const_b};
    size_t sizes[]={input->root_key_size,input->const_a_size,input->const_b_size};
    for(unsigned i=0;i<3;i++) {
        if(!sizes[i] || sizes[i]>64)return nil;
        uint8_t size=(uint8_t)sizes[i];[record appendBytes:&size length:1];[record appendBytes:parts[i] length:size];
    }
    return record.length<=FE35_BRIDGE_INPUT_MAX?record:nil;
}
/* Deterministically exercise the conversion-failure branch without relying on
 * Foundation's treatment of malformed Unicode. The input string is absolute. */
@interface OHCUnrepresentableDirectory : NSString
@end
@implementation OHCUnrepresentableDirectory
- (NSUInteger)length {return 6;}
- (unichar)characterAtIndex:(NSUInteger)index {return [@"/inert" characterAtIndex:index];}
- (id)copyWithZone:(NSZone *)zone {(void)zone;return self;}
- (const char *)fileSystemRepresentation {return NULL;}
@end
/* Observe the original fd registration, not the object currently occupying
 * its number. A Darwin kqueue removes fd knotes on close. A change without
 * EV_ADD can never register a replacement that reused the slot. Keep the
 * registration disabled: EOF, shutdown and incoming data are NOT closure. */
static int track(int queue,int fd,unsigned short flags) {
    struct kevent change;
    EV_SET(&change,(uintptr_t)fd,EVFILT_READ,flags,0,0,NULL);
    return kevent(queue,&change,1,NULL,0,NULL)==0?0:errno;
}
static BOOL originalClosed(int queue,int fd) {return track(queue,fd,EV_DISABLE)==ENOENT;}
static const char *slotKind(int fd) {
    struct stat facts;
    if(fstat(fd,&facts)<0)return errno==EBADF?"vacant":"unknown";
    if(S_ISSOCK(facts.st_mode))return "socket";
    if(S_ISCHR(facts.st_mode))return "character";
    if(S_ISFIFO(facts.st_mode))return "fifo";
    if(S_ISREG(facts.st_mode))return "regular";
    return "other-open";
}
/* F_DUPFD never closes an existing occupant. Use higher test slots to make
 * intentional reuse independent of unrelated low-numbered runtime opens. */
static BOOL makeTrackedPair(int queue,int pair[2]) {
    if(socketpair(AF_UNIX,SOCK_STREAM,0,pair))return NO;
    int high=fcntl(pair[0],F_DUPFD,128);close(pair[0]);pair[0]=high;
    if(high>=0 && !track(queue,high,EV_ADD|EV_DISABLE))return YES;
    if(high>=0)close(high);
    close(pair[1]);return NO;
}
/* Called only for failure diagnostics. EOF describes the peer's read side,
 * not descriptor closure. Consume at most the control queue's 8192 bytes. */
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
static BOOL checkSocketSlotIdentity(void) {
    int queue=kqueue(),pair[2];VERIFY(queue>=0);VERIFY(makeTrackedPair(queue,pair));
    int fd=pair[0];
    VERIFY(!shutdown(fd,SHUT_RDWR));
    char byte;VERIFY(recv(pair[1],&byte,1,MSG_DONTWAIT)==0);
    VERIFY(!track(queue,fd,EV_DISABLE)); /* EOF with original still open */
    int replacement[2];VERIFY(!socketpair(AF_UNIX,SOCK_STREAM,0,replacement));
    VERIFY(!close(fd));
    VERIFY(originalClosed(queue,fd));
    int reused=fcntl(replacement[0],F_DUPFD,fd);VERIFY(reused==fd);
    VERIFY(!strcmp(slotKind(fd),"socket") && originalClosed(queue,fd));
    close(reused);close(replacement[0]);close(replacement[1]);close(pair[1]);close(queue);return YES;
}
static BOOL checkPipeLastRelease(unsigned mode) {
    BOOL onPump=mode==1,explicitClose=mode==2;
    int queue=kqueue(),pair[2],canary[2];VERIFY(queue>=0);VERIFY(makeTrackedPair(queue,pair));int owned=pair[0];
    VERIFY(!socketpair(AF_UNIX,SOCK_STREAM,0,canary));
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
        if(explicitClose)[pipe close];
        else pipe=nil; /* direct final release, without close */
    }
    VERIFY(drainUntil(^BOOL{
        @synchronized(lock) {return (weakPipe!=nil)==explicitClose && originalClosed(queue,owned) && releasedLive &&
            revoked==1 && terminals==1 && sameGeneration;}
    }));
    int reused=fcntl(canary[0],F_DUPFD,owned);VERIFY(reused==owned);
    /* Drop the extra copy: a stale close or IO against the recycled number
     * must be visible on this unrelated socket. */
    close(canary[0]);
    const char sent='X';VERIFY(send(canary[1],&sent,1,0)==1);
    if(explicitClose){[pipe close];[pipe close];pipe=nil;}
    [[NSRunLoop currentRunLoop] runUntilDate:[NSDate dateWithTimeIntervalSinceNow:0.03]];
    VERIFY(weakPipe==nil && fcntl(reused,F_GETFD)>=0 && originalClosed(queue,owned));
    char actual=0;VERIFY(recv(reused,&actual,1,MSG_DONTWAIT)==1 && actual==sent);
    VERIFY(recv(canary[1],&actual,1,MSG_DONTWAIT)<0 && (errno==EAGAIN || errno==EWOULDBLOCK));
    @synchronized(lock) {VERIFY(revoked==1 && terminals==1 && sameGeneration);}
    close(reused);close(canary[1]);close(pair[1]);close(queue);return YES;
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
    for(unsigned mode=0;mode<32;mode++) {@autoreleasepool {
        fixture=(struct ohc_native_authority){0};rejectRole=NO;roleChecks=failRoleAt=0;
        changeBindingOnAcquire=mode==18;
        ohc_native_binding *b=&fixture.binding;
        memset(b->launch.instance,1,16);memset(b->launch.caller_token,2,32);memset(b->launch.guard_token,3,32);
        b->launch.generation=41;b->launch.connection=11;b->launch.policy_epoch=13;b->launch.deadline=ohc_lease_now()+10000;
        memcpy(b->video.instance,b->launch.instance,16);memset(b->video.peer,4,32);memset(b->video.profile,5,32);
        b->video.generation=41;b->video.deadline=b->launch.deadline;
        int queue=kqueue(),control[2],media[2],lease[2];VERIFY(queue>=0);
        VERIFY(makeTrackedPair(queue,control));VERIFY(makeTrackedPair(queue,media));
        VERIFY(makeTrackedPair(queue,lease));
        int anchor=open("/dev/null",O_RDONLY);VERIFY(anchor>=0);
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
        if(mode==15)input.root_key_size=input.const_a_size=input.const_b_size=4;
        if(mode==16)input.const_a_size--;
        if(mode==17)input.const_b_size++;
        /* The commitment and path cases leave the full binding and profile intact. */
        NSMutableData *evidence=[NSMutableData dataWithLength:sizeof(b->video.profile)];
        memset(evidence.mutableBytes,5,evidence.length); /* Synthetic selected-profile commitment. */
        if(mode==20)[evidence setLength:evidence.length-1];
        if(mode==21)((uint8_t *)evidence.mutableBytes)[31]^=1;
        NSString *directory=@"/inert-never-opened";
        if(mode==22 || mode==23) {
            NSUInteger bytes=mode==22?502:503;
            directory=[@"/" stringByPaddingToLength:bytes withString:@"inert/" startingAtIndex:0];
            const char *path=directory.fileSystemRepresentation;
            VERIFY(path && strlen(path)==bytes);
        }
        if(mode==24) {
            directory=[[@"/" stringByPaddingToLength:251 withString:@"\u754C/" startingAtIndex:0]
                stringByAppendingString:@"aa"];
            const char *path=directory.fileSystemRepresentation;
            VERIFY(directory.length==253 && path && strlen(path)==503);
        }
        if(mode==25)directory=@"relative/inert";
        if(mode==26) {
            const unichar characters[]={'/','x',0,'y'};
            directory=[NSString stringWithCharacters:characters length:4];
            VERIFY(directory.length==4 && [directory characterAtIndex:2]==0);
        }
        if(mode==27)directory=[OHCUnrepresentableDirectory new];
        id absent=nil;
        if(mode==0) {
            NSMutableData *record=syntheticBridgeRecord(&input);VERIFY(record!=nil);
            snapshot=ohc_owner_configuration_from_bridge_record(configBinding,receiver,record.bytes,record.length,
                auth,trust,network,profile,evidence,directory);
            memset(record.mutableBytes,0,record.length);
        } else if(mode>=28) {
            NSMutableData *record=syntheticBridgeRecord(&input);VERIFY(record!=nil);
            if(mode==28)[record setLength:record.length-1];
            if(mode==29){uint8_t trailing=0;[record appendBytes:&trailing length:1];}
            if(mode==30)((uint8_t *)record.mutableBytes)[0]=2;
            if(mode==31)((uint8_t *)record.mutableBytes)[record.length-17]=0; /* zero-length final key */
            snapshot=ohc_owner_configuration_from_bridge_record(configBinding,receiver,record.bytes,record.length,
                auth,trust,network,profile,evidence,directory);
            memset(record.mutableBytes,0,record.length);
        } else snapshot=[[OHCScanOwnerConfiguration alloc] initWithBinding:configBinding receiver:receiver input:input
            authentication:auth trust:mode==8?absent:trust network:mode==9?absent:network
            profile:mode==10?absent:profile profileCommitment:mode==19?nil:evidence runDirectory:directory];
        if(mode==0) { /* Mutating the provider's buffer must not change the matched snapshot. */
            ((uint8_t *)evidence.mutableBytes)[31]^=1;
            VERIFY(snapshot.profileCommitment.length==sizeof(b->video.profile) &&
                !memcmp(snapshot.profileCommitment.bytes,b->video.profile,sizeof(b->video.profile)));
        }
        if(mode==1)snapshot=nil;
        if(mode==11) {b->launch.deadline=ohc_lease_now();b->video.deadline=b->launch.deadline;}
        BOOL good=mode==0 || mode==13 || mode==14 || mode==22;
        ohc_native_binding requested=*b;
        unsigned beforeAcquire=providerCalls;
        VERIFY(ohc_owner_configuration_preflight(&fixture,&requested,ohc_lease_now())==(good || mode==7 || mode==12));
        if(mode>=19)VERIFY(providerCalls==beforeAcquire+1 && roleChecks==0 && network.calls==0);
        if(changeBindingOnAcquire) {
            VERIFY(providerCalls==beforeAcquire+1 && !ohc_native_bindings_equal(&requested,b));
            *b=requested; /* Recreate the original request for independent owner assembly. */
        }
        __weak OHCScanOwnerRuntime *releasedRuntime=nil;
        @autoreleasepool {
        OHCScanOwnerRuntime *runtime=ohc_owner_assemble(&fixture,control[0],media[0],lease[0]);
        releasedRuntime=runtime;
        VERIFY((runtime!=nil)==good);
        if(mode>=19 && !good)VERIFY(providerCalls==beforeAcquire+2 && roleChecks==1);
        if(changeBindingOnAcquire)VERIFY(providerCalls==beforeAcquire+2 && roleChecks==1 &&
            !ohc_native_bindings_equal(&requested,b));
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
        BOOL released=drainUntil(^BOOL{return originalClosed(queue,c) && originalClosed(queue,m) && originalClosed(queue,l);});
        if(!released)fprintf(stderr,
            "OWNER_ASSEMBLY_RELEASE mode=%u runtime_alive=%d control_original_closed=%d media_original_closed=%d lease_original_closed=%d "
            "control_slot=%s media_slot=%s lease_slot=%s control_peer=%s media_peer=%s lease_peer=%s\n",
            mode,releasedRuntime!=nil,originalClosed(queue,c),originalClosed(queue,m),originalClosed(queue,l),
            slotKind(c),slotKind(m),slotKind(l),peerState(control[1]),peerState(media[1]),peerState(lease[1]));
        VERIFY(released);
        int reused[]={fcntl(anchor,F_DUPFD,c),fcntl(anchor,F_DUPFD,m),fcntl(anchor,F_DUPFD,l)};
        if(reused[0]!=c || reused[1]!=m || reused[2]!=l)fprintf(stderr,
            "OWNER_ASSEMBLY_REUSE mode=%u control_exact=%d media_exact=%d lease_exact=%d\n",
            mode,reused[0]==c,reused[1]==m,reused[2]==l);
        VERIFY(reused[0]==c && reused[1]==m && reused[2]==l);close(anchor);
        [[NSRunLoop currentRunLoop] runUntilDate:[NSDate dateWithTimeIntervalSinceNow:0.03]];
        for(unsigned i=0;i<3;i++) {VERIFY(fcntl(reused[i],F_GETFD)>=0);close(reused[i]);}
        if(!good) {char byte=0;VERIFY(recv(lease[1],&byte,1,MSG_DONTWAIT)==0);}
        VERIFY(network.calls==0); /* no provider/native/network effects before takeover */
        close(control[1]);close(media[1]);close(lease[1]);close(queue);snapshot=nil;changeBindingOnAcquire=NO;
    }}
    VERIFY(checkSocketSlotIdentity());
    VERIFY(checkPipeLastRelease(0));VERIFY(checkPipeLastRelease(1));VERIFY(checkPipeLastRelease(2));
    printf("OWNER_ORIGINAL_ASSEMBLY_SIMULATOR_CHECKS=%u;INERT_ISSUER_AND_TAKEOVER_ONLY",checks);puts("");return YES;
}
