/* Linked ONLY into Simulator fixture, never the candidate/deployment package.
 * Real runtime/config/video/process-lease assembly; inert issuer and lease ACK.
 * TAKEOVER is refused, so no radio/service/daemon/native worker can begin. */
#import "../theos/scan-owner/ScanOwnerConfiguration.h"
#import "../theos/scan-owner/ScanOwnerForeground.h"
#import "../theos/scan-owner/OHCForegroundVideoPipe.h"
#include "../theos/scan-owner/ScanOwnerConfigurationGate.h"
#include "../theos/scan-owner/ScanPrivateDescriptors.h"
#include "../theos/scan-owner/ScanConfigRecordFD.h"
#include "../theos/scan-owner/ScanConfigSnapshotInert.h"
#include "../theos/scan-owner/ScanConfigRoleTransferInert.h"
#include <errno.h>
#include <fcntl.h>
#include <sys/event.h>
#include <sys/resource.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <unistd.h>
#include <string.h>
#include <stdio.h>
#include <stdlib.h>
struct ohc_native_authority {ohc_native_binding binding;int control,media,lease;};
static struct ohc_native_authority fixture;
static OHCScanOwnerConfiguration *snapshot;
static OHCScanOwnerConfiguration *(^configFDProvider)(const ohc_native_binding *);
static ohc_inert_config_snapshot custody;
static int64_t custodyClock;
static BOOL expireCustodyOnAcquire;
static unsigned custodyTakes,custodyTransfers;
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
    providerCalls++;
    if(a!=&fixture)return nil;
    if(expireCustodyOnAcquire) {
        expireCustodyOnAcquire=NO;
        custodyClock=custody.binding.launch.deadline;
    }
    if(changeBindingOnAcquire)a->binding.video.profile[31]^=1;
    return configFDProvider ? configFDProvider(b) : snapshot;
}
bool ohc_native_authority_sample(ohc_native_authority *a,uint64_t q,ohc_native_sample *s) {(void)a;(void)q;(void)s;return false;}
bool ohc_native_authority_owner_btstack_descriptor(ohc_native_authority *a,
        const ohc_native_binding *b,int64_t now,int *fd) {(void)a;(void)b;(void)now;if(fd)*fd=-1;return false;}
bool ohc_native_fixed_apply(ohc_native_authority *a,ohc_native_effect e) {(void)a;(void)e;return false;}
ohc_native_child ohc_native_fixed_original_state(ohc_native_authority *a) {(void)a;return OHC_N_CHILD_UNKNOWN;}
@interface OHCAssemblyNetwork : NSObject <OHCNearbyNetwork>
@property(nonatomic) unsigned calls;
@end
@implementation OHCAssemblyNetwork
- (OHCBWifiNetworkConfig *)poll {self.calls++;return nil;}
- (int)openListener {self.calls++;return -1;}
- (NSString *)acceptedPeerIPv4 {self.calls++;return @"";}
- (BOOL)bindReportedStationMAC:(NSString *)mac generation:(int64_t)g deadline:(int64_t)d {
    (void)mac;(void)g;(void)d;self.calls++;return NO;
}
- (BOOL)permitsNearbySocket:(int)fd generation:(int64_t)g deadline:(int64_t)d {(void)fd;(void)g;(void)d;self.calls++;return NO;}
- (BOOL)permitsSpeakerSocket:(int)fd generation:(int64_t)g deadline:(int64_t)d ticket:(int32_t)ticket
    dataSessionId:(NSString *)session listener:(int64_t)listener accepted:(int64_t)accepted {
    (void)fd;(void)g;(void)d;(void)ticket;(void)session;(void)listener;(void)accepted;self.calls++;return NO;
}
- (BOOL)close {self.calls++;return YES;}
@end
@interface OHCIncompleteAssemblyNetwork : NSObject <OHCNearbyNetwork>
@property(nonatomic) SEL missingSelector;
@end
@implementation OHCIncompleteAssemblyNetwork
- (BOOL)respondsToSelector:(SEL)selector {
    return selector!=_missingSelector && [super respondsToSelector:selector];
}
- (OHCBWifiNetworkConfig *)poll {abort();}
- (int)openListener {abort();}
- (NSString *)acceptedPeerIPv4 {abort();}
- (BOOL)bindReportedStationMAC:(NSString *)mac generation:(int64_t)g deadline:(int64_t)d {
    (void)mac;(void)g;(void)d;abort();
}
- (BOOL)permitsNearbySocket:(int)fd generation:(int64_t)g deadline:(int64_t)d {(void)fd;(void)g;(void)d;abort();}
- (BOOL)permitsSpeakerSocket:(int)fd generation:(int64_t)g deadline:(int64_t)d ticket:(int32_t)ticket
    dataSessionId:(NSString *)session listener:(int64_t)listener accepted:(int64_t)accepted {
    (void)fd;(void)g;(void)d;(void)ticket;(void)session;(void)listener;(void)accepted;abort();
}
- (BOOL)close {abort();}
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
static int64_t configRoleNow(void *context) {(void)context;return custodyClock?custodyClock:ohc_lease_now();}
static bool pinConfiguration(const ohc_native_binding *binding,int64_t now,const fe35_bridge_input *input) {
    custody=(ohc_inert_config_snapshot){0};
    NSMutableData *record=syntheticBridgeRecord(input);
    bool ok=ohc_inert_config_pin(&custody,binding,now,record.bytes,record.length);
    fe35_bridge_input_wipe(record.mutableBytes,record.length);
    return ok;
}
/* Fixture-only issuer. The grant is read from the held record, not the offer. */
bool ohc_owner_configuration_custody(ohc_native_authority *a,const ohc_native_binding *b,
        bool owner,const fe35_bridge_input *offer,fe35_bridge_input *checked) {
    if(a!=&fixture)return false;
    NSMutableData *record=syntheticBridgeRecord(offer);
    bool ok=false;
    if(!owner) {
        ok=ohc_inert_config_guard(&custody,b,configRoleNow(NULL),record.bytes,record.length) &&
            fe35_bridge_input_decode(custody.record,custody.size,checked);
    } else {
        uint8_t held[FE35_BRIDGE_INPUT_MAX];
        size_t size=ohc_inert_config_take_record(&custody,b,configRoleNow(NULL),record.bytes,record.length,held);
        if(size) {
            custodyTakes++;
            int channel[2]={-1,-1},stream[2]={-1,-1};
            if(socketpair(AF_UNIX,SOCK_DGRAM,0,channel)==0 && socketpair(AF_UNIX,SOCK_STREAM,0,stream)==0 &&
               shutdown(stream[0],SHUT_WR)==0 && send(stream[1],held,size,MSG_DONTWAIT)==(ssize_t)size &&
               shutdown(stream[1],SHUT_WR)==0) {
                unsigned char frame[OHC_CONFIG_ROLE_FRAME_SIZE];
                ohc_config_role_frame(frame,b->launch.generation,(uint64_t)b->launch.deadline);
                ohc_config_role_receiver role={.endpoint=channel[1],.expected_custodian=getpid(),.original=*b};
                int64_t now=configRoleNow(NULL);
                if(now>=0 && now<b->launch.deadline && ohc_config_role_send(channel[0],frame,sizeof(frame),stream,1)) {
                    custodyTransfers++;
                    int fd=ohc_config_role_receive(&role,getpid(),b,configRoleNow(NULL));
                    ohc_config_record incoming;
                    if(ohc_config_record_read_owned(fd,b->launch.deadline,configRoleNow,NULL,&incoming)) {
                        ok=fe35_bridge_input_decode(incoming.bytes,incoming.size,checked);
                        fe35_bridge_input_wipe(&incoming,sizeof(incoming));
                    }
                }
            }
            for(unsigned i=0;i<2;i++) {if(channel[i]>=0)close(channel[i]);if(stream[i]>=0)close(stream[i]);}
        }
        fe35_bridge_input_wipe(held,sizeof(held));
    }
    fe35_bridge_input_wipe(record.mutableBytes,record.length);
    return ok;
}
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
static BOOL makeTrackedPairAt(int queue,int pair[2],int floor) {
    if(socketpair(AF_UNIX,SOCK_STREAM,0,pair))return NO;
    int high=fcntl(pair[0],F_DUPFD,floor);close(pair[0]);pair[0]=high;
    if(high>=0 && !track(queue,high,EV_ADD|EV_DISABLE))return YES;
    if(high>=0)close(high);
    close(pair[1]);return NO;
}
static BOOL makeTrackedPair(int queue,int pair[2]) {return makeTrackedPairAt(queue,pair,128);}
/* Move the actual assembly's test endpoints away from ordinary opens and
 * allocations using the old 128 floor. This is not a reservation: reuse
 * still requires the exact slot and must never overwrite a competing fd. */
static int assemblySlotFloor(void) {
    struct rlimit limit;
    if(getrlimit(RLIMIT_NOFILE,&limit)<0 || limit.rlim_cur<160)return 128;
    return (int)(limit.rlim_cur<1024?limit.rlim_cur:1024)-16;
}
static int installReplacement(int source,int original,unsigned mode,unsigned role) {
    const char *before=slotKind(original);
    int reused=fcntl(source,F_DUPFD,original);
    if(reused<0) {
        const int error=errno;
        fprintf(stderr,"OWNER_ASSEMBLY_REUSE mode=%u role=%u expected=%d returned=%d before=%s errno=%d\n",
            mode,role,original,reused,before,error);
    } else if(reused!=original) {
        fprintf(stderr,"OWNER_ASSEMBLY_REUSE mode=%u role=%u expected=%d returned=%d before=%s\n",
            mode,role,original,reused,before);
        close(reused);return -1;
    }
    return reused;
}
static BOOL makeReplacement(int pair[2]) {
    if(socketpair(AF_UNIX,SOCK_STREAM,0,pair))return NO;
    const int one=1;
    if(!setsockopt(pair[0],SOL_SOCKET,SO_NOSIGPIPE,&one,sizeof(one)) &&
       !setsockopt(pair[1],SOL_SOCKET,SO_NOSIGPIPE,&one,sizeof(one)))return YES;
    close(pair[0]);close(pair[1]);return NO;
}
static BOOL exchangeCanary(int reused,int peer,char challenge) {
    char actual=0,reply=challenge^0x40;
    return send(peer,&challenge,1,MSG_DONTWAIT)==1 &&
        recv(reused,&actual,1,MSG_DONTWAIT)==1 && actual==challenge &&
        send(reused,&reply,1,MSG_DONTWAIT)==1 &&
        recv(peer,&actual,1,MSG_DONTWAIT)==1 && actual==reply;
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
    int queue=kqueue(),pair[2];VERIFY(queue>=0);VERIFY(makeTrackedPairAt(queue,pair,assemblySlotFloor()));
    int fd=pair[0];
    VERIFY(!shutdown(fd,SHUT_RDWR));
    char byte;VERIFY(recv(pair[1],&byte,1,MSG_DONTWAIT)==0);
    VERIFY(!track(queue,fd,EV_DISABLE)); /* EOF with original still open */
    int replacement[2];VERIFY(makeReplacement(replacement));
    VERIFY(!close(fd));
    VERIFY(originalClosed(queue,fd));
    int reused=installReplacement(replacement[0],fd,0,3);VERIFY(reused==fd);
    VERIFY(!close(replacement[0]));
    VERIFY(!strcmp(slotKind(fd),"socket") && originalClosed(queue,fd));
    VERIFY(exchangeCanary(reused,replacement[1],'X'));
    /* Negative control: simulate a late close on the old slot. No alias to
     * the new endpoint survives, and the same end-to-end check must fail. */
    VERIFY(!close(reused));
    VERIFY(!exchangeCanary(reused,replacement[1],'Y'));
    VERIFY(recv(replacement[1],&byte,1,MSG_DONTWAIT)==0);
    close(replacement[1]);close(pair[1]);close(queue);return YES;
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
/* Test-local issuer. Its caller token and full binding come from the original
 * fixture transaction. The requested role is distinct from all owner roles. */
typedef enum { assemblyConfigRead = 1, assemblyOtherRole } assemblyConfigRole;
typedef struct {
    int fd;
    assemblyConfigRole role;
    ohc_native_binding original;
} assemblyConfigGrant;

static int takeConfig(assemblyConfigGrant *grant, assemblyConfigRole role,
                      const ohc_native_binding *requested, int64_t now) {
    if (grant->fd < 0 || role != grant->role || now < 0 || now >= grant->original.launch.deadline ||
        !ohc_native_bindings_equal(requested, &grant->original)) return -1;
    const int fd = grant->fd;
    grant->fd = -1;
    return fd;
}

typedef struct { int64_t now, deadline; BOOL expiresAfterFirstSample; } assemblyConfigClock;
static int64_t configNow(void *context) {
    assemblyConfigClock *clock = context;
    const int64_t now = clock->now;
    if (clock->expiresAfterFirstSample) clock->now = clock->deadline;
    return now;
}

static BOOL checkConfigFD(OHCBScanReceiverConfig *receiver, OHCBFe36AuthConfig *auth,
        id<OHCBTrustStore> trust, OHCBHiSightConfig *profile) {
    enum { valid, wrongRole, wrongCaller, wrongBinding, expired, expiresBeforeTake, expiresReading,
           partialOpen, recordOpen, truncated, trailing, badCommitment, badRoleFrame };
    for (unsigned scenario = valid; scenario <= badRoleFrame; scenario++) @autoreleasepool {
        fixture = (struct ohc_native_authority){0};
        fixture.control = fixture.media = fixture.lease = -1;
        ohc_native_binding *binding = &fixture.binding;
        memset(binding->launch.instance, 1, 16);
        memset(binding->launch.caller_token, 2, 32);
        memset(binding->launch.guard_token, 3, 32);
        binding->launch.generation = binding->video.generation = 41;
        binding->launch.connection = 11;
        binding->launch.policy_epoch = 13;
        binding->launch.deadline = binding->video.deadline = 1000;
        memcpy(binding->video.instance, binding->launch.instance, 16);
        memset(binding->video.peer, 4, 32);
        memset(binding->video.profile, 5, 32);
        __block assemblyConfigGrant grant = {.fd = -1, .role = assemblyConfigRead, .original = *binding};
        const int64_t now = scenario == expired ? binding->launch.deadline : 999;
        int queue = kqueue(), pipe[2];
        VERIFY(queue >= 0 && makeTrackedPair(queue, pipe));
        grant.fd = pipe[0];
        fe35_bridge_input input = {0};
        strcpy(input.device_id, "SYNTHETIC_CAR");
        input.root_key_size = input.const_a_size = input.const_b_size = 16;
        if(scenario == valid) VERIFY(pinConfiguration(binding,now,&input));
        NSMutableData *record = syntheticBridgeRecord(&input);
        VERIFY(record != nil);
        if (scenario == partialOpen || scenario == truncated) [record setLength:record.length - 1];
        if (scenario == trailing) { const uint8_t byte = 0; [record appendBytes:&byte length:1]; }
        const ssize_t sent = send(pipe[1], record.bytes, record.length, MSG_DONTWAIT);
        fe35_bridge_input_wipe(record.mutableBytes, record.length);
        VERIFY(sent == (ssize_t)record.length);
        if (scenario != partialOpen && scenario != recordOpen) VERIFY(shutdown(pipe[1], SHUT_WR) == 0);
        OHCAssemblyNetwork *network = [OHCAssemblyNetwork new];
        NSData *commitment = [NSData dataWithBytes:binding->video.profile
                                           length:sizeof(binding->video.profile) - (scenario == badCommitment)];
        /* Exercise the same ancillary transport inside the Simulator app.
         * The POSIX fixture separately exercises transfer across fork. */
        const BOOL sendRights = scenario == valid || scenario == badCommitment || scenario == badRoleFrame;
        int channel[2] = {-1, -1};
        if (sendRights) VERIFY(socketpair(AF_UNIX, SOCK_DGRAM, 0, channel) == 0);
        const int sender = channel[0];
        __block ohc_config_role_receiver recipient = {.endpoint = channel[1],
            .expected_custodian = getpid(), .original = grant.original};
        __block BOOL transferError = NO;
        configFDProvider = ^OHCScanOwnerConfiguration *(const ohc_native_binding *requested) {
            ohc_native_binding presented = *requested;
            if (scenario == wrongCaller) presented.launch.caller_token[0] ^= 1;
            if (scenario == wrongBinding) presented.video.peer[0] ^= 1;
            int fd = takeConfig(&grant, scenario == wrongRole ? assemblyOtherRole : assemblyConfigRead,
                                &presented, scenario == expiresBeforeTake ? grant.original.launch.deadline : now);
            if (sendRights) {
                if (fd >= 0) {
                    unsigned char frame[OHC_CONFIG_ROLE_FRAME_SIZE];
                    ohc_config_role_frame(frame, grant.original.launch.generation,
                                          (uint64_t)grant.original.launch.deadline);
                    if (scenario == badRoleFrame) frame[1] ^= 3;
                    const BOOL sent = ohc_config_role_send(sender, frame, sizeof(frame), &fd, 1);
                    const BOOL replayQueued = scenario != valid ||
                        ohc_config_role_send(sender, frame, sizeof(frame), &fd, 1);
                    const BOOL sourceOwned = fcntl(fd, F_GETFD) >= 0;
                    const int closed = close(fd);
                    if (!sent || !replayQueued || !sourceOwned || closed != 0) {
                        transferError = YES;
                        return nil;
                    }
                }
                const BOOL expectDelivery = fd >= 0 && scenario != badRoleFrame;
                fd = ohc_config_role_receive(&recipient, getpid(), &presented, now);
                if ((fd >= 0) != expectDelivery) transferError = YES;
            }
            assemblyConfigClock clock = {now, grant.original.launch.deadline, scenario == expiresReading};
            return ohc_owner_configuration_from_owned_bridge_fd(grant.original,fd,configNow,&clock,
                receiver,auth,trust,network,profile,commitment,NULL);
        };
        const unsigned beforeProvider = providerCalls, beforeRole = roleChecks;
        custodyClock=now;
        const BOOL accepted = ohc_owner_configuration_preflight(&fixture, binding, now);
        VERIFY(!transferError && accepted == (scenario == valid));
        if (sendRights) VERIFY(recipient.consumed);
        VERIFY(providerCalls == beforeProvider + (scenario != expired));
        const BOOL untransferred = scenario == wrongRole || scenario == wrongCaller ||
                                  scenario == wrongBinding || scenario == expired || scenario == expiresBeforeTake;
        VERIFY((grant.fd == pipe[0]) == untransferred);
        VERIFY(originalClosed(queue, pipe[0]) == !untransferred);
        if (untransferred) {
            close(grant.fd);
            grant.fd = -1;
        }
        if (scenario == valid) {
            const int canary = fcntl(pipe[1], F_DUPFD, pipe[0]);
            VERIFY(canary == pipe[0] && originalClosed(queue, pipe[0]));
            VERIFY(!ohc_owner_configuration_preflight(&fixture, binding, now));
            VERIFY(fcntl(canary, F_GETFD) >= 0 && originalClosed(queue, pipe[0]));
            close(canary);
        }
        ohc_inert_config_discard(&custody);
        custodyClock=0;
        configFDProvider = nil;
        VERIFY(roleChecks == beforeRole && network.calls == 0);
        close(pipe[1]);
        close(queue);
        if (sendRights) {
            close(channel[0]);
            close(channel[1]);
        }
    }
    puts("OWNER_CONFIG_ROLE_SCM_PREFLIGHT_OK=3");
    puts("OWNER_CONFIG_FD_ASSEMBLY_CASES_OK=13");
    return YES;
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
        fps:30 dpi:160 gop:nil bitrate:nil touchInput:YES keyInput:NO mediaKeyInput:NO textInput:NO deviceType:4];
    OHCBHiSightConfig *displayOnly=[[OHCBHiSightConfig alloc] initWithScreenWidth:32 screenHeight:32
        videoWidth:32 videoHeight:32 fps:30 dpi:160 gop:nil bitrate:nil touchInput:NO keyInput:NO
        mediaKeyInput:NO textInput:NO deviceType:4];
    VERIFY(checkConfigFD(receiver, auth, trust, profile));
    /* The asset adapter supplies one coherent tuple, not caller-provided selfAuthId. */
    const char asset[]="{\"format\":1,\"host\":{\"modelId\":\"A1B2C3\",\"subModelId\":\"D4\","
        "\"brand\":\"Synthetic\",\"deviceName\":\"Synthetic\"},"
        "\"nearbyKeys\":{\"rootKey\":\"AQIDBAU=\",\"constA\":\"BgcICQo=\",\"constB\":\"CwwNDg8=\"},"
        "\"authService\":{\"packageName\":\"org.example.auth\",\"serviceType\":\"EXAMPLE\","
        "\"envelopeVersion\":\"X_0@00000000000000\"}}";
    ohc_native_binding original={0};
    const uint8_t expectedProfile[32]={ 0x3c,0x3c,0xe3,0x18,0xa0,0x68,0xdb,0x59,0x39,0xae,0x16,0x48,0x9f,0x79,0x63,0x46,0x9b,0xcc,0x61,0x5f,0xc0,0x1b,0xb6,0x2b,0x46,0xdd,0x0d,0xfd,0x04,0xe4,0xaf,0xa0 };
    memcpy(original.video.profile,expectedProfile,sizeof(expectedProfile));
    NSData *commitment=[NSData dataWithBytes:original.video.profile length:sizeof(original.video.profile)];
    OHCAssemblyNetwork *assetNetwork=[OHCAssemblyNetwork new];
    OHCScanOwnerConfiguration *assetConfig=ohc_owner_configuration_from_identity_asset(original,
        (const uint8_t *)asset,sizeof(asset)-1,receiver.bluetoothAddress,240000,trust,assetNetwork,profile,commitment);
    VERIFY(assetConfig!=nil && assetConfig.network==assetNetwork && assetConfig.trust==trust);
    fe35_bridge_input parsed=assetConfig.input;
    VERIFY(parsed.root_key_size==5 && parsed.const_a_size==5 && parsed.const_b_size==5 &&
        !strcmp(parsed.device_id,"22483783410B375A1451DE4C0E537E6BFC8C4BEB0F8737444E26CDE90F5BA08E") &&
        [assetConfig.authentication.selfAuthId isEqualToString:[NSString stringWithUTF8String:parsed.device_id]]);
    fe35_bridge_input_wipe(&parsed,sizeof(parsed));
    VERIFY(!ohc_owner_configuration_from_identity_asset(original,(const uint8_t *)asset,sizeof(asset)-1,
        @"02:00:00:00:00:00",240000,trust,assetNetwork,profile,commitment));
    VERIFY(!ohc_owner_configuration_from_identity_asset(original,(const uint8_t *)asset,sizeof(asset)-1,
        receiver.bluetoothAddress,240000,trust,assetNetwork,profile,[NSData data]));
    VERIFY(!ohc_owner_configuration_from_identity_asset(original,(const uint8_t *)asset,sizeof(asset)-1,
        receiver.bluetoothAddress,240000,trust,assetNetwork,displayOnly,commitment));
    const SEL requiredNetworkSelectors[]={@selector(poll),@selector(openListener),
        @selector(acceptedPeerIPv4),@selector(bindReportedStationMAC:generation:deadline:),
        @selector(permitsNearbySocket:generation:deadline:),
        @selector(permitsSpeakerSocket:generation:deadline:ticket:dataSessionId:listener:accepted:),@selector(close)};
    const unsigned selectorCount=sizeof(requiredNetworkSelectors)/sizeof(requiredNetworkSelectors[0]);
    const unsigned networkCasesStart=38;
    for(unsigned mode=0;mode<networkCasesStart+2*selectorCount;mode++) {@autoreleasepool {
        /* Retire the legacy run-directory cases without reusing their log IDs. */
        if(mode>=22 && mode<=27)continue;
        BOOL touchMissingAtGuard=mode==36,touchMissingAtOwner=mode==37;
        BOOL networkAtGuard=mode>=networkCasesStart && mode<networkCasesStart+selectorCount;
        BOOL networkAtOwner=mode>=networkCasesStart+selectorCount;
        fixture=(struct ohc_native_authority){0};rejectRole=NO;roleChecks=failRoleAt=0;
        changeBindingOnAcquire=mode==18;
        ohc_native_binding *b=&fixture.binding;
        memset(b->launch.instance,1,16);memset(b->launch.caller_token,2,32);memset(b->launch.guard_token,3,32);
        b->launch.generation=41;b->launch.connection=11;b->launch.policy_epoch=13;b->launch.deadline=ohc_lease_now()+10000;
        memcpy(b->video.instance,b->launch.instance,16);memset(b->video.peer,4,32);memset(b->video.profile,5,32);
        b->video.generation=41;b->video.deadline=b->launch.deadline;
        int queue=kqueue(),control[2],media[2],lease[2];VERIFY(queue>=0);
        const int floor=assemblySlotFloor();
        VERIFY(makeTrackedPairAt(queue,control,floor));VERIFY(makeTrackedPairAt(queue,media,floor));
        VERIFY(makeTrackedPairAt(queue,lease,floor));
        int replacement[3][2];
        for(unsigned i=0;i<3;i++)VERIFY(makeReplacement(replacement[i]));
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
        id absent=nil;
        OHCIncompleteAssemblyNetwork *incompleteNetwork=nil;
        if(networkAtGuard || networkAtOwner) {
            unsigned missing=(mode-networkCasesStart)%selectorCount;
            incompleteNetwork=[OHCIncompleteAssemblyNetwork new];
            incompleteNetwork.missingSelector=requiredNetworkSelectors[missing];
            for(unsigned i=0;i<selectorCount;i++) {
                VERIFY([incompleteNetwork respondsToSelector:requiredNetworkSelectors[i]]==(i!=missing));
            }
        }
        if(mode==0) {
            NSMutableData *record=syntheticBridgeRecord(&input);VERIFY(record!=nil);
            snapshot=ohc_owner_configuration_from_bridge_record(configBinding,receiver,record.bytes,record.length,
                auth,trust,network,profile,evidence);
            memset(record.mutableBytes,0,record.length);
        } else if(mode>=28 && mode<=31) {
            NSMutableData *record=syntheticBridgeRecord(&input);VERIFY(record!=nil);
            if(mode==28)[record setLength:record.length-1];
            if(mode==29){uint8_t trailing=0;[record appendBytes:&trailing length:1];}
            if(mode==30)((uint8_t *)record.mutableBytes)[0]=2;
            if(mode==31)((uint8_t *)record.mutableBytes)[record.length-17]=0; /* zero-length final key */
            snapshot=ohc_owner_configuration_from_bridge_record(configBinding,receiver,record.bytes,record.length,
                auth,trust,network,profile,evidence);
            memset(record.mutableBytes,0,record.length);
        } else snapshot=[[OHCScanOwnerConfiguration alloc] initWithBinding:configBinding receiver:receiver input:input
            authentication:auth trust:mode==8?absent:trust
            network:networkAtGuard?incompleteNetwork:(mode==9?absent:network)
            profile:mode==10?absent:(touchMissingAtGuard?displayOnly:profile)
            profileCommitment:mode==19?nil:evidence];
        if(mode==0) { /* Mutating the provider's buffer must not change the matched snapshot. */
            ((uint8_t *)evidence.mutableBytes)[31]^=1;
            VERIFY(snapshot.profileCommitment.length==sizeof(b->video.profile) &&
                !memcmp(snapshot.profileCommitment.bytes,b->video.profile,sizeof(b->video.profile)));
        }
        if(mode==1)snapshot=nil;
        if(mode==11) {b->launch.deadline=ohc_lease_now();b->video.deadline=b->launch.deadline;}
        BOOL good=mode==0 || mode==13 || mode==14 || mode==32;
        BOOL expiresInGuard=mode==34,expiresInOwner=mode==35;
        BOOL guardAccepts=good || mode==7 || mode==12 || mode==33 || expiresInOwner || networkAtOwner || touchMissingAtOwner;
        ohc_native_binding requested=*b;
        if(guardAccepts || expiresInGuard || networkAtGuard || touchMissingAtGuard) {
            fe35_bridge_input pinned={0};strcpy(pinned.device_id,"SYNTHETIC_CAR");
            pinned.root_key_size=pinned.const_a_size=pinned.const_b_size=16;
            VERIFY(pinConfiguration(&requested,ohc_lease_now(),&pinned));
        }
        unsigned beforeAcquire=providerCalls;
        unsigned beforeTake=custodyTakes,beforeTransfer=custodyTransfers;
        expireCustodyOnAcquire=expiresInGuard;
        VERIFY(ohc_owner_configuration_preflight(&fixture,&requested,ohc_lease_now())==guardAccepts);
        if(networkAtGuard || touchMissingAtGuard)VERIFY(custody.phase==OHC_CONFIG_PINNED);
        if(expiresInGuard)VERIFY(!expireCustodyOnAcquire && custodyClock==requested.launch.deadline &&
            custody.phase==OHC_CONFIG_CLOSED && custody.size==0 && custodyTransfers==beforeTransfer);
        if(expiresInOwner) {
            VERIFY(custody.phase==OHC_CONFIG_CHECKED);
            expireCustodyOnAcquire=YES;
        }
        OHCScanOwnerConfiguration *originalOffer=mode>=32?snapshot:nil;
        if(mode==33) {
            input.root_key[0]^=1;
            snapshot=[[OHCScanOwnerConfiguration alloc] initWithBinding:configBinding receiver:receiver input:input
                authentication:auth trust:trust network:network profile:profile profileCommitment:evidence];
        }
        if(networkAtOwner) {
            /* Keep the checked record and all other fields; replace only the network. */
            VERIFY(custody.phase==OHC_CONFIG_CHECKED);
            snapshot=[[OHCScanOwnerConfiguration alloc] initWithBinding:configBinding receiver:receiver input:input
                authentication:auth trust:trust network:incompleteNetwork profile:profile profileCommitment:evidence];
        }
        if(touchMissingAtOwner) {
            VERIFY(custody.phase==OHC_CONFIG_CHECKED);
            snapshot=[[OHCScanOwnerConfiguration alloc] initWithBinding:configBinding receiver:receiver input:input
                authentication:auth trust:trust network:network profile:displayOnly profileCommitment:evidence];
        }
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
        if(expiresInOwner)VERIFY(!expireCustodyOnAcquire && custodyClock==requested.launch.deadline &&
            custody.phase==OHC_CONFIG_CLOSED && custody.size==0);
        if(mode>=32)VERIFY(custodyTakes==beforeTake+(mode==32) && custodyTransfers==beforeTransfer+(mode==32));
        if(mode>=19 && !good)VERIFY(providerCalls==beforeAcquire+2 && roleChecks==1);
        if(changeBindingOnAcquire)VERIFY(providerCalls==beforeAcquire+2 && roleChecks==1 &&
            !ohc_native_bindings_equal(&requested,b));
        if(good) {
            OHCScanOwnerForeground *foreground=nil;
            __block BOOL originalStarted=NO;
            if(mode==0) {
                int foregroundFD=dup(control[1]);VERIFY(foregroundFD>=0);
                foreground=[[OHCScanOwnerForeground alloc] initWithOriginalOwnerDescriptor:foregroundFD];
                VERIFY(foreground!=nil);
                foreground.publication=^(NSString *kind,uint64_t generation,NSString *qr,NSString *pin) {
                    if([kind isEqualToString:@"STARTED"])originalStarted=generation==41 && !qr && !pin;
                };
                [foreground start];
            }
            ohc_lease_frame request;
            VERIFY(ohc_lease_read(lease[1],&request,1000));
            VERIFY(request.op==OHC_L_ARM && request.generation==41 && request.deadline==b->launch.deadline);
            if(foreground)VERIFY(drainUntil(^BOOL{return originalStarted;}));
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
            if(foreground) {
                foreground.publication=nil;
                [foreground stop];
            }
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
        const int original[]={c,m,l};int reused[3];
        for(unsigned i=0;i<3;i++) {
            reused[i]=installReplacement(replacement[i][0],original[i],mode,i);
            VERIFY(reused[i]==original[i]);
            VERIFY(!close(replacement[i][0])); /* a stale close cannot hide behind an alias */
        }
        [[NSRunLoop currentRunLoop] runUntilDate:[NSDate dateWithTimeIntervalSinceNow:0.03]];
        VERIFY(releasedRuntime==nil);
        for(unsigned i=0;i<3;i++) {
            VERIFY(originalClosed(queue,original[i]));
            VERIFY(exchangeCanary(reused[i],replacement[i][1],(char)('A'+i)));
            close(reused[i]);close(replacement[i][1]);
        }
        if(!good) {char byte=0;VERIFY(recv(lease[1],&byte,1,MSG_DONTWAIT)==0);}
        if(mode>=32) {
            VERIFY(custody.phase==OHC_CONFIG_CLOSED && ohc_native_bindings_equal(&requested,b));
            snapshot=originalOffer;
            /* A fresh fixture channel does not grant another use of this binding. */
            int retryControl[2],retryMedia[2],retryLease[2];
            VERIFY(makeTrackedPair(queue,retryControl) && makeTrackedPair(queue,retryMedia) && makeTrackedPair(queue,retryLease));
            fixture.control=retryControl[0];fixture.media=retryMedia[0];fixture.lease=retryLease[0];
            unsigned beforeRetry=roleChecks;
            VERIFY(!ohc_owner_assemble(&fixture,retryControl[0],retryMedia[0],retryLease[0]));
            VERIFY(roleChecks==beforeRetry+1 && originalClosed(queue,retryControl[0]) &&
                originalClosed(queue,retryMedia[0]) && originalClosed(queue,retryLease[0]));
            char retry=0;VERIFY(recv(retryLease[1],&retry,1,MSG_DONTWAIT)==0);
            close(retryControl[1]);close(retryMedia[1]);close(retryLease[1]);
        }
        ohc_inert_config_discard(&custody);
        custodyClock=0;expireCustodyOnAcquire=NO;
        VERIFY(network.calls==0); /* no provider/native/network effects before takeover */
        close(control[1]);close(media[1]);close(lease[1]);close(queue);snapshot=nil;changeBindingOnAcquire=NO;
    }}
    VERIFY(checkSocketSlotIdentity());
    VERIFY(checkPipeLastRelease(0));VERIFY(checkPipeLastRelease(1));VERIFY(checkPipeLastRelease(2));
    puts("OWNER_SAME_LAUNCH_CONFIGURATION_CASES_OK=2;ACTUAL_PREFLIGHT_AND_ASSEMBLY;INERT_ISSUER");
    puts("OWNER_DISPLAY_ONLY_CONFIG_DENIED_CASES_OK=2;ACTUAL_PREFLIGHT_AND_ASSEMBLY");
    printf("OWNER_CONFIGURATION_NETWORK_INTERFACE_CASES_OK=%u;ACTUAL_PREFLIGHT_AND_ASSEMBLY;STRUCTURAL_ONLY\n",
        2*selectorCount);
    printf("OWNER_ORIGINAL_ASSEMBLY_SIMULATOR_CHECKS=%u;INERT_ISSUER_AND_TAKEOVER_ONLY",checks);puts("");return YES;
}
