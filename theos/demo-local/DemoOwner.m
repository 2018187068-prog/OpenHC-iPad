#import <Foundation/Foundation.h>
#import <Security/Security.h>
#import <LocalAuthentication/LocalAuthentication.h>
#import "../scan-owner/ScanOwnerConfiguration.h"
#import "../scan-owner/ScanOwnerProtectedTrust.h"
#import "../scan-owner/ScanDeviceNearbyNetwork.h"
#import "DemoNearbyNetwork.h"
#import "../scan-owner/OHCForegroundVideoPipe.h"
#import "../OHCAppleSpeakerSink.h"
#include "DemoDarwin.h"
#include "DemoOwnerBoot.h"
#include "DemoOwnerRunLoop.h"
#include "../Fe35InboundStage.h"
#include <errno.h>
#include <poll.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>

#ifndef OHC_DEMO_KEYCHAIN_ACCESS_GROUP
#define OHC_DEMO_KEYCHAIN_ACCESS_GROUP ""
#endif

void demo_owner_report_inbound_stage(unsigned stage, const uint8_t rejected_header[2],
                                     const uint8_t packet_meta[OHC_FE35_PACKET_META_SIZE]) {
    if(stage>=OHC_FE35_STAGE_COUNT)return;
    uint8_t wire[3+OHC_FE35_PACKET_META_SIZE]={(uint8_t)(OHC_FE35_STAGE_TAG+stage)};
    size_t length=1;
    if(ohc_fe35_inbound_has_rejected_header(stage)) {
        memcpy(wire+length,rejected_header,2);
        length+=2;
    }
    if(ohc_fe35_inbound_has_packet_meta(stage)) {
        memcpy(wire+length,packet_meta,OHC_FE35_PACKET_META_SIZE);
        length+=OHC_FE35_PACKET_META_SIZE;
    }
    if(length>1) {
        (void)demo_write(OHC_DEMO_GUARD_FD,wire,length,demo_now()+250);
        return;
    }
    /* The Guard socket is already configured with SO_NOSIGPIPE. */
    (void)send(OHC_DEMO_GUARD_FD,wire,1,MSG_DONTWAIT);
}

/* Guard already owns Bluetooth. These acknowledgements advance only the
 * Owner worker. Restoration stays with the independent Guard after exit. */
@interface OHCDemoLease : NSObject <OHCScanLeaseAdapter>
@property(nonatomic) int guardFD;
@end
@implementation OHCDemoLease
- (NSString *)privateRunDirectory {return nil;}
- (BOOL)live {
    return demo_parent_is(OHC_DEMO_GUARD) && demo_channel_live(self.guardFD);
}
- (void)arm:(uint64_t)g deadline:(int64_t)d result:(void (^)(BOOL))result {
    (void)g;result([self live] && demo_now()<d);
}
- (void)takeover:(uint64_t)g result:(void (^)(BOOL))result {(void)g;result([self live]);}
- (void)heartbeat:(uint64_t)g {(void)g;}
- (void)stopHeartbeat:(uint64_t)g {(void)g;}
- (void)requestRestore:(uint64_t)g result:(void (^)(BOOL))result {(void)g;result(NO);}
- (void)delegateOnce:(uint64_t)g {(void)g;}
@end

static NSData *receiverAsset(NSString *group,int32_t *detail) {
    if(!group.length) {*detail=errSecMissingEntitlement;return nil;}
    LAContext *context=[LAContext new];context.interactionNotAllowed=YES;
    NSDictionary *query=@{(__bridge id)kSecClass:(__bridge id)kSecClassGenericPassword,
        (__bridge id)kSecAttrService:@"io.github.gcbond.openhc.fe36",
        (__bridge id)kSecAttrAccount:@"receiver-identity-v1",
        (__bridge id)kSecAttrAccessGroup:group,
        (__bridge id)kSecReturnData:@YES,
        (__bridge id)kSecUseAuthenticationContext:context};
    CFTypeRef raw=NULL;
    OSStatus status=SecItemCopyMatching((__bridge CFDictionaryRef)query,&raw);
    *detail=status;
    id value=CFBridgingRelease(raw);
    if(status!=errSecSuccess || ![value isKindOfClass:NSData.class] ||
        [value length]==0 || [value length]>65536)return nil;
    return value;
}

@interface OHCDemoNetworkSnapshot : NSObject
- (instancetype)initWithInput:(const demo_network_input *)input discovery:(OHCDemoHotspotDiscovery *)discovery;
- (id<OHCNearbyNetwork>)selectForBinding:(const ohc_native_binding *)binding;
@end

@implementation OHCDemoNetworkSnapshot {
    demo_network_input _input;
    OHCDemoHotspotDiscovery *_discovery;
}
- (instancetype)initWithInput:(const demo_network_input *)input discovery:(OHCDemoHotspotDiscovery *)discovery {
    if((self=[super init])) {_input=*input;_discovery=discovery;}
    return self;
}
- (void)dealloc {demo_network_wipe(&_input);}
- (id<OHCNearbyNetwork>)selectForBinding:(const ohc_native_binding *)binding {
    // This method is reachable only via the original owner's authenticated FE36 boundary.
    uint8_t denial=0;
    switch(_input.state) {
        case DEMO_NETWORK_UNSET: denial=DEMO_NETWORK_DENIED_UNSET;break;
        case DEMO_NETWORK_UNAVAILABLE: denial=DEMO_NETWORK_DENIED_INPUT;break;
        case DEMO_NETWORK_INVALID: denial=DEMO_NETWORK_DENIED_INVALID;break;
        default: break;
    }
    id<OHCNearbyNetwork> network=nil;
    @try {
        if(!denial)network=demo_nearby_start(binding,&_input,_discovery,&denial);
    } @finally {
        if(!network)[_discovery stop];
        demo_network_wipe(&_input);
    }
    if(denial)(void)demo_write(OHC_DEMO_GUARD_FD,&denial,sizeof(denial),demo_now()+100);
    return network;
}
@end

static OHCScanOwnerConfiguration *configuration(ohc_video_binding *video,int32_t *detail,
    OHCDemoNetworkSnapshot *snapshot) {
    NSString *group=@OHC_DEMO_KEYCHAIN_ACCESS_GROUP;
    NSMutableData *asset=[receiverAsset(group,detail) mutableCopy];
    if(!asset)return nil;
    @try {
        OHCBHiSightConfig *profile=[[OHCBHiSightConfig alloc] initWithScreenWidth:1920 screenHeight:1080
            videoWidth:1920 videoHeight:1080 fps:30 dpi:160 gop:nil bitrate:nil
            touchInput:YES keyInput:NO mediaKeyInput:NO textInput:NO deviceType:4];
        OHCBKotlinByteArray *hash=[OHCBOwnerMediaProfile.shared commitmentProfile:profile];
        if(hash.size!=32)return nil;
        for(int32_t i=0;i<hash.size;i++)video->profile[i]=(uint8_t)[hash getIndex:i];
        ohc_native_binding binding={.video=*video};
        binding.launch.generation=video->generation;binding.launch.deadline=video->deadline;
        id<OHCNearbyNetwork> network=ohc_device_nearby_network_with_factory(&binding,
            ^id<OHCNearbyNetwork>(const ohc_native_binding *original) {return [snapshot selectForBinding:original];});
        int dir=demo_state_directory();
        if(dir<0)return nil;
        id<OHCBTrustStore> trust=ohc_owner_open_protected_trust(dir,group);
        close(dir);
        if(!trust || !network)return nil;
        return ohc_owner_configuration_from_local_controller(binding,asset.bytes,asset.length,
            OHC_DEMO_TIMEOUT_MS,trust,network,profile,[NSData dataWithBytes:video->profile length:32]);
    } @finally {
        volatile unsigned char *bytes=asset.mutableBytes;
        for(NSUInteger i=0;i<asset.length;i++)bytes[i]=0;
    }
}

static int test_hotspot_radio(const demo_owner_input *input) {
    const int64_t now=demo_now();
    if(input->network.state!=DEMO_NETWORK_UNSET || !input->video.generation || now<0 ||
       now>=input->video.deadline || !demo_parent_is(OHC_DEMO_GUARD) ||
       !demo_channel_live(OHC_DEMO_GUARD_FD))return 78;
    ohc_hotspot_radio radio;
    ohc_hotspot_radio_result stage;
    demo_radio_mode_failure detail;
    (void)ohc_hotspot_radio_read_diagnostic(&radio,&stage,&detail);
    const demo_owner_test_radio reply={.stage=stage,.sample=detail.sample,
        .rc=detail.ioctl_result,.query_errno=detail.error,.length=detail.length};
    return demo_write(OHC_DEMO_GUARD_FD,&reply,sizeof(reply),input->video.deadline)?74:0;
}

int main(int argc,char **argv) {
    (void)argv;
    @autoreleasepool {
        if(argc!=1 || !demo_parent_is(OHC_DEMO_GUARD))return 78;
        if(demo_configure_fd(3))return 78;
        demo_owner_input arrival={0};
        size_t used=0;
        int64_t deadline=demo_now()+3000;
        while(used<DEMO_OWNER_INPUT_WIRE_SIZE) {
            if(demo_poll(3,POLLIN,deadline)<=0)break;
            ssize_t n=read(3,(char *)&arrival+used,DEMO_OWNER_INPUT_WIRE_SIZE-used);
            if(n<0 && (errno==EAGAIN || errno==EINTR))continue;
            if(n<=0)break;
            used+=(size_t)n;
        }
        if(used!=DEMO_OWNER_INPUT_WIRE_SIZE || !demo_network_valid(&arrival.network)) {
            demo_network_wipe(&arrival.network);return 74;
        }
        if(arrival.hotspot_next_discovery==DEMO_OWNER_TEST_RADIO)return test_hotspot_radio(&arrival);
        demo_owner_boot boot={.video=arrival.video};
        OHCDemoHotspotDiscovery *discovery=nil;
        OHCScanOwnerConfiguration *config=nil;
        @try {
            if(arrival.hotspot_next_discovery>0 && arrival.network.state==DEMO_NETWORK_CONFIGURED)
                discovery=[[OHCDemoHotspotDiscovery alloc] initWithNext:arrival.hotspot_next_discovery deadline:boot.video.deadline];
            OHCDemoNetworkSnapshot *snapshot=[[OHCDemoNetworkSnapshot alloc] initWithInput:&arrival.network discovery:discovery];
            if(snapshot && (!arrival.hotspot_next_discovery || discovery))config=configuration(&boot.video,&boot.detail,snapshot);
        }
        @catch(__unused NSException *e) {boot.error=EPROTO;}
        @finally {demo_network_wipe(&arrival.network);}
        if(!config) {
            if(!boot.error)boot.error=ENXIO;
            (void)demo_write(3,&boot,sizeof(boot),demo_now()+1000);
            fputs("DEMO_OWNER_CONFIGURATION_FAILED receiver_or_trust_or_controller_unavailable\n",stderr);
            return 78;
        }
        OHCDemoLease *lease=[OHCDemoLease new];lease.guardFD=3;
        fe35_bridge_input input=config.input;
        OHCScanOwnerRuntime *runtime=[[OHCScanOwnerRuntime alloc] initWithConfig:config.receiver bridgeInput:&input lease:lease];
        fe35_bridge_input_wipe(&input,sizeof(input));
        __weak OHCScanOwnerRuntime *weak=runtime;
        void (^stopOriginal)(void)=^{[discovery stop];[weak stopOriginal];};
        OHCForegroundVideoPipe *pipe=[[OHCForegroundVideoPipe alloc] initWithDescriptor:5 binding:boot.video
            writer:YES sink:nil authorize:^BOOL(uint64_t g,int64_t d) {
                return g==boot.video.generation && d==boot.video.deadline && [lease live] && demo_now()<d;
            } revoke:^(uint64_t g) {(void)g;stopOriginal();}
            ownerQueue:dispatch_get_main_queue()
            result:^(uint64_t g,uint64_t u,uint64_t d,uint64_t e,BOOL terminal) {
                (void)g;(void)u;(void)d;(void)e;if(terminal)stopOriginal();
            }];
        OHCAppleSpeakerSink *speaker=[[OHCAppleSpeakerSink alloc] initWithGeneration:boot.video.generation];
        BOOL ready=runtime && pipe && speaker &&
            [runtime configureForegroundVideoAuthentication:config.authentication trust:config.trust
                network:config.network profile:config.profile profileCommitment:config.profileCommitment
                consumer:(id<OHCScanOwnerVideoConsumer>)pipe] &&
            [runtime configureSpeakerPlayback:speaker] &&
            [runtime startDemoGuardDescriptor:3 control:4 stack:6 binding:boot.video];
        boot.error=ready?0:EIO;
        if(demo_write(3,&boot,sizeof(boot),demo_now()+1000) || !ready)return 74;
        /* Keep both dispatch sources alive across the main event pump. */
        signal(SIGTERM,SIG_IGN);
        __attribute__((objc_precise_lifetime)) dispatch_source_t term=
            dispatch_source_create(DISPATCH_SOURCE_TYPE_SIGNAL,SIGTERM,0,dispatch_get_main_queue());
        dispatch_source_set_event_handler(term,stopOriginal);dispatch_resume(term);
        runtime.finished=^(fe35_scan_completion completion,BOOL delegated) {
            (void)delegated;
            [discovery stop];
            fprintf(stderr,"DEMO_OWNER_FINISHED returned=%d status=%d\n",completion.returned,completion.status);
            const uint32_t status=(uint32_t)completion.status;
            uint8_t report[DEMO_OWNER_RESULT_WIRE_SIZE]={
                DEMO_OWNER_RESULT_BYTE,
                (uint8_t)(([discovery firstDiscoveryProgress]<<1)|(completion.returned?1:0)),
                (uint8_t)(([discovery bridgeObservation]<<1)|(completion.cleanup_confirmed?1:0)),
                (uint8_t)(status>>24),(uint8_t)(status>>16),(uint8_t)(status>>8),(uint8_t)status
            };
            const demo_radio_mode_failure failure=demo_nearby_radio_failure();
            uint8_t *radio=report+DEMO_OWNER_RESULT_PREFIX_SIZE;
            radio[0]=failure.sample | (failure.channel_query?DEMO_OWNER_RADIO_CHANNEL_FLAG:0);
            demo_owner_result_put32(radio+1,(uint32_t)failure.ioctl_result);
            demo_owner_result_put32(radio+5,(uint32_t)failure.error);
            demo_owner_result_put32(radio+9,failure.length);
            (void)demo_write(OHC_DEMO_GUARD_FD,report,sizeof(report),demo_now()+250);
        };
        __attribute__((objc_precise_lifetime)) dispatch_source_t timer=
            dispatch_source_create(DISPATCH_SOURCE_TYPE_TIMER,0,0,dispatch_get_main_queue());
        dispatch_source_set_timer(timer,dispatch_time(DISPATCH_TIME_NOW,0),20*NSEC_PER_MSEC,NSEC_PER_MSEC);
        dispatch_source_set_event_handler(timer,^{
            if(![lease live] || demo_now()>=boot.video.deadline)stopOriginal();
            if([runtime originalCanExit]) {[discovery stop];[pipe close];exit(0);}
        });dispatch_resume(timer);
        [discovery startWaiting];
        demo_owner_run_main(discovery!=nil);
    }
}
