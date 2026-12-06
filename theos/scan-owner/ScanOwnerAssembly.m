#import "ScanOwnerConfiguration.h"
#import "ScanProcessLeaseAdapter.h"
#import "OHCForegroundVideoPipe.h"
#import "../OHCAppleSpeakerSink.h"
#include <string.h>
#include <unistd.h>
OHCScanOwnerRuntime *ohc_owner_assemble(ohc_native_authority *a,int control,int media,int lease) {
    OHCScanOwnerRuntime *runtime=nil;OHCForegroundVideoPipe *pipe=nil;
    OHCScanProcessLeaseAdapter *adapter=nil;
    ohc_native_binding binding;ohc_owner_peer peer;int originalLease=lease;
    fe35_bridge_input input={0};
    @try {
        if(!ohc_native_authority_binding(a,&binding) ||
           !ohc_owner_original_peer(a,&binding,control,media,lease,ohc_lease_now(),&peer))goto done;
        OHCScanOwnerConfiguration *config=ohc_owner_configuration_take(a,&binding,ohc_lease_now(),&input);
        if(!config)goto done;
        if(!ohc_owner_original_peer(a,&binding,control,media,lease,ohc_lease_now(),&peer))goto done;
        int leaseSource=lease;lease=-1;
        adapter=[[OHCScanProcessLeaseAdapter alloc] initOriginalDescriptor:leaseSource authority:a
            binding:binding control:control media:media runDirectory:config.runDirectory];
        if(!adapter)goto done;
        runtime=[[OHCScanOwnerRuntime alloc] initWithConfig:config.receiver bridgeInput:&input lease:adapter];
        if(!runtime)goto done;
        __weak OHCScanOwnerRuntime *weak=runtime;
        int originalControl=control,originalMedia=media;
        dispatch_queue_t results=dispatch_queue_create("org.openhc.owner-assembly.results",DISPATCH_QUEUE_SERIAL);
        int mediaSource=media;media=-1;
        pipe=[[OHCForegroundVideoPipe alloc] initWithDescriptor:mediaSource binding:binding.video writer:YES sink:nil
            authorize:^BOOL(uint64_t generation,int64_t deadline) {
                ohc_owner_peer fresh;
                return generation==binding.launch.generation && deadline==binding.launch.deadline &&
                    ohc_owner_original_peer(a,&binding,originalControl,originalMedia,originalLease,ohc_lease_now(),&fresh);
            } revoke:^(uint64_t generation) {
                if(generation==binding.launch.generation)[weak stopOriginal];
            } ownerQueue:results result:^(uint64_t generation,uint64_t units,uint64_t decoded,uint64_t enqueued,BOOL terminal) {
                (void)units;(void)decoded;(void)enqueued;
                if(terminal && generation==binding.launch.generation)[weak stopOriginal];
            }];
        if(!pipe) {runtime=nil;goto done;}
        if(![runtime configureForegroundVideoAuthentication:config.authentication trust:config.trust
                network:config.network profile:config.profile profileCommitment:config.profileCommitment
                consumer:(id<OHCScanOwnerVideoConsumer>)pipe]) {runtime=nil;goto done;}
        /* Match the original common generation. Discovery stays disabled unless
         * the issuer's network adapter can authorize the dedicated audio socket. */
        if([config.network respondsToSelector:@selector(permitsSpeakerSocket:generation:deadline:ticket:dataSessionId:listener:accepted:)]) {
            OHCAppleSpeakerSink *speaker=[[OHCAppleSpeakerSink alloc] initWithGeneration:binding.launch.generation];
            if(!speaker || ![runtime configureSpeakerPlayback:speaker]) {runtime=nil;goto done;}
        }
        int controlSource=control;control=-1;
        BOOL started=[runtime startOriginalAuthority:a binding:binding control:controlSource
            media:originalMedia lease:originalLease];
        if(!started)runtime=nil;
    } @catch(__unused NSException *exception) {runtime=nil;}
done:
    if(!runtime)[pipe close];
    if(control>=0)close(control);
    if(media>=0 && media!=control)close(media);
    if(lease>=0 && lease!=control && lease!=media)close(lease);
    volatile unsigned char *bytes=(volatile unsigned char *)&input;
    for(size_t i=0;i<sizeof(input);i++)bytes[i]=0;
    return runtime;
}
