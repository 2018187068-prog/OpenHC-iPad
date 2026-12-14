#include "DemoDarwin.h"
#include "DemoHotspotDiscovery.h"
#include "DemoHotspotNetwork.h"
#include "DemoHotspotRecovery.h"
#include "../scan-owner/ScanTargetRecoveryFacts.h"
#include "../scan-owner/ScanHotspotMIS.h"
#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <string.h>
#include <stdio.h>
#include <unistd.h>
#ifdef __APPLE__
#include <CoreFoundation/CoreFoundation.h>
#endif

/* Private, fixed operations of the installed Guard. Keep both exclusion
 * locks alive across a Guard crash until the isolated MIS call is done. */
static int hotspot(bool revoke) {
    if(fcntl(4,F_GETFD)<0 || fcntl(5,F_GETFD)<0)return 78;
    ohc_hotspot_facts facts={0};
    ohc_hotspot_platform mis;
    int result=0;
    if(!ohc_hotspot_mis_platform(&mis))result=ENOTSUP;
    else if(revoke) {
        (void)demo_hotspot_discovery(false);
        if(!mis.request(mis.context,OHC_HOTSPOT_OFF))result=EIO;
    } else facts=mis.sample(mis.context);
    int64_t end=demo_now()+500;
    if(demo_write(3,&result,sizeof(result),end) || (!revoke && demo_write(3,&facts,sizeof(facts),end)))return 74;
    return result?1:0;
}

/* No credentials or phone-facing configuration cross this channel. Guard
 * sends the session deadline only after recording OFF-baseline custody. */
static int prepare_hotspot(void) {
    if(fcntl(4,F_GETFD)<0 || fcntl(5,F_GETFD)<0)return 78;
    ohc_hotspot_platform mis;
    ohc_hotspot_facts baseline={0};
    int result=0;
    if(!ohc_hotspot_mis_platform(&mis))result=ENOTSUP;
    else baseline=mis.sample(mis.context);
    const int64_t input_end=demo_now()+500;
    if(demo_write(3,&result,sizeof(result),input_end) ||
       demo_write(3,&baseline,sizeof(baseline),input_end))return 74;
    if(result)return 1;
    if(baseline.state!=OHC_HOTSPOT_OFF || baseline.bridge!=OHC_HOTSPOT_BRIDGE_DOWN)return 0;
    int64_t deadline=0;
    for(size_t used=0;used<sizeof(deadline);) {
        if(demo_now()>=input_end || demo_poll(3,POLLIN,input_end)<=0)return 74;
        ssize_t n=read(3,(char *)&deadline+used,sizeof(deadline)-used);
        if(n==0)return 0;
        if(n<0 && (errno==EINTR || errno==EAGAIN || errno==EWOULDBLOCK))continue;
        if(n<=0)return 74;
        used+=(size_t)n;
    }
    const int64_t now=demo_now();
    if(now<0 || deadline<=now)result=ETIMEDOUT;
    else if(!demo_hotspot_discovery_available())result=ENOTSUP;
    else if(demo_now()>=deadline)result=ETIMEDOUT;
    else if(!demo_channel_live(3))result=ECANCELED;
    if(!result) {
        /* The first sample predates Guard journaling and discovery startup.
         * Recheck now so a newly appeared hotspot is never adopted as ours. */
        const ohc_hotspot_facts current=mis.sample(mis.context);
        if(current.state!=OHC_HOTSPOT_OFF || current.bridge!=OHC_HOTSPOT_BRIDGE_DOWN)
            result=(current.state==OHC_HOTSPOT_UNKNOWN || current.bridge==OHC_HOTSPOT_BRIDGE_UNKNOWN)?EAGAIN:EBUSY;
    }
    if(result) {
        const uint8_t failed=DEMO_HOTSPOT_RESULT_BYTE;
        const int64_t report_end=demo_now()+500;
        if(demo_write(3,&failed,sizeof(failed),report_end) ||
           demo_write(3,&result,sizeof(result),report_end))return 74;
        return 1;
    }
    const uint8_t request=DEMO_HOTSPOT_ON_INTENT_BYTE;
    uint8_t granted=0;
    if(demo_write(3,&request,sizeof(request),deadline) ||
       demo_poll(3,POLLIN,deadline)<=0 ||
       read(3,&granted,sizeof(granted))!=(ssize_t)sizeof(granted) || granted!=1)
        return 74;
    if(!result && (demo_now()>=deadline || !demo_channel_live(3)))result=ECANCELED;
    if(!result) {
        /* The durable grant can also take time. This sample is adjacent to
         * ON, after all initialization and IPC, with no intervening effects. */
        const ohc_hotspot_facts current=mis.sample(mis.context);
        if(current.state!=OHC_HOTSPOT_OFF || current.bridge!=OHC_HOTSPOT_BRIDGE_DOWN)
            result=(current.state==OHC_HOTSPOT_UNKNOWN || current.bridge==OHC_HOTSPOT_BRIDGE_UNKNOWN)?EAGAIN:EBUSY;
    }
    uint8_t on_attempted=0;
    if(!result && (demo_now()>=deadline || !demo_channel_live(3)))result=ECANCELED;
    if(!result) {
        on_attempted=1;
        if(!mis.request(mis.context,OHC_HOTSPOT_ON))result=EIO;
    }
    bool first=true;
    int64_t scheduled=demo_now()+800;
    while(!result) {
        const int64_t tick=demo_now();
        if(tick<0 || tick>=deadline) {result=ETIMEDOUT;break;}
        if(!demo_channel_live(3)) {result=ECANCELED;break;}
        if(demo_hotspot_discovery_due(false,tick,deadline,&scheduled,&first) && !demo_hotspot_discovery(true)) {
            result=EIO;break;
        }
        const ohc_hotspot_facts facts=mis.sample(mis.context);
        if(facts.state==OHC_HOTSPOT_ON && facts.bridge==OHC_HOTSPOT_BRIDGE_UP)break;
        const int64_t left=deadline-demo_now();
        if(left>0) {
#ifdef __APPLE__
            (void)CFRunLoopRunInMode(kCFRunLoopDefaultMode,0,true);
#endif
            (void)demo_poll(3,POLLIN,demo_now()+(left<50?left:50));
        }
    }
    if(demo_now()>=deadline)result=ETIMEDOUT;
    if(demo_write(3,&on_attempted,sizeof(on_attempted),deadline) ||
       demo_write(3,&result,sizeof(result),deadline))return 74;
    return result?1:0;
}

int main(int argc, char **argv) {
    if(!demo_parent_is(OHC_DEMO_GUARD))return 78;
    if(argc==2 && !strcmp(argv[1],"--hotspot-sample"))return hotspot(false);
    if(argc==2 && !strcmp(argv[1],"--hotspot-off"))return hotspot(true);
    if(argc==2 && !strcmp(argv[1],"--hotspot-prepare"))return prepare_hotspot();
    if(argc!=1)return 78;
    ohc_demo_bluetooth_sample sample;
    int result = ohc_target_demo_sample(&sample, demo_now() + 5000);
    if (demo_write(3, &result, sizeof(result), demo_now() + 1000) ||
        demo_write(3, &sample, sizeof(sample), demo_now() + 1000)) return 74;
    close(3);
    return result ? 1 : 0;
}
