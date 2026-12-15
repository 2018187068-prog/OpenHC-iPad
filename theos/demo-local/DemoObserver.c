#include "DemoDarwin.h"
#include "DemoHotspotDiscovery.h"
#include "DemoHotspotRecovery.h"
#include "DemoHotspotNetwork.h"
#include "../scan-owner/ScanTargetRecoveryFacts.h"
#include "../scan-owner/ScanHotspotMIS.h"
#include <errno.h>
#include <fcntl.h>
#include <ifaddrs.h>
#include <net/if.h>
#include <poll.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>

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

static demo_test_bridge test_bridge(void) {
    struct ifaddrs *head=NULL;
    if(getifaddrs(&head))return DEMO_TEST_BRIDGE_UNKNOWN;
    demo_test_bridge state=DEMO_TEST_BRIDGE_MISSING;
    for(const struct ifaddrs *it=head;it;it=it->ifa_next) {
        if(!it->ifa_name || strcmp(it->ifa_name,"bridge100"))continue;
        if(!(it->ifa_flags&IFF_UP)) {
            if(state==DEMO_TEST_BRIDGE_MISSING)state=DEMO_TEST_BRIDGE_DOWN;
        } else if(it->ifa_addr && it->ifa_addr->sa_family==AF_INET) {
            state=DEMO_TEST_BRIDGE_READY;
            break;
        } else state=DEMO_TEST_BRIDGE_NO_IPV4;
    }
    freeifaddrs(head);
    return state;
}

static int test_run(const ohc_hotspot_platform *mis,int64_t started,int64_t deadline) {
    int64_t discovery_at=started+DEMO_HOTSPOT_DISCOVERY_FIRST_MS, sample_at=started;
    uint8_t radio_stage=DEMO_TEST_RADIO_STAGE_UNSAMPLED;
    bool radio_sampled=false;
    for(;;) {
        demo_hotspot_discovery_pump();
        const int64_t now=demo_now();
        if(now<0)return 1;
        if(now>=deadline || !demo_channel_live(3))return 0;
        if(demo_hotspot_discovery_due(now,deadline,&discovery_at) && !demo_hotspot_discovery(true))return 1;
        if(now>=sample_at) {
            const ohc_hotspot_facts facts=mis->sample(mis->context);
            const demo_test_bridge bridge=test_bridge();
            if(!radio_sampled && facts.state==OHC_HOTSPOT_ON &&
               bridge==DEMO_TEST_BRIDGE_READY && demo_now()<deadline && demo_channel_live(3)) {
                ohc_hotspot_radio radio;
                ohc_hotspot_radio_result result=OHC_HOTSPOT_RADIO_OPEN_FAILED;
                (void)ohc_hotspot_radio_read_diagnostic(&radio,&result);
                radio_stage=(uint8_t)result;
                radio_sampled=true;
            }
            const demo_hotspot_test_status status={facts.state,bridge,radio_stage};
            const int64_t sampled=demo_now();
            if(sampled<0)return 1;
            if(sampled>=deadline || !demo_channel_live(3))return 0;
            const int64_t report_end=sampled+50<deadline?sampled+50:deadline;
            if(demo_write(3,&status,sizeof(status),report_end))return 1;
            radio_stage=DEMO_TEST_RADIO_STAGE_UNSAMPLED;
            sample_at=sampled+1000;
        }
        int64_t wake=demo_now()+50;
        if(discovery_at<wake)wake=discovery_at;
        if(sample_at<wake)wake=sample_at;
        if(deadline<wake)wake=deadline;
        const int ready=demo_poll(3,POLLIN,wake);
        if(ready)return ready>0?0:1;
    }
}

static int require_hotspot_off(const ohc_hotspot_platform *mis) {
    const ohc_hotspot_facts current=mis->sample(mis->context);
    if(current.state==OHC_HOTSPOT_OFF && current.bridge==OHC_HOTSPOT_BRIDGE_DOWN)return 0;
    return (current.state==OHC_HOTSPOT_UNKNOWN || current.bridge==OHC_HOTSPOT_BRIDGE_UNKNOWN)?EAGAIN:EBUSY;
}

/* No credentials or phone-facing configuration cross this channel. Guard
 * sends the session deadline only after recording OFF-baseline custody. */
static int prepare_hotspot(bool test) {
    if(fcntl(4,F_GETFD)<0 || fcntl(5,F_GETFD)<0)return 78;
    ohc_hotspot_platform mis;
    ohc_hotspot_facts baseline={0};
    int result=0;
    if(!ohc_hotspot_mis_platform(&mis))result=ENOTSUP;
    else baseline=mis.sample(mis.context);
    const int64_t input_end=demo_now()+500;
    if(demo_write(3,&result,sizeof(result),input_end) ||
       demo_write(3,&baseline,sizeof(baseline),input_end))return 74;
    if(test) {
        const demo_hotspot_test_status status={baseline.state,result?DEMO_TEST_BRIDGE_UNKNOWN:test_bridge(),DEMO_TEST_RADIO_STAGE_UNSAMPLED};
        if(demo_write(3,&status,sizeof(status),input_end))return 74;
    }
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
        result=require_hotspot_off(&mis);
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
    /* Verify custody again after the durable grant, before touching the radio. */
    if(!result)result=require_hotspot_off(&mis);
    /* Stop may have arrived while the ownership sample was in flight. */
    if(!result && (demo_now()>=deadline || !demo_channel_live(3)))result=ECANCELED;
    bool disassociate_attempted=false;
    if(!result) {
        const bool available=demo_hotspot_disassociate_current_network(&disassociate_attempted);
        if(test && !available)result=ENOTSUP;
        else result=require_hotspot_off(&mis); /* The radio change can expose a new external hotspot. */
    }
    uint8_t on_attempted=0;
    if(!result && (demo_now()>=deadline || !demo_channel_live(3)))result=ECANCELED;
    if(!result) {
        on_attempted=1;
        if(!mis.request(mis.context,OHC_HOTSPOT_ON))result=EIO;
    }
    int64_t started=-1;
    if(!result) {
        started=demo_now();
        if(started<0 || started>=deadline)result=ETIMEDOUT;
        else if(!demo_channel_live(3))result=ECANCELED;
        else if(!test && !demo_hotspot_discovery(true))result=EIO;
    }
    if(demo_now()>=deadline)result=ETIMEDOUT;
    const uint8_t disassociate=disassociate_attempted;
    if(demo_write(3,&on_attempted,sizeof(on_attempted),deadline) ||
       (test && demo_write(3,&disassociate,sizeof(disassociate),deadline)) ||
       demo_write(3,&result,sizeof(result),deadline))return 74;
    if(test && !result)return test_run(&mis,started,deadline);
    return result?1:0;
}

int main(int argc, char **argv) {
    if(!demo_parent_is(OHC_DEMO_GUARD))return 78;
    if(argc==2 && !strcmp(argv[1],"--hotspot-sample"))return hotspot(false);
    if(argc==2 && !strcmp(argv[1],"--hotspot-off"))return hotspot(true);
    if(argc==2 && !strcmp(argv[1],"--hotspot-prepare"))return prepare_hotspot(false);
    if(argc==2 && !strcmp(argv[1],"--hotspot-test"))return prepare_hotspot(true);
    if(argc!=1)return 78;
    ohc_demo_bluetooth_sample sample;
    int result = ohc_target_demo_sample(&sample, demo_now() + 5000);
    if (demo_write(3, &result, sizeof(result), demo_now() + 1000) ||
        demo_write(3, &sample, sizeof(sample), demo_now() + 1000)) return 74;
    close(3);
    return result ? 1 : 0;
}
