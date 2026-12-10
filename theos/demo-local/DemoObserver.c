#include "DemoDarwin.h"
#include "DemoHotspotDiscovery.h"
#include "../scan-owner/ScanTargetRecoveryFacts.h"
#include "../scan-owner/ScanHotspotMIS.h"
#include <errno.h>
#include <fcntl.h>
#include <string.h>
#include <stdio.h>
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

int main(int argc, char **argv) {
    if(!demo_parent_is(OHC_DEMO_GUARD))return 78;
    if(argc==2 && !strcmp(argv[1],"--hotspot-sample"))return hotspot(false);
    if(argc==2 && !strcmp(argv[1],"--hotspot-off"))return hotspot(true);
    if(argc!=1)return 78;
    ohc_demo_bluetooth_sample sample;
    int result = ohc_target_demo_sample(&sample, demo_now() + 5000);
    if (demo_write(3, &result, sizeof(result), demo_now() + 1000) ||
        demo_write(3, &sample, sizeof(sample), demo_now() + 1000)) return 74;
    close(3);
    return result ? 1 : 0;
}
