/* Read-only Darwin process ABI check. Never queries services or sockets. */
#define _DARWIN_C_SOURCE 1
#include "../theos/scan-owner/ScanTargetRecoveryFactsOS.h"
#include "../theos/scan-owner/ScanLeaseChannel.h"
#include "../theos/scan-owner/ScanNativeRecoveryCandidate.h"
#include <assert.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>
#include <stdlib.h>
bool ohc_native_fixed_apply(ohc_native_authority *a,ohc_native_effect effect) {
    (void)a;(void)effect;assert(0);return false;
}
ohc_native_child ohc_native_fixed_original_state(ohc_native_authority *a) {
    (void)a;assert(0);return OHC_N_CHILD_UNKNOWN;
}
static int compare_pid(const void *left,const void *right) {
    uint32_t a=*(const uint32_t *)left,b=*(const uint32_t *)right;
    return (a>b)-(a<b);
}
/* Report target-wide path visibility without emitting process names or PIDs.
 * The collector needs the same complete, stable census to establish absence. */
static int inventory_coverage(void) {
    uint32_t before[OHC_T_PID_LIMIT],after[OHC_T_PID_LIMIT];
    size_t count=0,later=0,resolved=0;bool init=false,unique=true;
    const int64_t end=ohc_lease_now()+2000;
    if(!ohc_t_os_pids(before,&count,end) || !count || count>=OHC_T_PID_LIMIT) {
        puts("SCAN_TARGET_INVENTORY_COVERAGE_UNKNOWN;ENUMERATION_DENIED;READ_ONLY");
        return 83;
    }
    qsort(before,count,sizeof(*before),compare_pid);
    for(size_t i=0;i<count;i++) {
        if(before[i]==1)init=true;
        if(!before[i] || (i && before[i]==before[i-1]))unique=false;
        char path[OHC_T_PATH_BYTES]={0};
        if(ohc_t_os_path(before[i],path,end) && path[0]=='/' &&
           memchr(path,0,sizeof(path)))resolved++;
    }
    bool stable=ohc_t_os_pids(after,&later,end) && later==count;
    if(stable) {
        qsort(after,later,sizeof(*after),compare_pid);
        stable=!memcmp(before,after,count*sizeof(*before));
    }
    bool complete=init && unique && stable && resolved==count;
    printf("SCAN_TARGET_INVENTORY_COVERAGE_%s;COUNT=%zu;RESOLVED=%zu;STABLE=%u;INIT=%u;UNIQUE=%u;READ_ONLY\n",
        complete?"OK":"UNKNOWN",count,resolved,(unsigned)stable,(unsigned)init,(unsigned)unique);
    return complete?0:83;
}
int main(int argc,char **argv) {
    if(argc==2 && !strcmp(argv[1],"--coverage"))return inventory_coverage();
    if(argc!=1)return 64;

    uint32_t pids[OHC_T_PID_LIMIT];size_t count=99;
    int64_t end=ohc_lease_now()+2000;
    if(geteuid()!=0) {
        assert(!ohc_t_os_pids(pids,&count,end) && count==0);
        puts("SCAN_TARGET_INVENTORY_NONROOT_DENIED;READ_ONLY");return 0;
    }
    assert(ohc_t_os_pids(pids,&count,end) && count && count<OHC_T_PID_LIMIT);
    bool found=false;
    for(size_t i=0;i<count;i++)if(pids[i]==(uint32_t)getpid())found=true;
    assert(found);
    char path[OHC_T_PATH_BYTES]={0};
    assert(ohc_t_os_path((uint32_t)getpid(),path,end) && path[0]=='/' && strlen(path)<sizeof(path));
    assert(!ohc_t_os_path(0,path,end));
    assert(!ohc_t_os_path((uint32_t)getpid(),path,ohc_lease_now()));
    count=99;
    assert(!ohc_t_os_pids(pids,&count,ohc_lease_now()) && count==0);
    puts("SCAN_TARGET_INVENTORY_ABI_OK;OPAQUE_BUFFERS;SELF_FOUND;EXPIRED_DENIED;READ_ONLY");
    return 0;
}
