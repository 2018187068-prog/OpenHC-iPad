/* Read-only Darwin process ABI check. Never queries services or sockets. */
#define _DARWIN_C_SOURCE 1
#include "../theos/scan-owner/ScanTargetRecoveryFactsOS.h"
#include "../theos/scan-owner/ScanLeaseChannel.h"
#include "../theos/scan-owner/ScanNativeRecoveryCandidate.h"
#include <assert.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>
bool ohc_native_fixed_apply(ohc_native_authority *a,ohc_native_effect effect) {
    (void)a;(void)effect;assert(0);return false;
}
ohc_native_child ohc_native_fixed_original_state(ohc_native_authority *a) {
    (void)a;assert(0);return OHC_N_CHILD_UNKNOWN;
}
int main(void) {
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
