/* Read-only Darwin process ABI check. Never queries services or sockets. */
#define _DARWIN_C_SOURCE 1
#include "../theos/scan-owner/ScanTargetRecoveryFactsOS.h"
#include "../theos/scan-owner/ScanLeaseChannel.h"
#include <assert.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>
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
