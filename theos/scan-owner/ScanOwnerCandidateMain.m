#import "ScanOwnerConfiguration.h"
#include "ScanLeaseChannel.h"
#ifdef OHC_OWNER_REQUIRE_PRIVATE_RELEASE
#include "ScanOwnerExecRelease.h"
#include "ScanOwnerExecConfig.h"
#endif
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <unistd.h>
int main(int argc,char **argv) {
    (void)argv;
    @autoreleasepool {
        if(argc!=1) {
            close(3);close(4);close(5);
#ifdef OHC_OWNER_REQUIRE_PRIVATE_RELEASE
            close(OHC_OWNER_EXEC_RELEASE_FD);
#endif
            return 78;
        }
#ifdef OHC_OWNER_REQUIRE_PRIVATE_RELEASE
        ohc_native_authority *authority=ohc_device_owner_import(OHC_OWNER_EXEC_RELEASE_FD);
        if(!authority) {
            close(3);close(4);close(5);return 78;
        }
#else
        ohc_native_authority *authority=ohc_native_authority_acquire();
#endif
        OHCScanOwnerRuntime *runtime=ohc_owner_assemble(authority,3,4,5);
#ifdef OHC_OWNER_REQUIRE_PRIVATE_RELEASE
        if(!runtime)ohc_device_owner_custody_close();
#endif
        if(!runtime) {fputs("OWNER_ASSEMBLY_MISSING_OR_UNTRUSTED_DENIED\n",stderr);return 78;}
        ohc_native_binding binding;
        if(!ohc_native_authority_binding(authority,&binding))return 79;
        /* TERM requests existing worker cleanup; the independent guard retains
         * its wait relation and may KILL after its fixed grace. No PID adoption. */
        signal(SIGTERM,SIG_IGN);signal(SIGINT,SIG_IGN);
        dispatch_source_t term=dispatch_source_create(DISPATCH_SOURCE_TYPE_SIGNAL,SIGTERM,0,dispatch_get_main_queue());
        dispatch_source_t interrupt=dispatch_source_create(DISPATCH_SOURCE_TYPE_SIGNAL,SIGINT,0,dispatch_get_main_queue());
        dispatch_source_set_event_handler(term,^{[runtime stopOriginal];});dispatch_resume(term);
        dispatch_source_set_event_handler(interrupt,^{[runtime stopOriginal];});dispatch_resume(interrupt);
        dispatch_source_t timer=dispatch_source_create(DISPATCH_SOURCE_TYPE_TIMER,0,0,dispatch_get_main_queue());
        dispatch_source_set_timer(timer,dispatch_time(DISPATCH_TIME_NOW,0),20*NSEC_PER_MSEC,NSEC_PER_MSEC);
        dispatch_source_set_event_handler(timer,^{
            int64_t now=ohc_lease_now();
            if(now<0 || now>=binding.launch.deadline)[runtime stopOriginal];
            if([runtime originalCanExit] || now<0 ||
               (now>=binding.launch.deadline && now-binding.launch.deadline>=3000)) {
                /* Exit is handoff, NOT a RESTORED result. Native guard must
                 * waitpid this exact child then satisfy all recovery gates. */
                fputs("OWNER_EXECUTION_ENDED_RECOVERY_REMAINS_WITH_GUARD\n",stderr);exit(79);
            }
        });dispatch_resume(timer);
        dispatch_main();
    }
}
