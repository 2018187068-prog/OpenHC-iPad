#define _DARWIN_C_SOURCE 1
#ifdef OPENHC_MACH_ISSUER_DIAGNOSTIC
#include "IssuerDiagnostic.h"
int main(void) { return ohc_issuer_child_main(OHC_ISSUER_LAUNCHER_ENTRY); }
#else
#include "ScanNativeRecoveryCandidate.h"
#include "ScanNativeFixedCandidate.h"
#include <stdio.h>
#ifdef OHC_FIXED_LAUNCHER_EXEC_CUSTODY
#include "ScanFixedLauncherCustody.h"
#include "ScanRecoveryJournal.h"
#include "../mach-receipt-candidate/StartTrustPolicy.h"
#include <fcntl.h>
#include <inttypes.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

static int run_maintenance(const char *action) {
    const bool stage=!strcmp(action,"--maintenance-stage");
    const bool rollback=!strcmp(action,"--maintenance-rollback");
    if(geteuid()!=0)return 78;
    if(!stage && !rollback) {
        ohc_start_trust_policy policy;
        char boot[37];uint64_t now;
        if(strcmp(action,"--maintenance-clock") || !ohc_start_trust_policy_load(&policy) ||
           !ohc_start_maintenance_clock(boot,&now))return 78;
        printf("BOOT=%s MONOTONIC_MS=%" PRIu64 " POLICY_SHA256=",boot,now);
        for(size_t i=0;i<sizeof(policy.signed_body_digest);i++)printf("%02x",policy.signed_body_digest[i]);
        putchar('\n');
        return 0;
    }
    uint8_t ticket[OHC_START_MAINTENANCE_MAX+1];size_t length=0;
    ohc_start_trust_policy policy;
    if(stage) {
        struct stat input;
        /* The caller passes a fixed regular file on stdin, not a device IPC. */
        if(fstat(STDIN_FILENO,&input) || !S_ISREG(input.st_mode) || input.st_size<=0 ||
           input.st_size>OHC_START_MAINTENANCE_MAX || !ohc_start_trust_policy_load(&policy))return 78;
        length=fread(ticket,1,sizeof(ticket),stdin);
        if(ferror(stdin) || length!=(size_t)input.st_size)return 78;
    }
    const int db=open("/var/jb/var/db",O_RDONLY|O_DIRECTORY|O_NOFOLLOW|O_CLOEXEC);
    if(db<0)return 78;
    const int root=ohc_recovery_open_start_root(db);
    close(db);
    if(root<0)return 78;
    const int lock=ohc_recovery_start_lock(root);
    bool ok=false;
    if(lock>=0) {
        ok=stage?ohc_recovery_maintenance_stage(root,lock,ticket,length,
            ohc_start_trust_maintenance_verify,&policy):ohc_recovery_maintenance_rollback(root,lock);
        close(lock);
    }
    close(root);
    return ok?0:78;
}
#endif
int main(int argc,char **argv) {
#ifdef OHC_FIXED_LAUNCHER_EXEC_CUSTODY
    if(argc==2)return run_maintenance(argv[1]);
#else
    (void)argv;
#endif
    if(argc!=1)return 78;
#ifdef OHC_FIXED_LAUNCHER_EXEC_CUSTODY
    if(ohc_fixed_launcher_run_exec_custody())return 0;
#else
    ohc_native_authority *a=ohc_native_authority_acquire();
#ifdef OHC_FIXED_LAUNCHER_FOREGROUND
    if(a && ohc_native_fixed_run_launcher(a))return 0;
#else
    if(a && ohc_native_fixed_launch_guard(a))return 0;
#endif
#endif
    fputs("NATIVE_LAUNCH_CANDIDATE_AUTHORITY_UNAVAILABLE_DENIED\n",stderr);return 78;
}
#endif
