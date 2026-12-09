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
#include "ScanDevicePrivateStackRoot.h"
#include "ScanLeaseChannel.h"
#include "ScanTargetRecoveryFacts.h"
#include "../mach-receipt-candidate/StartTrustPolicy.h"
#include <fcntl.h>
#include <inttypes.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

typedef struct {
    ohc_start_trust_policy old_policy;
    const uint8_t *authorization;
    size_t length;
} preservation_context;

static ohc_start_maintenance_status verify_prior(const void *opaque,const uint8_t *ticket,size_t n,
    const uint8_t *journal,size_t journal_n) {
    const preservation_context *context=opaque;
    return ohc_start_trust_maintenance_verify(&context->old_policy,ticket,n,journal,journal_n);
}

static bool authorize_preservation(const void *opaque,const uint8_t *ticket,size_t n) {
    const preservation_context *context=opaque;
    return ohc_start_trust_preservation_verify(context->authorization,context->length,ticket,n);
}

static bool reservation_idle(void) {
    const int64_t now=ohc_lease_now();
    return now>=0 && now<=INT64_MAX-3000 && ohc_target_reservation_idle(now+3000);
}

static bool arm_retry_idle(ohc_native_presence baseline) {
    const int64_t now=ohc_lease_now();
    return now>=0 && now<=INT64_MAX-12000 && ohc_target_reservation_idle_with_baseline(now+12000,baseline);
}

static bool post_release_idle(ohc_native_presence baseline) {
    return baseline==OHC_N_PRESENT && ohc_device_stack_post_release_ready() &&
        arm_retry_idle(baseline) && ohc_device_stack_post_release_ready();
}

static uint64_t read_u64(const uint8_t *bytes) {
    uint64_t value=0;
    for(size_t i=0;i<8;i++)value=(value<<8)|bytes[i];
    return value;
}

static void decode_preservation_pins(const uint8_t *bytes,ohc_empty_reservation_pins *pins) {
    pins->recovery_device=read_u64(bytes+40);
    pins->recovery_inode=read_u64(bytes+48);
    pins->session_device=read_u64(bytes+56);
    pins->session_inode=read_u64(bytes+64);
    memcpy(pins->session,bytes+72,sizeof(pins->session));
}

static int run_maintenance(const char *action) {
    const bool stage=!strcmp(action,"--maintenance-stage");
    const bool migrate=!strcmp(action,"--maintenance-migrate");
    const bool preserve=!strcmp(action,"--maintenance-preserve-empty");
    const bool arm_retry=!strcmp(action,"--maintenance-retry-arm");
    const bool post_release=!strcmp(action,"--maintenance-retry-post-release");
    const bool rollback=!strcmp(action,"--maintenance-rollback");
    if(geteuid()!=0)return 78;
    if(!stage && !migrate && !rollback && !preserve && !arm_retry && !post_release) {
        ohc_start_trust_policy policy;
        char boot[37];uint64_t now;
        if(strcmp(action,"--maintenance-clock") || !ohc_start_trust_policy_load(&policy) ||
           !ohc_start_maintenance_clock(boot,&now))return 78;
        printf("BOOT=%s MONOTONIC_MS=%" PRIu64 " POLICY_SHA256=",boot,now);
        for(size_t i=0;i<sizeof(policy.signed_body_digest);i++)printf("%02x",policy.signed_body_digest[i]);
        putchar('\n');
        return 0;
    }
    uint8_t input_bytes[2+OHC_START_POLICY_MAX_SIZE+OHC_START_MAINTENANCE_MAX+1];
    const uint8_t *ticket=input_bytes;
    size_t length=0;
    ohc_start_trust_policy policy,old_policy;
    if(stage || migrate || preserve || arm_retry || post_release) {
        struct stat input;
        if(fstat(STDIN_FILENO,&input) || !S_ISREG(input.st_mode) || input.st_size<=0 ||
           input.st_size>=(off_t)sizeof(input_bytes) || !ohc_start_trust_policy_load(&policy))return 78;
        length=fread(input_bytes,1,sizeof(input_bytes),stdin);
        if(ferror(stdin) || length!=(size_t)input.st_size)return 78;
        if(migrate || preserve) {
            if(length<2)return 78;
            const size_t old_length=((size_t)input_bytes[0]<<8)|input_bytes[1];
            if(old_length>OHC_START_POLICY_MAX_SIZE || old_length+2>=length ||
               !ohc_start_trust_policy_verify(input_bytes+2,old_length,&old_policy))return 78;
            ticket=input_bytes+2+old_length;
            length-=2+old_length;
        }
        if(preserve?(length<OHC_PRESERVE_BODY_SIZE+8 || length>OHC_PRESERVE_MAX_SIZE):
           length>OHC_START_MAINTENANCE_MAX)return 78;
    }
    const int db=open("/var/jb/var/db",O_RDONLY|O_DIRECTORY|O_NOFOLLOW|O_CLOEXEC);
    if(db<0)return 78;
    const int root=ohc_recovery_open_start_root(db);
    close(db);
    if(root<0)return 78;
    const int lock=ohc_recovery_start_lock(root);
    bool ok=false;
    if(lock>=0) {
        if(stage)ok=ohc_recovery_maintenance_stage(root,lock,ticket,length,
            ohc_start_trust_maintenance_verify,&policy);
        else if(migrate)ok=ohc_recovery_maintenance_migrate(root,lock,ticket,length,
            ohc_start_trust_maintenance_verify,&old_policy,&policy);
        else if(post_release)ok=ohc_recovery_post_release_stage(root,lock,ticket,length,
            ohc_start_trust_post_release_verify,&policy,post_release_idle);
        else if(arm_retry)ok=ohc_recovery_arm_retry_stage(root,lock,ticket,length,
            ohc_start_trust_arm_retry_verify,&policy,arm_retry_idle);
        else if(preserve) {
            preservation_context context={old_policy,ticket,length};
            ohc_empty_reservation_pins pins;
            decode_preservation_pins(ticket,&pins);
            const int stack=ohc_device_stack_open_root(false,OHC_STACK_MAINTENANCE);
            const int archive=stack>=0?ohc_device_stack_open_preservation_archive():-1;
            if(archive>=0)ok=ohc_recovery_maintenance_preserve_empty(root,lock,stack,archive,&pins,
                verify_prior,authorize_preservation,&context,reservation_idle);
            if(stack>=0)close(stack);
            if(archive>=0)close(archive);
        } else ok=ohc_recovery_maintenance_rollback(root,lock);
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
