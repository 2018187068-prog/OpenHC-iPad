#ifdef OPENHC_MACH_ISSUER_DIAGNOSTIC
#include "IssuerDiagnostic.h"
int main(void) { return ohc_issuer_child_main(OHC_ISSUER_GUARD_ENTRY); }
#else
#include "ScanNativeRecoveryCandidate.h"
#include "ScanRecoveryJournal.h"
#include "ScanNativeLease.h"
#include "ScanOwnerConfigurationGate.h"
#include <stdio.h>
#ifdef __APPLE__
#include <signal.h>
#include <poll.h>
#include <unistd.h>
#include "ScanPrivateDescriptors.h"
#include "ScanLeaseChannel.h"
#include <time.h>
static int64_t now(void) {
    struct timespec t;if(clock_gettime(CLOCK_MONOTONIC,&t))return -1;
    return (int64_t)t.tv_sec*1000+t.tv_nsec/1000000;
}
#endif
int main(int argc,char **argv) {
    (void)argv;if(argc!=1)return 78;
    ohc_native_authority *a=ohc_native_authority_acquire();
#ifdef __APPLE__
    /* Establish exclusive wait custody before any spawn. An inherited ignored
     * SIGCHLD/NOCLDWAIT could auto-reap and make a stored PID recyclable. */
    struct sigaction childDisposition={0};childDisposition.sa_handler=SIG_DFL;
    sigemptyset(&childDisposition.sa_mask);
    if(sigaction(SIGCHLD,&childDisposition,NULL))return 79;
    ohc_native_candidate s={0};ohc_native_binding binding;int directory=-1,lease=-1;uint8_t incarnation[16]={0};
    ohc_recovery_journal journal={.directory=-1,.lock=-1,.file=-1};
    int64_t preflightAt,checkedAt;
    if(a && ohc_native_authority_binding(a,&binding) &&
       ohc_owner_configuration_preflight(a,&binding,(preflightAt=now())) &&
       (checkedAt=now())>=preflightAt && checkedAt<binding.launch.deadline &&
       ohc_native_authority_recovery(a,&directory,incarnation) && ohc_guard_incarnation_valid(incarnation) &&
       (lease=ohc_native_authority_lease_descriptor(a,false,now()))>5 &&
       ohc_private_connected_stream(lease)) {
        ohc_recovery_open_result opened=ohc_recovery_journal_open(&journal,directory,&binding,incarnation);
        if(opened!=OHC_R_FRESH || !ohc_native_fixed_attach_recovery(a,&journal)) {
            /* Prior original ownership is never overwritten after restart. A
             * FINALIZED record is historical status, not fresh native proof. */
            close(lease);ohc_recovery_journal_close(&journal);
            fputs("NATIVE_GUARD_DURABLE_OWNER_RETAINED_DENIED\n",stderr);return 79;
        }
        bool began=ohc_native_begin(&s,a,&journal.last.binding,journal.last.guard_incarnation,now);
        if(!ohc_native_fixed_checkpoint(a,&s) || !began) {
            (void)ohc_native_fixed_quiesce(a);
            close(lease);ohc_recovery_journal_close(&journal);return 79;
        }
        ohc_lease_guard channel={0};int64_t ownerStarted=-1;bool channelClosed=false;
        /* Independent actor owns sampling, original child wait and fixed
         * recovery, not the UI/worker's completion claims. Unknown evidence
         * stops effects and retains its unresolved durable fence. */
        while(s.state!=OHC_N_RESTORED && s.state!=OHC_N_UNRESOLVED) {
            int64_t tickNow=now();
            if(s.state==OHC_N_ACTIVE && ownerStarted<0)ownerStarted=tickNow;
            bool stop=false;
            if(!channelClosed && s.state==OHC_N_ACTIVE) {
                struct pollfd p={lease,POLLIN,0};int ready=poll(&p,1,0);
                if(ready<0)stop=true;
                if(ready>0) {
                    ohc_lease_frame frame;
                    if(!ohc_lease_read(lease,&frame,100))stop=true;
                    else {
                        bool accepted=ohc_native_lease_step(&channel,&binding,s.state,&frame,now(),&stop);
                        frame.op=accepted?OHC_L_OK:OHC_L_DENIED;frame.flags=0;frame.status=0;
                        if(!ohc_lease_write(lease,&frame,100))stop=true;
                    }
                }
                if((!channel.armed && tickNow-ownerStarted>=3000) || ohc_lease_overdue(&channel,tickNow))stop=true;
            }
            if(stop) {
                close(lease);lease=-1;channelClosed=true;
                (void)ohc_native_stop(&s,binding.launch.generation);
            }
            /* Recovery has its own finite budget; it never renews original
             * work. No endless wait on NOT_STARTED/unknown/reparented child. */
            if(tickNow<0 || (tickNow>=binding.launch.deadline &&
               tickNow-binding.launch.deadline>=60000)) {
                (void)ohc_native_stop(&s,binding.launch.generation);s.state=OHC_N_UNRESOLVED;
            } else (void)ohc_native_tick(&s,tickNow);
            if(!ohc_native_fixed_checkpoint(a,&s)) {s.state=OHC_N_UNRESOLVED;break;}
            struct timespec pause={0,20000000};(void)nanosleep(&pause,NULL);
        }
        if(s.state!=OHC_N_RESTORED)(void)ohc_native_fixed_quiesce(a);
        if(lease>=0)close(lease);
        ohc_recovery_journal_close(&journal);return s.state==OHC_N_RESTORED?0:79;
    }
    if(lease>=0)close(lease);
#else
    (void)a;
#endif
    fputs("NATIVE_GUARD_CANDIDATE_AUTHORITY_UNAVAILABLE_DENIED\n",stderr);return 78;
}
#endif
