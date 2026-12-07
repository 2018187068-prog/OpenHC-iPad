#define _DARWIN_C_SOURCE 1
#include "ScanPrivateStackIssuer.h"
#include "../mach-receipt-candidate/StartTrustPolicy.h"
#include "ScanRecoveryJournal.h"
#include <errno.h>
#include <string.h>
#include <sys/socket.h>

static bool issuer_live(ohc_native_authority *a,ohc_start_role_issuer *issuer,const ohc_start_role_pin *pin) {
    return ohc_start_role_issuer_pinned(issuer,a,pin) && ohc_start_role_issuer_refresh(issuer);
}

/* The Launcher only receives a one-byte turn and obtains identity from the
 * kernel. Guard independently checks its waitable direct child on FD3 before
 * it permits transport, so a matching executable alone cannot activate. */
bool ohc_stack_issuer_launch_turn(int fd,int directory,const ohc_stack_issuer_offer *original,
    const ohc_start_trust_policy *policy,ohc_native_authority *a,ohc_start_role_issuer *issuer,bool *issued) {
    char turn=0;
    const ssize_t n=recv(fd,&turn,1,MSG_DONTWAIT);
    if(n<0 && (errno==EAGAIN || errno==EWOULDBLOCK || errno==EINTR))return true;
    if(*issued)return false;
    *issued=true;
    ohc_stack_issuer_offer offer=*original;
    const ohc_start_role_pin *pin=&offer.roles.transaction;
    ohc_recovery_record journal;
    const int64_t now=ohc_lease_now(),deadline=pin->binding.launch.deadline;
    if(n!=1 || turn!=OHC_STACK_ISSUER_REQUEST || now<0 || now>=deadline || !issuer_live(a,issuer,pin) ||
       !ohc_private_stack_peer_identity_read(fd,&offer.roles.daemon) || offer.roles.daemon.token[1]!=0 ||
       memcmp(offer.roles.daemon.code_hash,policy->hash[OHC_START_BTDAEMON],OHC_START_CDHASH_SIZE) ||
       !ohc_private_stack_identity_direct_child(&offer.roles.daemon,&offer.roles.guard) ||
       !ohc_recovery_journal_read_bound(directory,&pin->binding,pin->guard,&journal) ||
       journal.state!=OHC_N_RELEASE_STACK || journal.intent!=OHC_N_LOAD_STACK+1 || journal.revoked ||
       journal.stack_child!=OHC_R_RUNNING || !journal.stack_transport_blocked ||
       journal.stack_session_device!=offer.session.device || journal.stack_session_inode!=offer.session.inode ||
       !ohc_private_stack_peer_identity_matches(fd,&offer.roles.daemon) || !issuer_live(a,issuer,pin))return false;
    const int64_t end=deadline-now>1000?now+1000:deadline;
    return ohc_stack_issuer_write(fd,&offer,sizeof(offer),end);
}
