#include "ScanPrivateStackChild.h"
#include "ScanLeaseChannel.h"
#include <string.h>
bool ohc_private_stack_child_identity(const ohc_private_stack_child *child,
    const uint8_t expected_code_hash[20],int64_t not_after,ohc_private_stack_peer_identity *out) {
    if(!out)return false;
    uint8_t code_hash[20]={0};
    if(expected_code_hash)memcpy(code_hash,expected_code_hash,sizeof(code_hash));
    *out=(ohc_private_stack_peer_identity){0};
    const int64_t before=ohc_lease_now();
    if(!expected_code_hash || !child || !child->attempted || !child->ready || child->pid<=0 || child->control<0 ||
       child->state!=OHC_R_RUNNING || !child->journal || !child->journal->writable || child->journal->failed ||
       child->journal->last.revoked || child->journal->last.stack_child!=OHC_R_RUNNING ||
       !child->journal->last.stack_session_inode || before<0 || before>=not_after ||
       not_after>child->journal->last.binding.launch.deadline)return false;
    ohc_private_stack_peer_identity identity={0};
    if(!ohc_private_stack_peer_identity_read(child->control,&identity) ||
       identity.token[5]!=(uint32_t)child->pid || memcmp(code_hash,identity.code_hash,sizeof(code_hash)))return false;
    const int64_t after=ohc_lease_now();
    if(after<before || after>=not_after)return false;
    *out=identity;return true;
}
