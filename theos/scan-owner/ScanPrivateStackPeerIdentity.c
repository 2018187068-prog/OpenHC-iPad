#include "ScanPrivateStackPeerIdentity.h"
#include <limits.h>
#include <string.h>
bool ohc_private_stack_peer_identity_valid(const ohc_private_stack_peer_identity *identity) {
    if(!identity || !identity->token[5] || identity->token[5]>INT32_MAX || !identity->token[7])return false;
    uint8_t any=0;
    for(unsigned i=0;i<sizeof(identity->code_hash);i++)any|=identity->code_hash[i];
    return any!=0;
}
bool ohc_private_stack_peer_identity_equal(const ohc_private_stack_peer_identity *a,
    const ohc_private_stack_peer_identity *b) {
    return ohc_private_stack_peer_identity_valid(a) && ohc_private_stack_peer_identity_valid(b) &&
        !memcmp(a->token,b->token,sizeof(a->token)) &&
        !memcmp(a->code_hash,b->code_hash,sizeof(a->code_hash));
}
bool ohc_private_stack_peer_identity_matches(int fd,void *expected_identity) {
    const ohc_private_stack_peer_identity *expected=expected_identity;
    ohc_private_stack_peer_identity actual={0};
    return fd>=0 && ohc_private_stack_peer_identity_valid(expected) &&
        ohc_private_stack_peer_identity_read(fd,&actual) &&
        ohc_private_stack_peer_identity_equal(expected,&actual);
}
