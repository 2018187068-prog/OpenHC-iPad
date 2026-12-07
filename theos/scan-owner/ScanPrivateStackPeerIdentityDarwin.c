#define _POSIX_C_SOURCE 200809L
#define _DARWIN_C_SOURCE 1
#include "ScanPrivateStackPeerIdentity.h"
#include <string.h>
#include <time.h>
#if defined(__APPLE__)
#include <mach/mach.h>
#include <sys/socket.h>
#include <sys/un.h>
#include <unistd.h>
extern int csops_audittoken(pid_t,unsigned int,void *,size_t,audit_token_t *)
    __attribute__((weak_import));
/* This Darwin API accepts only an opaque array of pid_t. The child list is
 * checked for truncation and both sides of the query revalidate CDHash/token. */
extern int proc_listchildpids(pid_t,void *,int) __attribute__((weak_import));
enum { ohc_code_directory_hash=5 };
_Static_assert(sizeof(audit_token_t)==sizeof(((ohc_private_stack_peer_identity *)0)->token),
    "audit token must retain all kernel fields");
#endif
bool ohc_private_stack_identity_from_token(const uint32_t token[8],
    ohc_private_stack_peer_identity *out) {
    if(!out)return false;
    ohc_private_stack_peer_identity identity={0};
    if(token)memcpy(identity.token,token,sizeof(identity.token));
    *out=(ohc_private_stack_peer_identity){0};
#if defined(__APPLE__)
    audit_token_t audit={{0}};
    memcpy(&audit,identity.token,sizeof(audit));
    if(!identity.token[5] || identity.token[5]>INT32_MAX || !identity.token[7] ||
       !csops_audittoken || csops_audittoken((pid_t)identity.token[5],ohc_code_directory_hash,
           identity.code_hash,sizeof(identity.code_hash),&audit) ||
       !ohc_private_stack_peer_identity_valid(&identity))return false;
    *out=identity;return true;
#else
    return false;
#endif
}
bool ohc_private_stack_identity_self(ohc_private_stack_peer_identity *out) {
    if(!out)return false;
    *out=(ohc_private_stack_peer_identity){0};
#if defined(__APPLE__)
    audit_token_t token={{0}};
    mach_msg_type_number_t count=TASK_AUDIT_TOKEN_COUNT;
    return task_info(mach_task_self(),TASK_AUDIT_TOKEN,(task_info_t)&token,&count)==KERN_SUCCESS &&
        count==TASK_AUDIT_TOKEN_COUNT && ohc_private_stack_identity_from_token(token.val,out);
#else
    return false;
#endif
}
bool ohc_private_stack_peer_identity_read(int fd,ohc_private_stack_peer_identity *out) {
    if(!out)return false;
    *out=(ohc_private_stack_peer_identity){0};
#if defined(__APPLE__) && defined(LOCAL_PEERTOKEN)
    int type=0;
    socklen_t type_size=sizeof(type),address_size=sizeof(struct sockaddr_un);
    struct sockaddr_un address={0};
    audit_token_t token={{0}},after={{0}};
    socklen_t token_size=sizeof(token),after_size=sizeof(after);
    uid_t uid;gid_t gid;
    ohc_private_stack_peer_identity identity={0};
    if(fd<0 || getsockopt(fd,SOL_SOCKET,SO_TYPE,&type,&type_size) ||
       type_size!=sizeof(type) || type!=SOCK_STREAM ||
       getpeername(fd,(struct sockaddr *)&address,&address_size) || address.sun_family!=AF_UNIX ||
       getpeereid(fd,&uid,&gid) || getsockopt(fd,SOL_LOCAL,LOCAL_PEERTOKEN,&token,&token_size) ||
       token_size!=sizeof(token) || uid!=token.val[1] || gid!=token.val[2] ||
       !ohc_private_stack_identity_from_token(token.val,&identity) ||
       getsockopt(fd,SOL_LOCAL,LOCAL_PEERTOKEN,&after,&after_size) ||
       after_size!=sizeof(after) || memcmp(&token,&after,sizeof(token)))return false;
    *out=identity;return true;
#else
    (void)fd;return false;
#endif
}

bool ohc_private_stack_identity_direct_child(const ohc_private_stack_peer_identity *child,
    const ohc_private_stack_peer_identity *parent) {
#if defined(__APPLE__)
    ohc_private_stack_peer_identity live;
    if(!ohc_private_stack_peer_identity_valid(parent) || !ohc_private_stack_peer_identity_valid(child) ||
       child->token[5]==parent->token[5] || !proc_listchildpids ||
       !ohc_private_stack_identity_from_token(parent->token,&live) ||
       !ohc_private_stack_peer_identity_equal(parent,&live) ||
       !ohc_private_stack_identity_from_token(child->token,&live) ||
       !ohc_private_stack_peer_identity_equal(child,&live))return false;
    pid_t children[32]={0};
    const int count=proc_listchildpids((pid_t)parent->token[5],children,sizeof(children));
    if(count<=0 || (size_t)count>=sizeof(children)/sizeof(children[0]))return false;
    unsigned found=0;
    for(int i=0;i<count;i++)if((uint32_t)children[i]==child->token[5])found++;
    return found==1 && ohc_private_stack_identity_from_token(child->token,&live) &&
        ohc_private_stack_peer_identity_equal(child,&live) &&
        ohc_private_stack_identity_from_token(parent->token,&live) && ohc_private_stack_peer_identity_equal(parent,&live);
#else
    (void)child;(void)parent;return false;
#endif
}

int64_t ohc_private_stack_peer_now(void) {
    struct timespec now;
    if(clock_gettime(CLOCK_MONOTONIC,&now))return -1;
    return (int64_t)now.tv_sec*1000+now.tv_nsec/1000000;
}
