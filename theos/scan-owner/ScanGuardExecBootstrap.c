#define _DARWIN_C_SOURCE 1
#if defined(__linux__) && !defined(_GNU_SOURCE)
#define _GNU_SOURCE 1
#endif
#include "ScanGuardExecBootstrap.h"
#include "ScanLeaseChannel.h"
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <poll.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <unistd.h>

#define OHC_EXEC_BOOTSTRAP_MS 2000
#define OHC_NS_PER_MS UINT64_C(1000000)

static bool image(const ohc_private_stack_peer_identity *peer,const uint8_t *hash) {
    return ohc_private_stack_peer_identity_valid(peer) && !memcmp(peer->code_hash,hash,OHC_START_CDHASH_SIZE);
}
static bool precise_deadline(const ohc_guard_provision_pins *p,uint64_t ns,int64_t now) {
    return now>=0 && p->binding.launch.deadline>now &&
        p->binding.launch.deadline-now<=OHC_LEASE_MAX_MS &&
        (uint64_t)p->binding.launch.deadline==ns/OHC_NS_PER_MS &&
        p->binding.video.deadline==p->binding.launch.deadline;
}
static bool capture_peer(int fd,ohc_private_stack_peer_identity *identity) {
    return fd>=0 && fcntl(fd,F_SETFD,FD_CLOEXEC)==0 && ohc_private_stack_peer_identity_read(fd,identity);
}
bool ohc_guard_exec_begin(ohc_guard_exec_bootstrap *b,const ohc_start_trust_policy *policy,
    const uint32_t trailer[8],const ohc_guard_provision_pins *draft,uint64_t deadline_ns) {
    if(!b || b->attempted)return false;
    *b=(ohc_guard_exec_bootstrap){.attempted=true};
    const uint32_t blank[8]={0};
    const uint8_t zero[OHC_START_CDHASH_SIZE]={0};
    if(!policy || !trailer || !draft || !policy->epoch || policy->epoch!=draft->binding.launch.policy_epoch ||
       draft->version!=OHC_GUARD_PROVISION_VERSION || draft->size!=sizeof(*draft) || !draft->attempt ||
       !ohc_guard_incarnation_valid(draft->guard_incarnation) ||
       memcmp(draft->binding.launch.caller_token,blank,sizeof(blank)) ||
       memcmp(draft->binding.launch.guard_token,blank,sizeof(blank)) ||
       !precise_deadline(draft,deadline_ns,ohc_lease_now()) ||
       !memcmp(policy->hash[OHC_START_GUARD],zero,sizeof(zero)) ||
       !memcmp(policy->hash[OHC_START_GUARD],policy->hash[OHC_START_LAUNCHER],sizeof(zero)) ||
       !memcmp(policy->hash[OHC_START_GUARD],policy->hash[OHC_START_UI],sizeof(zero)) ||
       !memcmp(policy->hash[OHC_START_LAUNCHER],policy->hash[OHC_START_UI],sizeof(zero)))return false;
    ohc_private_stack_peer_identity caller={0},self={0};
    if(!ohc_private_stack_identity_from_token(trailer,&caller) ||
       !image(&caller,policy->hash[OHC_START_UI]) || !ohc_private_stack_identity_self(&self) ||
       !image(&self,policy->hash[OHC_START_LAUNCHER]) ||
       !precise_deadline(draft,deadline_ns,ohc_lease_now()))return false;
    b->draft=*draft;b->caller=caller;b->launcher=self;b->deadline_ns=deadline_ns;
    memcpy(b->guard_hash,policy->hash[OHC_START_GUARD],sizeof(b->guard_hash));
    memcpy(b->observer_hash,policy->hash[OHC_START_OBSERVER],sizeof(b->observer_hash));
    memcpy(b->receiver_config_digest,policy->receiver_config_digest,sizeof(b->receiver_config_digest));
    b->seeded=true;
    return true;
}
static bool direct_child_live(pid_t child) {
#if defined(__APPLE__) || defined(__linux__)
    siginfo_t result={0};
    /* Do not reap or signal here. The original owner must exclusively wait. */
    return child>0 && waitid(P_PID,(id_t)child,&result,WEXITED|WNOHANG|WNOWAIT)==0 && !result.si_pid;
#else
    (void)child;return false;
#endif
}
static bool ready(int fd,int64_t begin,int64_t cutoff) {
    for(;;) {
        const int64_t now=ohc_lease_now();
        if(now<begin || now>=cutoff)return false;
        struct pollfd wait={.fd=fd,.events=POLLIN};
        const int n=poll(&wait,1,(int)(cutoff-now));
        if(n<0 && errno==EINTR)continue;
        if(n!=1 || !(wait.revents&POLLIN))return false;
        char marker=0;
        const ssize_t got=recv(fd,&marker,1,MSG_DONTWAIT);
        if(got<0 && (errno==EINTR || errno==EAGAIN || errno==EWOULDBLOCK))continue;
        const int64_t after=ohc_lease_now();
        return got==1 && marker=='R' && after>=now && after<cutoff;
    }
}
bool ohc_guard_exec_capture(ohc_guard_exec_bootstrap *b,int fd,pid_t child,ohc_guard_provision_pins *final) {
    if(!b || !final || (final==&b->draft || final==&b->final))return false;
    *final=(ohc_guard_provision_pins){0};
    if(!b->seeded || b->captured)return false;
    b->captured=true;
    const int64_t start=ohc_lease_now(),end=b->draft.binding.launch.deadline;
    if(fd<0 || !precise_deadline(&b->draft,b->deadline_ns,start) || !direct_child_live(child))return false;
    const int64_t cutoff=end-start>OHC_EXEC_BOOTSTRAP_MS?start+OHC_EXEC_BOOTSTRAP_MS:end;
    ohc_private_stack_peer_identity guard={0},home={0},caller={0},confirmed={0};
    if(!ready(fd,start,cutoff) || !capture_peer(fd,&guard) || guard.token[5]!=(uint32_t)child ||
       !image(&guard,b->guard_hash) || !direct_child_live(child) ||
       !ohc_private_stack_identity_self(&home) || !ohc_private_stack_peer_identity_equal(&home,&b->launcher) ||
       !ohc_private_stack_identity_from_token(b->caller.token,&caller) ||
       !ohc_private_stack_peer_identity_equal(&caller,&b->caller) ||
       !ohc_private_stack_peer_identity_read(fd,&confirmed) ||
       !ohc_private_stack_peer_identity_equal(&guard,&confirmed))return false;
    ohc_guard_provision_pins pinned=b->draft;
    memcpy(pinned.binding.launch.caller_token,caller.token,sizeof(caller.token));
    memcpy(pinned.binding.launch.guard_token,guard.token,sizeof(guard.token));
    const int64_t now=ohc_lease_now();
    if(now<start || now>=cutoff || !ohc_guard_provision_pins_valid(&pinned,now))return false;
    struct stat identity;
    if(fstat(fd,&identity) || !S_ISSOCK(identity.st_mode))return false;
    b->guard=guard;b->rendezvous=fd;
    b->device=(uint64_t)identity.st_dev;b->inode=(uint64_t)identity.st_ino;
    b->final=*final=pinned;
    return true;
}
bool ohc_guard_exec_announce(int fd,const ohc_start_trust_policy *policy,ohc_private_stack_peer_identity *launcher) {
    if(!launcher)return false;
    *launcher=(ohc_private_stack_peer_identity){0};
    ohc_private_stack_peer_identity self={0},peer={0};
    if(!policy || !policy->epoch || !ohc_private_stack_identity_self(&self) ||
       !image(&self,policy->hash[OHC_START_GUARD]) || !capture_peer(fd,&peer) ||
       !image(&peer,policy->hash[OHC_START_LAUNCHER]) || peer.token[5]!=(uint32_t)getppid())return false;
    int flags=MSG_DONTWAIT;
#ifdef __APPLE__
    int on=1;
    if(setsockopt(fd,SOL_SOCKET,SO_NOSIGPIPE,&on,sizeof(on)))return false;
#elif defined(MSG_NOSIGNAL)
    flags|=MSG_NOSIGNAL;
#else
    return false;
#endif
    if(send(fd,"R",1,flags)!=1)return false;
    *launcher=peer;
    return true;
}
