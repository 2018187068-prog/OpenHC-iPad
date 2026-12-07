#define _DARWIN_C_SOURCE 1
#if defined(__linux__) && !defined(_GNU_SOURCE)
#define _GNU_SOURCE 1
#endif
#include "ScanGuardExecCustody.h"
#include "ScanLeaseChannel.h"
#include "ScanPrivateDescriptors.h"
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <poll.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <unistd.h>
#ifdef OHC_EXEC_CUSTODY_TEST_TRACE
#include <stdio.h>
#define TRACE(...) fprintf(stderr,__VA_ARGS__)
#else
#define TRACE(...) ((void)0)
#endif

#define OHC_EXEC_OFFER_MS 2000
#define OHC_NS_PER_MS UINT64_C(1000000)

typedef struct {
    char tag[8];
    uint64_t deadline_ns;
    ohc_guard_provision_pins pins;
    ohc_private_stack_peer_identity observer;
    uint32_t bluetooth_baseline;
    ohc_private_stack_session_pin private_session;
    uint8_t receiver_config_digest[OHC_START_CONFIG_DIGEST_SIZE];
} offer_frame;
static const char offer_tag[8]={'O','H','C','E','X','E','0','7'};

static bool well_formed_private_pin(const ohc_private_stack_session_pin *pin) {
    if(!pin || !pin->inode || memcmp(pin->name,"ohc-",4) || pin->name[28])return false;
    for(unsigned i=4;i<28;i++) {
        const char c=pin->name[i];
        if(!((c>='0' && c<='9') || (c>='a' && c<='f')))return false;
    }
    return true;
}

void ohc_guard_exec_roles_close(ohc_guard_exec_roles *roles) {
    if(!roles)return;
    for(size_t i=0;i<OHC_EXEC_ROLE_COUNT;i++) {
        const int fd=roles->fd[i];
        if(fd<0)continue;
        for(size_t j=i;j<OHC_EXEC_ROLE_COUNT;j++)if(roles->fd[j]==fd)roles->fd[j]=-1;
        (void)close(fd);
    }
}
static bool private_recovery_directory(int fd) {
    struct stat info;
    return !fstat(fd,&info) && S_ISDIR(info.st_mode) && info.st_uid==geteuid() &&
        (info.st_mode&07777)==0700;
}
static bool check_roles(const ohc_guard_exec_roles *roles,int stream) {
    for(size_t i=0;i<OHC_EXEC_ROLE_COUNT;i++) {
        const int fd=roles->fd[i];
        if(fd<=2 || fd==stream)return false;
        if(i==OHC_EXEC_RECOVERY_DIRECTORY ? !private_recovery_directory(fd) : !ohc_private_connected_stream(fd))
            return false;
        for(size_t j=0;j<i;j++)if(roles->fd[j]==fd)return false;
    }
    return true;
}
static bool until(int64_t start,int64_t end) {
    const int64_t now=ohc_lease_now();return now>=start && now<end;
}
static bool wait_for(int fd,short events,int64_t start,int64_t end) {
    for(;;) {
        const int64_t now=ohc_lease_now();
        if(now<start || now>=end)return false;
        struct pollfd p={.fd=fd,.events=events};
        const int n=poll(&p,1,(int)(end-now));
        if(n<0 && errno==EINTR)continue;
        return n==1 && !!(p.revents&(events|POLLHUP));
    }
}
static int transmit_flags(int fd) {
#ifdef __APPLE__
    const int one=1;
    return setsockopt(fd,SOL_SOCKET,SO_NOSIGPIPE,&one,sizeof(one))?-1:MSG_DONTWAIT;
#elif defined(MSG_NOSIGNAL)
    (void)fd;
    return MSG_DONTWAIT|MSG_NOSIGNAL;
#else
    (void)fd;return -1;
#endif
}
static bool write_offer(int fd,const offer_frame *frame,const ohc_guard_exec_roles *roles,int flags) {
    struct iovec fragment={.iov_base=(void *)frame,.iov_len=sizeof(*frame)};
    union { struct cmsghdr align; uint8_t bytes[CMSG_SPACE(sizeof(roles->fd))]; } control={0};
    struct msghdr m={.msg_iov=&fragment,.msg_iovlen=1,.msg_control=control.bytes,.msg_controllen=sizeof(control.bytes)};
    struct cmsghdr *c=CMSG_FIRSTHDR(&m);
    c->cmsg_len=CMSG_LEN(sizeof(roles->fd));c->cmsg_level=SOL_SOCKET;c->cmsg_type=SCM_RIGHTS;
    memcpy(CMSG_DATA(c),roles->fd,sizeof(roles->fd));
    /* Do not retry an uncertain rights send. */
    return sendmsg(fd,&m,flags)==(ssize_t)sizeof(*frame);
}
static bool same_socket(const ohc_guard_exec_bootstrap *b) {
    struct stat s;
    return fstat(b->rendezvous,&s)==0 && S_ISSOCK(s.st_mode) &&
        (uint64_t)s.st_dev==b->device && (uint64_t)s.st_ino==b->inode &&
        ohc_private_stack_peer_identity_matches(b->rendezvous,(void *)&b->guard);
}
static ssize_t receive(int,void *,size_t,ohc_guard_exec_roles *,size_t,int64_t,int64_t);
ohc_guard_exec_result ohc_guard_exec_offer(ohc_guard_exec_bootstrap *b,ohc_guard_exec_roles *roles,
    ohc_private_stack_peer_identity observer,ohc_native_presence bluetooth_baseline,
    const ohc_private_stack_session_pin *private_session) {
    if(!roles)return OHC_GUARD_EXEC_UNKNOWN;
    ohc_guard_exec_result result=OHC_GUARD_EXEC_UNKNOWN;
    if(b && b->final.attempt && !b->offered) {
        b->offered=true;
        const int64_t start=ohc_lease_now(),deadline=b->final.binding.launch.deadline;
        const int64_t end=start>=0 && deadline>start && deadline-start>OHC_EXEC_OFFER_MS?start+OHC_EXEC_OFFER_MS:deadline;
        ohc_private_stack_peer_identity caller={0};
        const int fd=b->rendezvous;
        if(start>=0 && start<end && same_socket(b) && check_roles(roles,fd) && well_formed_private_pin(private_session) &&
           (bluetooth_baseline==OHC_N_PRESENT || bluetooth_baseline==OHC_N_ABSENT) &&
           !memcmp(observer.code_hash,b->observer_hash,sizeof(observer.code_hash)) &&
           ohc_private_stack_peer_identity_matches(roles->fd[OHC_EXEC_OBSERVER],&observer) &&
           ohc_private_stack_identity_from_token(b->caller.token,&caller) &&
           ohc_private_stack_peer_identity_equal(&caller,&b->caller)) {
            offer_frame frame={.deadline_ns=b->deadline_ns,.pins=b->final,.observer=observer,
                .bluetooth_baseline=(uint32_t)bluetooth_baseline};
            frame.private_session=*private_session;
            memcpy(frame.receiver_config_digest,b->receiver_config_digest,sizeof(frame.receiver_config_digest));
            memcpy(frame.tag,offer_tag,sizeof(frame.tag));
            const int flags=transmit_flags(fd);
            char accepted=0;
            const bool sent=flags>=0 && until(start,end) && write_offer(fd,&frame,roles,flags);
            const bool eof=sent && shutdown(fd,SHUT_WR)==0;
            const ssize_t reply=eof?receive(fd,&accepted,1,NULL,0,start,end):-1;
            const bool peer=reply==1 && (accepted=='A' || same_socket(b)) &&
                ohc_private_stack_peer_identity_matches(roles->fd[OHC_EXEC_OBSERVER],&observer);
            if(peer) {
                if(accepted=='A')result=OHC_GUARD_EXEC_READY;
                else if(accepted=='C')result=OHC_GUARD_EXEC_CONFIGURATION_REJECTED;
                else if(accepted=='R')result=OHC_GUARD_EXEC_RECOVERY_BACKEND_UNAVAILABLE;
            }
            TRACE("EXEC_CUSTODY_TX send=%d eof=%d reply=%ld peer=%d result=%d\n",
                sent,eof,(long)reply,peer,(int)result);
        }
    }
    TRACE("EXEC_CUSTODY_TX_DONE=%d\n",result==OHC_GUARD_EXEC_READY);
    ohc_guard_exec_roles_close(roles);
    return result;
}

/* recvmsg also on the plain framing and EOF turns. Account for and close any
 * unexpected rights instead of letting read/recv silently discard a cmsg. */
static ssize_t receive(int fd,void *data,size_t size,ohc_guard_exec_roles *roles,
    size_t expected,int64_t start,int64_t end) {
    for(;;) {
        if(!wait_for(fd,POLLIN,start,end))return -1;
        struct iovec fragment={.iov_base=data,.iov_len=size};
        union {struct cmsghdr align;uint8_t bytes[CMSG_SPACE((OHC_EXEC_ROLE_COUNT+1)*sizeof(int))];} control={0};
        struct msghdr m={.msg_iov=&fragment,.msg_iovlen=1,.msg_control=control.bytes,.msg_controllen=sizeof(control.bytes)};
        const ssize_t n=recvmsg(fd,&m,MSG_DONTWAIT);
        if(n<0 && (errno==EINTR || errno==EAGAIN || errno==EWOULDBLOCK))continue;
        if(n<0)return -1;
        bool ok=!(m.msg_flags&(MSG_CTRUNC|MSG_TRUNC));size_t received=0,headers=0;
        for(struct cmsghdr *c=CMSG_FIRSTHDR(&m);c;c=CMSG_NXTHDR(&m,c)) {
            ++headers;
            const size_t available=m.msg_controllen-(size_t)((uint8_t *)c-control.bytes);
            if(c->cmsg_len<CMSG_LEN(0) || c->cmsg_len>available) {ok=false;break;}
            if(c->cmsg_level!=SOL_SOCKET || c->cmsg_type!=SCM_RIGHTS) {ok=false;continue;}
            const size_t bytes=c->cmsg_len-CMSG_LEN(0);
            if(bytes%sizeof(int))ok=false;
            for(size_t pos=0;pos+sizeof(int)<=bytes;pos+=sizeof(int)) {
                int right=-1;
                memcpy(&right,CMSG_DATA(c)+pos,sizeof(right));
                if(received<expected && roles) {
                    roles->fd[received]=right;
                    if(fcntl(right,F_SETFD,FD_CLOEXEC)<0)ok=false;
                } else {close(right);ok=false;}
                received++;
            }
        }
        TRACE("EXEC_CUSTODY_RECV wanted=%lu observed=%lu headers=%lu bytes=%ld cflags=%x parse=%d\n",
            (unsigned long)expected,(unsigned long)received,(unsigned long)headers,(long)n,m.msg_flags,ok);
        return ok && received==expected && headers==(expected?1u:0u) && until(start,end)?n:-1;
    }
}
static bool read_frame(int fd,offer_frame *frame,ohc_guard_exec_roles *roles,int64_t start,int64_t end) {
    const ssize_t prefix=receive(fd,frame,sizeof(*frame),roles,OHC_EXEC_ROLE_COUNT,start,end);
    if(prefix<=0)return false;
    for(size_t pos=(size_t)prefix;pos<sizeof(*frame);) {
        const ssize_t n=receive(fd,(uint8_t *)frame+pos,sizeof(*frame)-pos,NULL,0,start,end);
        if(n<=0)return false;
        pos+=(size_t)n;
    }
    return true;
}
bool ohc_guard_exec_accept(int fd,const ohc_start_trust_policy *policy,ohc_guard_exec_custody *out) {
    ohc_guard_exec_custody offer=OHC_GUARD_EXEC_CUSTODY_EMPTY;
    ohc_private_stack_peer_identity caller={0},self={0};
    offer_frame frame={0};char marker=0;
    const int64_t start=ohc_lease_now();
    int64_t end=start>=0 && start<=INT64_MAX-OHC_EXEC_OFFER_MS?start+OHC_EXEC_OFFER_MS:-1;
    const bool announced=out && start>=0 && end>start && ohc_guard_exec_announce(fd,policy,&offer.launcher);
    const bool framed=announced && read_frame(fd,&frame,&offer.roles,start,end);
    bool ok=framed && !memcmp(frame.tag,offer_tag,sizeof(offer_tag)) && well_formed_private_pin(&frame.private_session) &&
        (frame.bluetooth_baseline==OHC_N_PRESENT || frame.bluetooth_baseline==OHC_N_ABSENT) &&
        ohc_guard_provision_pins_valid(&frame.pins,ohc_lease_now()) &&
        frame.pins.binding.launch.policy_epoch==policy->epoch &&
        !memcmp(frame.receiver_config_digest,policy->receiver_config_digest,sizeof(frame.receiver_config_digest)) &&
        frame.deadline_ns/OHC_NS_PER_MS==(uint64_t)frame.pins.binding.launch.deadline &&
        ohc_private_stack_identity_self(&self) &&
        !memcmp(self.token,frame.pins.binding.launch.guard_token,sizeof(self.token)) &&
        ohc_private_stack_identity_from_token(frame.pins.binding.launch.caller_token,&caller) &&
        !memcmp(caller.code_hash,policy->hash[OHC_START_UI],sizeof(caller.code_hash));
    TRACE("EXEC_CUSTODY_RX announce=%d frame=%d proof=%d\n",announced,framed,ok);
    if(ok) {
        if(end>frame.pins.binding.launch.deadline)end=frame.pins.binding.launch.deadline;
        const int flags=transmit_flags(fd);
        const bool roles=flags>=0 && check_roles(&offer.roles,fd);
        const bool eof=roles && receive(fd,&marker,1,NULL,0,start,end)==0;
        const bool peer=eof && ohc_private_stack_peer_identity_matches(fd,&offer.launcher) &&
            !memcmp(frame.observer.code_hash,policy->hash[OHC_START_OBSERVER],sizeof(frame.observer.code_hash)) &&
            ohc_private_stack_peer_identity_matches(offer.roles.fd[OHC_EXEC_OBSERVER],&frame.observer);
        ok=peer && until(start,end) && !fcntl(fd,F_SETFD,FD_CLOEXEC);
        TRACE("EXEC_CUSTODY_RX roles=%d eof=%d peer=%d prepared=%d\n",roles,eof,peer,ok);
    }
    if(ok) {
        offer.reply_fd=fd;
        offer.reply_start=start;
        offer.reply_end=end;
        offer.pins=frame.pins;
        offer.deadline_ns=frame.deadline_ns;
        memcpy(offer.receiver_config_digest,policy->receiver_config_digest,sizeof(offer.receiver_config_digest));
        offer.observer=frame.observer;
        offer.private_session=frame.private_session;
        offer.bluetooth_baseline=(ohc_native_presence)frame.bluetooth_baseline;
    }
    else {
        if(fd>=0)(void)close(fd);
        ohc_guard_exec_roles_close(&offer.roles);
    }
    if(out)*out=offer;
    return ok;
}
bool ohc_guard_exec_complete(ohc_guard_exec_custody *custody,ohc_guard_exec_result result) {
    if(!custody || custody->reply_fd<0)return false;
    const int fd=custody->reply_fd;
    custody->reply_fd=-1;
    bool acknowledged=false;
    char marker=0;
    if(result==OHC_GUARD_EXEC_READY)marker='A';
    else if(result==OHC_GUARD_EXEC_CONFIGURATION_REJECTED)marker='C';
    else if(result==OHC_GUARD_EXEC_RECOVERY_BACKEND_UNAVAILABLE)marker='R';
    if(marker && until(custody->reply_start,custody->reply_end) &&
       ohc_private_stack_peer_identity_matches(fd,&custody->launcher)) {
        const int flags=transmit_flags(fd);
        acknowledged=flags>=0 && until(custody->reply_start,custody->reply_end) && send(fd,&marker,1,flags)==1;
    }
    if(acknowledged && result!=OHC_GUARD_EXEC_READY) {
        /* Keep this exact stream and Guard process live for the Launcher's
         * post-read identity check. Launcher closes the existing publisher
         * peer on refusal. This bounded wait reads no data or authority. */
        (void)wait_for(custody->roles.fd[OHC_EXEC_PUBLISHER],POLLIN,custody->reply_start,custody->reply_end);
    }
    (void)close(fd);
    return acknowledged;
}
