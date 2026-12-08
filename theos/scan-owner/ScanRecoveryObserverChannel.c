#if defined(__linux__) && !defined(_POSIX_C_SOURCE)
#define _POSIX_C_SOURCE 200809L
#endif
#include "ScanRecoveryObserverChannel.h"
#include "ScanRecoveryJournal.h"
#include "ScanLeaseChannel.h"
#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>

/* Canonical pin bytes are reused from the existing record codec. They are
 * compared against local pins, never decoded into authority or recovery state. */
enum { PIN=8, QUERY=PIN+OHC_RECOVERY_RECORD_SIZE, LIMIT=QUERY+8,
    SAMPLED=LIMIT+8, CLEANUP=SAMPLED+8, FACTS=CLEANUP+8, FRAME_V1=FACTS+9,
    FRAME_V2=FRAME_V1+2, FRAME_V3=FRAME_V2+24, FRAME_V4=FRAME_V3+2 };
static void put(uint8_t *p,uint64_t v) {
    for(unsigned i=0;i<8;i++)p[i]=(uint8_t)(v>>(i*8));
}
static uint64_t get(const uint8_t *p) {
    uint64_t v=0;for(unsigned i=0;i<8;i++)v|=(uint64_t)p[i]<<(i*8);return v;
}
static bool pin(const ohc_observer_channel *c,uint8_t out[OHC_RECOVERY_RECORD_SIZE]) {
    ohc_recovery_record r={.sequence=1,.binding=c->binding};
    memcpy(r.guard_incarnation,c->guard,16);
    return ohc_recovery_record_encode(&r,out);
}
static bool transfer(int fd,uint8_t *data,size_t size,int64_t end,bool write) {
    int64_t previous=ohc_lease_now();
    if(previous<0)return false;
    while(size) {
        int64_t now=ohc_lease_now();
        if(now<previous || now>=end)return false;
        previous=now;
        int64_t left=end-now;
        struct pollfd p={.fd=fd,.events=write?POLLOUT:POLLIN};
        int result=poll(&p,1,(int)(left>1000?1000:left));
        if(result<0 && errno==EINTR)continue;
        if(result<0 || (p.revents&(POLLNVAL|POLLERR)))return false;
        if(!result)continue;
        now=ohc_lease_now();
        if(now<previous || now>=end)return false;
        previous=now;
#if defined(__linux__)
        const int flags=MSG_NOSIGNAL;
#else
        const int flags=0;
#endif
        ssize_t n=write?send(fd,data,size,flags):recv(fd,data,size,0);
        if(n<0 && (errno==EINTR || errno==EAGAIN || errno==EWOULDBLOCK))continue;
        if(n<=0)return false;
        data+=n;size-=(size_t)n;
    }
    int64_t done=ohc_lease_now();
    return done>=previous && done<end;
}
static bool adopt(ohc_observer_channel *c,int fd,
    const ohc_native_binding *b,const uint8_t guard[16],bool on_demand) {
    if(c && c->active && c->fd==fd)return false;
    if(!c || c->active || fd<0 || !b || !guard)goto fail;
    struct sockaddr_storage local,peer;
    socklen_t local_size=sizeof(local),peer_size=sizeof(peer),size=sizeof(int);
    int type=0,flags=fcntl(fd,F_GETFL);
    if(flags<0 || getsockname(fd,(struct sockaddr *)&local,&local_size) || local.ss_family!=AF_UNIX ||
       getpeername(fd,(struct sockaddr *)&peer,&peer_size) || peer.ss_family!=AF_UNIX ||
       getsockopt(fd,SOL_SOCKET,SO_TYPE,&type,&size) || type!=SOCK_STREAM ||
       fcntl(fd,F_SETFL,flags|O_NONBLOCK) || fcntl(fd,F_SETFD,FD_CLOEXEC))goto fail;
#ifdef __APPLE__
    int one=1;
    if(setsockopt(fd,SOL_SOCKET,SO_NOSIGPIPE,&one,sizeof(one)))goto fail;
#endif
    ohc_observer_channel fresh={.fd=fd,.binding=*b,.active=true,.on_demand=on_demand};
    memcpy(fresh.guard,guard,16);
    uint8_t bytes[OHC_RECOVERY_RECORD_SIZE];
    if(!pin(&fresh,bytes))goto fail;
    *c=fresh;return true;
fail:
    if(fd>=0)close(fd);
    return false;
}
bool ohc_observer_channel_adopt(ohc_observer_channel *c,int fd,
    const ohc_native_binding *b,const uint8_t guard[16]) {
    return adopt(c,fd,b,guard,false);
}
bool ohc_observer_channel_adopt_on_demand(ohc_observer_channel *c,int fd,
    const ohc_native_binding *b,const uint8_t guard[16]) {
    return adopt(c,fd,b,guard,true);
}
bool ohc_observer_channel_adopt_verified_on_demand(ohc_observer_channel *c,int fd,
    const ohc_native_binding *b,const uint8_t guard[16],bool (*verify_peer)(int,void *),void *context) {
    if(!ohc_observer_channel_adopt_on_demand(c,fd,b,guard))return false;
    if(!verify_peer || !verify_peer(fd,context)) {
        ohc_observer_channel_close(c);return false;
    }
    c->verify_peer=verify_peer;c->peer_context=context;
    return true;
}
static bool peer_live(const ohc_observer_channel *c) {
    return !c->verify_peer || c->verify_peer(c->fd,c->peer_context);
}
void ohc_observer_channel_close(ohc_observer_channel *c) {
    if(!c || !c->active)return;
    const int fd=c->fd;
    memset(c,0,sizeof(*c));c->fd=-1;(void)close(fd);
}
static bool verified_recovery(const ohc_observer_channel *c) {
    return c && c->active && c->on_demand && c->verify_peer && peer_live(c);
}
static int64_t recovery_limit(const ohc_observer_channel *c,uint8_t turn,int64_t now) {
    int64_t end=c->binding.launch.deadline;
    int64_t budget;
    switch(turn) {
        case OHC_RECOVERY_READY:budget=1000;break;
        case OHC_RECOVERY_ARM:budget=12000;break;
        case OHC_RECOVERY_UNLOAD_DAEMON:budget=15000+OHC_RECOVERY_ACK_MS;break;
        case OHC_RECOVERY_UNLOAD_TOOL:budget=12000+OHC_RECOVERY_ACK_MS;break;
        case OHC_RECOVERY_FINALIZE:
        case OHC_RECOVERY_LOAD_TOOL:
        case OHC_RECOVERY_LOAD_DAEMON:
            if(end<=0 || end>INT64_MAX-60000)return 0;
            end+=60000;
            budget=turn==OHC_RECOVERY_FINALIZE?12000:12000+OHC_RECOVERY_ACK_MS;
            break;
        default:return 0;
    }
    return now<0 || end<=now?0:end-now>budget?now+budget:end;
}
int64_t ohc_observer_recovery_deadline(const ohc_observer_channel *c,ohc_recovery_turn turn) {
    return c && c->active?recovery_limit(c,turn,ohc_lease_now()):0;
}

/* Uppercase R is rejected by v1 and lowercase v1 requests are rejected
 * before reading a v2 payload. The verified local socket pins the sender to
 * this transaction. The ACK echoes the exact accepted turn and deadline. */
enum { CONTROL_VERSION=2, CONTROL_ACK='K', CONTROL_END=3, CONTROL_SIZE=CONTROL_END+8 };
static bool recovery_before(int64_t end) {
    const int64_t now=ohc_lease_now();
    return now>=0 && now<end;
}
bool ohc_observer_recovery_request(ohc_observer_channel *c,ohc_recovery_turn turn,int64_t end) {
    uint8_t frame[CONTROL_SIZE]={OHC_RECOVERY_TURN_REQUEST,CONTROL_VERSION,(uint8_t)turn};
    uint8_t reply[CONTROL_SIZE];
    if(verified_recovery(c)) {
        const int64_t now=ohc_lease_now();
        if(end>now && end>0 && end<=recovery_limit(c,turn,now)) {
            put(frame+CONTROL_END,(uint64_t)end);
            if(transfer(c->fd,frame,sizeof(frame),end,true) && transfer(c->fd,reply,sizeof(reply),end,false)) {
                frame[0]=CONTROL_ACK;
                if(!memcmp(frame,reply,sizeof(frame)) && verified_recovery(c) && recovery_before(end))return true;
            }
        }
    }
    ohc_observer_channel_close(c);
    return false;
}
bool ohc_observer_recovery_wait(ohc_observer_channel *c,int64_t end,uint8_t *turn) {
    if(!turn || !c || !c->active || !c->on_demand || !c->verify_peer)return false;
    for(;;) {
        const int64_t now=ohc_lease_now();
        if(now<0 || now>=end)return false;
        struct pollfd wait={.fd=c->fd,.events=POLLIN};
        const int ready=poll(&wait,1,end-now>1000?1000:(int)(end-now));
        if(!ready)continue;
        if(ready<0 && errno==EINTR)continue;
        if(ready!=1)return false;
        const ssize_t received=recv(c->fd,turn,1,MSG_PEEK|MSG_DONTWAIT);
        if(received<0 && (errno==EINTR || errno==EAGAIN || errno==EWOULDBLOCK))continue;
        if(!received){*turn=0;return true;}
        if(received==1 && !*turn)*turn=UINT8_MAX;
        return received==1 && verified_recovery(c);
    }
}
bool ohc_observer_recovery_accept(ohc_observer_channel *c,uint8_t *turn,int64_t idle,int64_t *end) {
    if(!turn || !end || !verified_recovery(c))return false;
    const int64_t now=ohc_lease_now();
    if(now<0 || now>=idle)return false;
    const int64_t read_end=idle-now>1000?now+1000:idle;
    uint8_t frame[CONTROL_SIZE];
    if(!transfer(c->fd,frame,1,read_end,false) || frame[0]!=OHC_RECOVERY_TURN_REQUEST ||
       !transfer(c->fd,frame+1,sizeof(frame)-1,read_end,false) || frame[1]!=CONTROL_VERSION ||
       !verified_recovery(c))return false;
    const uint64_t wire_end=get(frame+CONTROL_END);
    const int64_t after=ohc_lease_now();
    if(after<now || wire_end>INT64_MAX || (int64_t)wire_end<=after || (int64_t)wire_end>idle ||
       (int64_t)wire_end>recovery_limit(c,frame[2],after))return false;
    *turn=frame[2];*end=(int64_t)wire_end;
    return true;
}
bool ohc_observer_recovery_live(const ohc_observer_channel *c) {
    if(!verified_recovery(c))return false;
    uint8_t unexpected;
    const ssize_t n=recv(c->fd,&unexpected,1,MSG_PEEK|MSG_DONTWAIT);
    return n<0 && (errno==EAGAIN || errno==EWOULDBLOCK);
}
bool ohc_observer_recovery_ack(ohc_observer_channel *c,uint8_t turn,int64_t end) {
    uint8_t frame[CONTROL_SIZE]={CONTROL_ACK,CONTROL_VERSION,turn};
    if(end<=0)return false;
    put(frame+CONTROL_END,(uint64_t)end);
    return verified_recovery(c) && transfer(c->fd,frame,sizeof(frame),end,true) &&
        verified_recovery(c) && recovery_before(end);
}
static bool matches(void *context,const ohc_native_binding *b,const uint8_t guard[16]) {
    ohc_observer_channel *c=context;
    return c && c->active && b && guard && !memcmp(c->guard,guard,16) &&
        ohc_native_bindings_equal(&c->binding,b) && peer_live(c);
}
static bool phase_valid(ohc_observer_phase phase) {
    return phase==OHC_OBSERVE_PREARM || phase==OHC_OBSERVE_RUNNING || phase==OHC_OBSERVE_FINAL;
}
static bool facts(ohc_native_sample *s,const uint8_t *p) {
    if(p[0]>OHC_N_CHILD_EXITED || p[1]>OHC_N_FENCE_PREARM || p[8]>OHC_N_OFF_OBSERVED)return false;
    for(unsigned i=2;i<8;i++)if(p[i]>OHC_N_PRESENT)return false;
    s->original=(ohc_native_child)p[0];s->fence=(ohc_native_fence)p[1];
    s->apple_jobs=(ohc_native_presence)p[2];s->apple_processes=(ohc_native_presence)p[3];
    s->apple_btserver_le_job=(ohc_native_presence)p[4];s->stack_job=(ohc_native_presence)p[5];
    s->stack_process=(ohc_native_presence)p[6];s->recovery_helpers=(ohc_native_presence)p[7];
    s->off=(ohc_native_off)p[8];return true;
}
static bool collect_remote(void *context,uint64_t q,ohc_observer_phase phase,int64_t end,ohc_observer_reply *out) {
    ohc_observer_channel *c=context;
    if(out)memset(out,0,sizeof(*out));
    if(!c || !c->active)return false;
    const int64_t now=ohc_lease_now();
    uint8_t request[SAMPLED]={0},response[FRAME_V4];
    memcpy(request,c->on_demand?"OHCO04Q":"OHCO01Q",7);request[7]=(uint8_t)phase;
    if(!out || q<=c->last_query || !phase_valid(phase) || now<0 || end<=now ||
       end-now>OHC_OBSERVER_WINDOW_MS || !pin(c,request+PIN) || !peer_live(c))goto fail;
    put(request+QUERY,q);put(request+LIMIT,(uint64_t)end);
    if(!transfer(c->fd,request,sizeof(request),end,true) ||
       !transfer(c->fd,response,c->on_demand?FRAME_V4:FRAME_V1,end,false) || !peer_live(c))goto fail;
    request[6]='R';
    if(memcmp(request,response,sizeof(request)) || get(response+SAMPLED)>INT64_MAX ||
       get(response+CLEANUP)>INT64_MAX)goto fail;
    ohc_observer_reply r={.sample={.binding=c->binding,.query=q},
        .sampled_at=(int64_t)get(response+SAMPLED),.cleanup_at=(int64_t)get(response+CLEANUP)};
    memcpy(r.sample.guard_incarnation,c->guard,16);
    if(!facts(&r.sample,response+FACTS))goto fail;
    if(c->on_demand) {
        if(response[FRAME_V1]>OHC_OD_ENDPOINT_OWNED || response[FRAME_V1+1]>OHC_N_PRESENT)goto fail;
        r.endpoint=(ohc_on_demand_endpoint)response[FRAME_V1];
        r.competing_session=(ohc_native_presence)response[FRAME_V1+1];
        r.session_device=get(response+FRAME_V2);r.session_inode=get(response+FRAME_V2+8);
        r.endpoint_inode=get(response+FRAME_V2+16);
        if(response[FRAME_V3]>OHC_N_PRESENT || response[FRAME_V3+1]>OHC_N_PRESENT)goto fail;
        r.apple_daemon_job=(ohc_native_presence)response[FRAME_V3];
        r.apple_tool_job=(ohc_native_presence)response[FRAME_V3+1];
        if((r.endpoint==OHC_OD_ENDPOINT_OWNED && (!r.session_inode || !r.endpoint_inode)) ||
           (r.endpoint==OHC_OD_ENDPOINT_ABSENT && (r.session_device || r.session_inode || r.endpoint_inode)))goto fail;
    }
    c->last_query=q;*out=r;return true;
fail:
    ohc_observer_channel_close(c);return false;
}
bool ohc_observer_channel_source(ohc_observer_channel *c,ohc_recovery_source *s) {
    if(!s)return false;
    *s=(ohc_recovery_source){0};
    if(!c || !c->active)return false;
    *s=(ohc_recovery_source){.context=c,.matches=matches,.collect=collect_remote};return true;
}
bool ohc_observer_channel_serve(ohc_observer_channel *c,int64_t idle,
    bool (*collect)(void *,uint64_t,ohc_observer_phase,int64_t,ohc_observer_reply *),void *context) {
    if(!c || !c->active)return false;
    uint8_t frame[FRAME_V4]={0},expected[OHC_RECOVERY_RECORD_SIZE];
    if(!collect || !peer_live(c) || !pin(c,expected) || !transfer(c->fd,frame,SAMPLED,idle,false) ||
       memcmp(frame,c->on_demand?"OHCO04Q":"OHCO01Q",7) || memcmp(frame+PIN,expected,sizeof(expected)))goto fail;
    ohc_observer_phase phase=(ohc_observer_phase)frame[7];
    uint64_t q=get(frame+QUERY),budget=get(frame+LIMIT);
    int64_t now=ohc_lease_now();
    if(q<=c->last_query || !phase_valid(phase) || now<0 || budget>INT64_MAX ||
       (int64_t)budget<=now || (int64_t)budget-now>OHC_OBSERVER_WINDOW_MS)goto fail;
    int64_t end=(int64_t)budget<idle?(int64_t)budget:idle;
    ohc_observer_reply r={0};
    if(end<=now || !peer_live(c) || !collect(context,q,phase,end,&r))goto fail;
    int64_t after=ohc_lease_now();
    if(after<now || after>=end || r.sampled_at<now || r.sampled_at>after || r.cleanup_at<0 ||
       !ohc_native_sample_matches(&r.sample,&c->binding,c->guard,q))goto fail;
    ohc_native_sample *s=&r.sample;
    if((unsigned)s->original>OHC_N_CHILD_EXITED || (unsigned)s->fence>OHC_N_FENCE_PREARM ||
       (unsigned)s->apple_jobs>OHC_N_PRESENT || (unsigned)s->apple_processes>OHC_N_PRESENT ||
       (unsigned)s->apple_btserver_le_job>OHC_N_PRESENT || (unsigned)s->stack_job>OHC_N_PRESENT ||
       (unsigned)s->stack_process>OHC_N_PRESENT || (unsigned)s->recovery_helpers>OHC_N_PRESENT ||
       (unsigned)s->off>OHC_N_OFF_OBSERVED)goto fail;
    uint8_t values[]={s->original,s->fence,s->apple_jobs,s->apple_processes,s->apple_btserver_le_job,
        s->stack_job,s->stack_process,s->recovery_helpers,s->off};
    memcpy(frame+FACTS,values,sizeof(values));
    frame[6]='R';put(frame+SAMPLED,(uint64_t)r.sampled_at);put(frame+CLEANUP,(uint64_t)r.cleanup_at);
    if(c->on_demand) {
        if((unsigned)r.endpoint>OHC_OD_ENDPOINT_OWNED || (unsigned)r.competing_session>OHC_N_PRESENT)goto fail;
        if((r.endpoint==OHC_OD_ENDPOINT_OWNED && (!r.session_inode || !r.endpoint_inode)) ||
           (r.endpoint==OHC_OD_ENDPOINT_ABSENT && (r.session_device || r.session_inode || r.endpoint_inode)))goto fail;
        frame[FRAME_V1]=(uint8_t)r.endpoint;frame[FRAME_V1+1]=(uint8_t)r.competing_session;
        put(frame+FRAME_V2,r.session_device);put(frame+FRAME_V2+8,r.session_inode);
        put(frame+FRAME_V2+16,r.endpoint_inode);
        if((unsigned)r.apple_daemon_job>OHC_N_PRESENT || (unsigned)r.apple_tool_job>OHC_N_PRESENT)goto fail;
        frame[FRAME_V3]=(uint8_t)r.apple_daemon_job;
        frame[FRAME_V3+1]=(uint8_t)r.apple_tool_job;
    }
    if(!peer_live(c) || !transfer(c->fd,frame,c->on_demand?FRAME_V4:FRAME_V1,end,true))goto fail;
    c->last_query=q;return true;
fail:
    ohc_observer_channel_close(c);return false;
}
