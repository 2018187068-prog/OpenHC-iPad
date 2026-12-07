#define _DARWIN_C_SOURCE 1
#define _GNU_SOURCE 1
#include "ScanPrivateStackOwnerChannel.h"
#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>

static void number(uint8_t **out,uint64_t value,unsigned width) {
    for(unsigned i=width;i>0;i--) *(*out)++=(uint8_t)(value>>(8*(i-1)));
}
static void block(uint8_t **out,const void *bytes,size_t size) {
    memcpy(*out,bytes,size);*out+=size;
}
static bool prefix(uint8_t out[OHC_STACK_OWNER_PREFIX],const ohc_start_role_pin *p) {
    static const uint8_t magic[8]={'O','H','C','O','W','N','0','1'};
    if(!p || !p->attempt || !ohc_guard_incarnation_valid(p->guard))return false;
    const ohc_launch_binding *l=&p->binding.launch;
    const ohc_video_binding *v=&p->binding.video;
    if(!l->generation || !l->policy_epoch || !l->connection || l->deadline<=0 ||
       v->generation!=l->generation || v->deadline!=l->deadline ||
       memcmp(l->instance,v->instance,sizeof(l->instance)))return false;
    uint8_t *o=out;
    block(&o,magic,sizeof(magic));number(&o,p->attempt,8);block(&o,p->guard,16);
    number(&o,l->generation,8);number(&o,l->policy_epoch,8);number(&o,l->connection,8);
    number(&o,(uint64_t)l->deadline,8);block(&o,l->instance,16);
    for(unsigned i=0;i<8;i++)number(&o,l->caller_token[i],4);
    for(unsigned i=0;i<8;i++)number(&o,l->guard_token[i],4);
    number(&o,v->generation,8);number(&o,(uint64_t)v->deadline,8);
    block(&o,v->instance,16);block(&o,v->peer,32);block(&o,v->profile,32);
    return o==out+OHC_STACK_OWNER_PREFIX;
}
static bool current(ohc_private_stack_owner_channel *c) {
    if(!c || !c->active)return false;
    const int64_t now=ohc_private_stack_peer_now();
    if(now<0 || now<c->last_now || now>=c->deadline)return false;
    c->last_now=now;return true;
}
static bool identities_live(const ohc_private_stack_owner_channel *c) {
    ohc_private_stack_peer_identity self={0},peer={0};
    return ohc_private_stack_identity_self(&self) && ohc_private_stack_peer_identity_read(c->fd,&peer) &&
        ohc_private_stack_peer_identity_equal(&self,c->writer?&c->issuer:&c->daemon) &&
        ohc_private_stack_peer_identity_equal(&peer,c->writer?&c->daemon:&c->issuer);
}
void ohc_private_stack_owner_channel_close(ohc_private_stack_owner_channel *c) {
    if(!c)return;
    if(c->active)(void)close(c->fd);
    *c=(ohc_private_stack_owner_channel){.fd=-1,.attempted=true};
}
static bool connected(int fd) {
    struct sockaddr_storage remote={0};socklen_t width=sizeof(remote),size=sizeof(int);
    int type=0,f=fcntl(fd,F_GETFL);
    if(f<0 || getpeername(fd,(struct sockaddr *)&remote,&width) || remote.ss_family!=AF_UNIX ||
       getsockopt(fd,SOL_SOCKET,SO_TYPE,&type,&size) || size!=sizeof(type) || type!=SOCK_STREAM ||
       fcntl(fd,F_SETFL,f|O_NONBLOCK) || fcntl(fd,F_SETFD,FD_CLOEXEC))return false;
#ifdef __APPLE__
    int one=1;
    if(setsockopt(fd,SOL_SOCKET,SO_NOSIGPIPE,&one,sizeof(one)))return false;
#endif
    return true;
}
static bool adopt(ohc_private_stack_owner_channel *c,int fd,
    const ohc_private_stack_role_pins *pins,const uint8_t hash[20],bool writer,bool guard_writer) {
    if(c && c->active && c->fd==fd)return false;
    if(!c || c->attempted) {if(fd>=0)(void)close(fd);return false;}
    *c=(ohc_private_stack_owner_channel){.fd=fd,.attempted=true,.writer=writer,.active=fd>=0};
    const ohc_private_stack_peer_identity *publisher=pins?(guard_writer?&pins->guard:&pins->issuer):NULL;
    if(!hash || !ohc_private_stack_peer_identity_valid(publisher) || !ohc_private_stack_peer_identity_valid(&pins->daemon) ||
       memcmp(hash,(uint8_t[20]){0},20)==0 ||
       !prefix(c->bytes,&pins->transaction))goto deny;
    c->deadline=pins->transaction.binding.launch.deadline;c->issuer=*publisher;c->daemon=pins->daemon;
    c->guard_writer=guard_writer;
    memcpy(c->expected_hash,hash,sizeof(c->expected_hash));
    if(current(c) && c->deadline-c->last_now<=OHC_LEASE_MAX_MS && connected(fd) && identities_live(c) && current(c))return true;
deny:
    ohc_private_stack_owner_channel_close(c);return false;
}
bool ohc_private_stack_owner_channel_adopt(ohc_private_stack_owner_channel *c,int fd,
    const ohc_private_stack_role_pins *pins,const uint8_t hash[20],bool writer) {
    return adopt(c,fd,pins,hash,writer,false);
}
bool ohc_private_stack_owner_channel_adopt_guard(ohc_private_stack_owner_channel *c,int fd,
    const ohc_private_stack_role_pins *pins,const uint8_t hash[20],bool writer) {
    return adopt(c,fd,pins,hash,writer,true);
}
static bool send_record(int fd,const void *bytes,size_t length) {
    int flags=MSG_DONTWAIT;
#ifdef MSG_NOSIGNAL
    flags|=MSG_NOSIGNAL;
#elif !defined(__APPLE__)
    return false;
#endif
    return send(fd,bytes,length,flags)==(ssize_t)length;
}
static bool no_extra_input(int fd) {
    char byte;
    return recv(fd,&byte,1,MSG_DONTWAIT|MSG_PEEK)<0 && (errno==EAGAIN || errno==EWOULDBLOCK);
}
bool ohc_private_stack_owner_channel_can_publish(ohc_private_stack_owner_channel *c,
    const ohc_start_role_pin *p,const ohc_recovery_journal *journal) {
    uint8_t frame[OHC_STACK_OWNER_PREFIX],recorded[OHC_STACK_OWNER_PREFIX];
    if(!c || !c->writer || c->bound || !current(c) || !prefix(frame,p) ||
       memcmp(frame,c->bytes,sizeof(frame)) || !journal || !journal->writable || journal->failed)return false;
    const ohc_recovery_record *r=&journal->last;
    ohc_start_role_pin durable={.binding=r->binding,.attempt=p->attempt};
    memcpy(durable.guard,r->guard_incarnation,sizeof(durable.guard));
    return r->state==OHC_N_START && r->intent==OHC_N_START_ORIGINAL+1 && r->child==OHC_R_SPAWN_INTENT &&
        !r->revoked && r->absent_baseline_query && r->stack_child==OHC_R_RUNNING && r->stack_session_inode &&
        r->stack_endpoint_inode && prefix(recorded,&durable) && !memcmp(recorded,frame,sizeof(recorded)) &&
        no_extra_input(c->fd) && identities_live(c) && current(c);
}
bool ohc_private_stack_owner_channel_publish(ohc_private_stack_owner_channel *c,
    const ohc_start_role_pin *p,const ohc_recovery_journal *journal,pid_t child,int exec_control) {
    uint8_t frame[OHC_STACK_OWNER_FRAME];ohc_private_stack_peer_identity actual={0};
    if(!c || !c->writer || !c->active)return false;
    if(!ohc_private_stack_owner_channel_can_publish(c,p,journal) || exec_control<3 || exec_control==c->fd ||
       child<=0 || !prefix(frame,p) ||
       !ohc_private_stack_peer_identity_read(exec_control,&actual) || actual.token[5]!=(uint32_t)child ||
       !ohc_private_stack_peer_identity_valid(&actual) || memcmp(actual.code_hash,c->expected_hash,20) ||
       !current(c))goto deny;
    uint8_t *out=frame+OHC_STACK_OWNER_PREFIX;
    for(unsigned i=0;i<8;i++)number(&out,actual.token[i],4);
    block(&out,actual.code_hash,20);
    if(!no_extra_input(c->fd) || !send_record(c->fd,frame,sizeof(frame)) || !current(c))goto deny;
    c->owner=actual;c->bound=true;return true;
deny:
    ohc_private_stack_owner_channel_close(c);return false;
}
ohc_stack_owner_state ohc_private_stack_owner_channel_receipt(ohc_private_stack_owner_channel *c) {
    if(!c || !c->active || !c->writer)return OHC_STACK_OWNER_REVOKED;
    if(!c->bound || !current(c) || !identities_live(c))goto deny;
    if(!c->acknowledged) {
        char ack=0;
        const ssize_t got=recv(c->fd,&ack,1,MSG_DONTWAIT);
        if(got<0 && (errno==EAGAIN || errno==EWOULDBLOCK || errno==EINTR)) {
            if(!current(c))goto deny;
            return OHC_STACK_OWNER_PENDING;
        }
        if(got!=1 || ack!='A')goto deny;
        c->acknowledged=true;
    }
    if(!no_extra_input(c->fd) || !identities_live(c) || !current(c))goto deny;
    return OHC_STACK_OWNER_BOUND;
deny:
    ohc_private_stack_owner_channel_close(c);return OHC_STACK_OWNER_REVOKED;
}
bool ohc_private_stack_owner_channel_release(ohc_private_stack_owner_channel *c,
    const ohc_start_role_pin *p,const ohc_recovery_journal *j,pid_t child,int fd,
    int64_t end,bool (*live)(void *),void *context,bool *definitely_unsent) {
    if(!definitely_unsent)return false;
    *definitely_unsent=true;
    if(!c || !c->writer || !c->active)return false;
    int64_t now=ohc_private_stack_peer_now();
    if(!live || now<0 || now>=end || end>c->deadline || !live(context) ||
       !ohc_private_stack_owner_channel_publish(c,p,j,child,fd))goto deny;
#ifdef __APPLE__
    int one=1;
    if(setsockopt(fd,SOL_SOCKET,SO_NOSIGPIPE,&one,sizeof(one)))goto deny;
#endif
    while(live(context) && current(c) && c->last_now<end) {
        ohc_stack_owner_state state=ohc_private_stack_owner_channel_receipt(c);
        if(state==OHC_STACK_OWNER_REVOKED)break;
        if(state==OHC_STACK_OWNER_BOUND) {
            ohc_private_stack_peer_identity owner={0};
            if(!ohc_private_stack_peer_identity_read(fd,&owner) ||
               !ohc_private_stack_peer_identity_equal(&owner,&c->owner) || !live(context) ||
               !current(c) || c->last_now>=end ||
               ohc_private_stack_owner_channel_receipt(c)!=OHC_STACK_OWNER_BOUND || c->last_now>=end)break;
            /* Once send is attempted, no return path certifies pre-release. */
            *definitely_unsent=false;
            if(!send_record(fd,"G",1))break;
            return true;
        }
        if(c->last_now>=end)break;
        const int64_t remaining=end-c->last_now;
        struct pollfd wait={.fd=c->fd,.events=POLLIN};
        if(poll(&wait,1,remaining>20?20:(int)remaining)<0 && errno!=EINTR)break;
    }
deny:
    ohc_private_stack_owner_channel_close(c);return false;
}
bool ohc_private_stack_owner_channel_matches(const ohc_private_stack_owner_channel *c,const ohc_private_stack_role_pins *pins) {
    uint8_t expected[OHC_STACK_OWNER_PREFIX];
    return c && c->active && !c->writer && pins &&
        ohc_private_stack_peer_identity_equal(c->guard_writer?&pins->guard:&pins->issuer,&c->issuer) &&
        ohc_private_stack_peer_identity_equal(&pins->daemon,&c->daemon) &&
        prefix(expected,&pins->transaction) && !memcmp(expected,c->bytes,sizeof(expected));
}
ohc_stack_owner_state ohc_private_stack_owner_channel_lookup(void *context,const ohc_private_stack_role_pins *pins,
    ohc_private_stack_peer_identity *out) {
    ohc_private_stack_owner_channel *c=context;
    if(!out)return OHC_STACK_OWNER_REVOKED;
    *out=(ohc_private_stack_peer_identity){0};
    if(!c || c->writer || !c->active)return OHC_STACK_OWNER_REVOKED;
    if(!current(c) || !ohc_private_stack_owner_channel_matches(c,pins) || !identities_live(c))goto deny;
    if(!c->bound) {
        /* Preserve the original prefix, including while bytes arrive in
         * fragments. Incoming bytes can only match it, never update it. */
        uint8_t next[OHC_STACK_OWNER_FRAME];
        ssize_t got=recv(c->fd,next,OHC_STACK_OWNER_FRAME-c->used,MSG_DONTWAIT);
        if(got<0 && (errno==EAGAIN || errno==EWOULDBLOCK || errno==EINTR)) {
            if(!current(c))goto deny;
            return OHC_STACK_OWNER_PENDING;
        }
        if(got<=0 || !current(c))goto deny;
        for(size_t i=0;i<(size_t)got;i++) {
            size_t offset=c->used+i;
            if(offset<OHC_STACK_OWNER_PREFIX) {if(next[i]!=c->bytes[offset])goto deny;}
            else c->bytes[offset]=next[i];
        }
        c->used+=(size_t)got;
        if(c->used<OHC_STACK_OWNER_FRAME)return OHC_STACK_OWNER_PENDING;
        const uint8_t *wire=c->bytes+OHC_STACK_OWNER_PREFIX;
        for(unsigned i=0;i<8;i++)for(unsigned j=0;j<4;j++)c->owner.token[i]=c->owner.token[i]<<8|*wire++;
        memcpy(c->owner.code_hash,wire,20);
        /* A receipt releases the original Owner. Reject a publication that
         * aliases any other role before acknowledging it. */
        const uint32_t owner_pid=c->owner.token[5];
        if(!ohc_private_stack_peer_identity_valid(&c->owner) || memcmp(c->owner.code_hash,c->expected_hash,20) ||
           owner_pid==pins->issuer.token[5] || owner_pid==pins->daemon.token[5] ||
           owner_pid==pins->guard.token[5] || owner_pid==pins->observer.token[5] ||
           (c->guard_writer && !ohc_private_stack_identity_direct_child(&c->owner,&pins->guard)))goto deny;
        c->bound=true;
    }
    if(!no_extra_input(c->fd) || !identities_live(c) || !current(c))goto deny;
    if(!c->acknowledged) {
        if(!send_record(c->fd,"A",1) || !current(c))goto deny;
        c->acknowledged=true;
    }
    *out=c->owner;return OHC_STACK_OWNER_BOUND;
deny:
    ohc_private_stack_owner_channel_close(c);return OHC_STACK_OWNER_REVOKED;
}
