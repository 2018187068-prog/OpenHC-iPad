/* Real fixed serial Start, observer adapter, Mach transport and fileports.
 * Only authority/facts/image policy and spawned images are inert fixtures. */
#include "../theos/scan-owner/ScanNativeFixedCandidate.c"
#include <assert.h>
#include <poll.h>
#include <stdio.h>
#include <stdlib.h>
#include <sys/stat.h>

struct ohc_native_authority {
    ohc_start_role_pin pin;
    ohc_start_role_issuer *issuer;
    int directory;
};
static ohc_native_authority authority;
static audit_token_t app;
static unsigned lookups,starts,revokes;
static bool armed,apple=true,stack=true;
static int guardProbe=-1;
static pid_t guardChild=-1;
static uint64_t originalDeadline;

static void read_all(int fd,void *data,size_t n) {
    char *p=data;
    while(n) {
        struct pollfd ready={.fd=fd,.events=POLLIN};
        assert(poll(&ready,1,5000)==1);
        ssize_t got=read(fd,p,n);assert(got>0);
        p+=got;n-=(size_t)got;
    }
}
static void tag(int fd,char expected) {char c;read_all(fd,&c,1);assert(c==expected);}
static void write_tag(int fd,char c) {assert(send(fd,&c,1,0)==1);}
static void pair(int ends[2]) {
    assert(!socketpair(AF_UNIX,SOCK_STREAM,0,ends));
    for(int i=0;i<2;i++)assert(!fcntl(ends[i],F_SETFD,FD_CLOEXEC));
}
static mach_port_t port(void) {
    mach_port_t p=MACH_PORT_NULL;
    assert(!mach_port_allocate(mach_task_self(),MACH_PORT_RIGHT_RECEIVE,&p));
    assert(!mach_port_insert_right(mach_task_self(),p,p,MACH_MSG_TYPE_MAKE_SEND));
    return p;
}
static unsigned queued(mach_port_t port) {
    mach_port_status_t status={0};
    mach_msg_type_number_t count=MACH_PORT_RECEIVE_STATUS_COUNT;
    assert(!mach_port_get_attributes(mach_task_self(),port,MACH_PORT_RECEIVE_STATUS,
        (mach_port_info_t)&status,&count) && count==MACH_PORT_RECEIVE_STATUS_COUNT);
    return status.mps_msgcount;
}
static void close_port(mach_port_t p,bool receive) {
    assert(!mach_port_deallocate(mach_task_self(),p));
    if(receive)assert(!mach_port_mod_refs(mach_task_self(),p,MACH_PORT_RIGHT_RECEIVE,-1));
}
static void capture_app(void) {
    /* Trusted input originates independently of the Owner request. Obtain the
     * fixture app's actual full token from a distinct kernel audit trailer. */
    mach_port_t p=port();
    struct {mach_msg_header_t header;mach_msg_audit_trailer_t trailer;} frame={.header={
        .msgh_bits=MACH_MSGH_BITS(MACH_MSG_TYPE_COPY_SEND,0),.msgh_size=sizeof(mach_msg_header_t),
        .msgh_remote_port=p,.msgh_id=1}};
    assert(!mach_msg(&frame.header,MACH_SEND_MSG,frame.header.msgh_size,0,MACH_PORT_NULL,0,MACH_PORT_NULL));
    assert(!mach_msg(&frame.header,MACH_RCV_MSG|MACH_RCV_TIMEOUT|
        MACH_RCV_TRAILER_TYPE(MACH_MSG_TRAILER_FORMAT_0)|MACH_RCV_TRAILER_ELEMENTS(MACH_RCV_TRAILER_AUDIT),
        0,sizeof(frame),p,1000,MACH_PORT_NULL));
    assert(frame.trailer.msgh_trailer_size==sizeof(frame.trailer));
    app=frame.trailer.msgh_audit;
    assert(app.val[5]==(uint32_t)getpid() && app.val[7]);
    close_port(p,true);
}
static bool peer(const audit_token_t *sender,void *context) {
    assert(context==&authority);
    return !memcmp(sender->val,app.val,sizeof(app.val));
}
bool ohc_identity_check(const audit_token_t *sender,void *context) {
    const ohc_receipt_identity *identity=context;
    return identity->configured && identity->hash[0]==42 && peer(sender,&authority);
}
static bool client_admits(const audit_token_t *sender,uint64_t attempt,uint64_t deadline,
    const uint8_t guard_tag[16],const ohc_video_binding *video,void *context) {
    return peer(sender,context) && attempt==authority.pin.attempt && deadline==originalDeadline &&
        !memcmp(authority.pin.guard,guard_tag,16) &&
        !memcmp(video,&authority.pin.binding.video,sizeof(*video));
}
static void request(ohc_owner_attempt *client,mach_port_t p,uint64_t deadline) {
    assert(ohc_owner_begin(client,p,authority.pin.attempt,deadline,true,peer,client_admits,&authority));
}

bool ohc_native_authority_binding(ohc_native_authority *a,ohc_native_binding *b) {
    assert(a==&authority);*b=a->pin.binding;return true;
}
bool ohc_native_authority_recovery(ohc_native_authority *a,int *dir,uint8_t tag_value[16]) {
    assert(a==&authority);*dir=a->directory;memcpy(tag_value,a->pin.guard,16);return true;
}
ohc_start_role_issuer *ohc_native_authority_start_roles(ohc_native_authority *a,ohc_start_role_pin *p) {
    assert(a==&authority && ++lookups==1);*p=a->pin;return a->issuer;
}
bool ohc_native_authority_effect(ohc_native_authority *a,ohc_native_effect e) {
    assert(a==&authority);
    switch(e) {
    case OHC_N_ARM:armed=true;return true;
    case OHC_N_UNLOAD_DAEMON:apple=false;return true;
    case OHC_N_UNLOAD_TOOL:return true;
    case OHC_N_UNLOAD_STACK:stack=false;return true;
    case OHC_N_LOAD_STACK:stack=true;return true;
    case OHC_N_START_ORIGINAL:assert(++starts==1);return true;
    case OHC_N_REVOKE:assert(++revokes==1);return true;
    default:assert(!"unexpected effect");return false;
    }
}
static ohc_native_sample facts(uint64_t q,bool prearm,ohc_native_child child) {
    ohc_native_sample s={.binding=authority.pin.binding,.query=q,.original=child,
        .fence=prearm?OHC_N_FENCE_PREARM:OHC_N_FENCE_ARMED,
        .apple_jobs=apple?OHC_N_PRESENT:OHC_N_ABSENT,.apple_processes=apple?OHC_N_PRESENT:OHC_N_ABSENT,
        .stack_job=stack?OHC_N_PRESENT:OHC_N_ABSENT,.stack_process=stack?OHC_N_PRESENT:OHC_N_ABSENT,
        .apple_btserver_le_job=apple?OHC_N_PRESENT:OHC_N_ABSENT,
        .off=OHC_N_OFF_OBSERVED,.recovery_helpers=OHC_N_ABSENT};
    memcpy(s.guard_incarnation,authority.pin.guard,16);return s;
}
bool ohc_native_authority_sample(ohc_native_authority *a,uint64_t q,ohc_native_sample *s) {
    /* This READY is from the exec probe. It must never seed the admission
     * adapter, and all other samples are required to use that adapter. */
    assert(a==&authority && q==1 && guardChild<0);
    read_all(guardProbe,&guardChild,sizeof(guardChild));assert(guardChild>0);
    *s=facts(q,false,OHC_N_NOT_STARTED);return true;
}
static int64_t fixture_clock(void *c) {assert(c==&authority);return now();}
static bool fixture_matches(void *c,const ohc_native_binding *b,const uint8_t guard_tag[16]) {
    return c==&authority && !memcmp(guard_tag,authority.pin.guard,16) &&
        ohc_native_bindings_equal(b,&authority.pin.binding);
}
static bool fixture_collect(void *c,uint64_t q,ohc_observer_phase phase,int64_t limit,ohc_observer_reply *out) {
    bool prearm=phase==OHC_OBSERVE_PREARM;
    assert(c==&authority && phase!=OHC_OBSERVE_FINAL && prearm==!armed);
    int64_t t=now();if(t>=limit)return false;
    *out=(ohc_observer_reply){.sampled_at=t,.sample=facts(q,prearm,ohc_native_fixed_original_state(&authority))};
    return true;
}
static bool observe(void *ctx,uint64_t q,ohc_native_sample_phase phase,ohc_native_sample *out) {
    assert(phase!=OHC_N_SAMPLE_FINAL);
    return ohc_recovery_observer_sample(ctx,q,
        phase==OHC_N_SAMPLE_PREARM?OHC_OBSERVE_PREARM:OHC_OBSERVE_RUNNING,out);
}
static void wait_until(int64_t t) {while(now()<t)assert(!poll(NULL,0,5));}
static void expect_cleared(mach_port_t p) {
    mach_port_type_t type=0;
    assert(!mach_port_type(mach_task_self(),p,&type) && (type&MACH_PORT_TYPE_DEAD_NAME));
    assert(!foregroundGrant.authority && !foregroundGrant.observer && !foregroundGrant.issuer);
    assert(foregroundGrant.sealed && foregroundGrant.spent && !startIssuer && !guardReady);
    ohc_start_foreground_roles f=ohc_start_role_take_foreground(authority.issuer,&authority,&authority.pin);
    assert(f.control<0 && f.media<0);
}

int main(int argc,char **argv) {
    assert(argc==2);const char *mode=argv[1];alarm(24);umask(077);
    bool missing=!strcmp(mode,"missing"),stale=!strcmp(mode,"stale"),
        timeout=!strcmp(mode,"timeout"),child_exit=!strcmp(mode,"child-exit"),success=!strcmp(mode,"success");
    assert(missing || stale || timeout || child_exit || success || !strcmp(mode,"stop"));
    capture_app();
    char path[]="/tmp/ohc-fixed-grant-XXXXXX";
    assert(mkdtemp(path));
    int64_t deadline=now()+(timeout?2500:9000);
    originalDeadline=(uint64_t)deadline*1000000+1234;
    authority=(ohc_native_authority){.directory=open(path,O_RDONLY|O_CLOEXEC),.pin={.attempt=19,.guard={9},.binding={
        .launch={.instance={1},.caller_token={2},.guard_token={3},.generation=4,
            .policy_epoch=5,.connection=6,.deadline=deadline},
        .video={.instance={1},.peer={7},.profile={8},.generation=4,.deadline=deadline}}}};
    assert(authority.directory>=0);
    int lease[2],collector[2];pair(lease);pair(collector);guardProbe=collector[0];
    ohc_lease_channel original_lease={.fd=lease[0],.generation=4,.deadline=deadline};
    authority.issuer=ohc_start_role_issuer_create_with_guard(&authority,&authority.pin,&original_lease,lease[1],collector[1]);
    assert(authority.issuer && original_lease.fd==-1);
    ohc_recovery_journal journal;
    assert(ohc_recovery_journal_open(&journal,authority.directory,&authority.pin.binding,authority.pin.guard)==OHC_R_FRESH);
    assert(ohc_native_fixed_attach_recovery(&authority,&journal));
    assert(ohc_native_fixed_launch_guard(&authority));

    ohc_recovery_observer observer_state={0};
    ohc_recovery_source source={.context=&authority,.matches=fixture_matches,.collect=fixture_collect};
    assert(ohc_recovery_observer_init(&observer_state,&source,&authority.pin.binding,authority.pin.guard,fixture_clock,&authority));
    mach_port_t p=port();
    ohc_fixed_foreground_input input={.identity={.configured=true,.hash={42}},.sender=app,
        .original_deadline_ns=originalDeadline,.receive=p};
    /* Guard READY alone cannot provision it. */
    assert(!ohc_native_fixed_provision_foreground(&authority,&input) && input.receive==p);
    ohc_native_candidate candidate={0};
    assert(ohc_native_begin_observed(&candidate,&authority,&authority.pin.binding,authority.pin.guard,
        now,observe,&observer_state));
    assert(ohc_native_fixed_checkpoint(&authority,&candidate));
    assert(!ohc_native_fixed_provision_foreground(&authority,&input) && input.receive==p);
    if(!missing) {
        input.observer=&observer_state;
        input.sender.val[7]^=1;
        assert(!ohc_native_fixed_provision_foreground(&authority,&input) && input.receive==p);
        input.sender=app;
        assert(ohc_native_fixed_provision_foreground(&authority,&input) && !MACH_PORT_VALID(input.receive));
        assert(foregroundGrant.issuer==authority.issuer && foregroundGrant.issuer==startIssuer &&
            foregroundGrant.pin.attempt==startPin.attempt && foregroundGrant.original_deadline_ns==originalDeadline &&
            !memcmp(foregroundGrant.pin.guard,startPin.guard,16) &&
            ohc_native_bindings_equal(&foregroundGrant.pin.binding,&startPin.binding) && foregroundGrant.observer==&observer_state);
        mach_port_t replacement=port();input.receive=replacement;
        assert(!ohc_native_fixed_provision_foreground(&authority,&input) && input.receive==replacement);
        close_port(replacement,true);
    }
    ohc_owner_attempt client={0};ohc_owner_session session=OHC_OWNER_SESSION_EMPTY;
    ohc_receipt_attempt diagnostic={0};
    if(success)assert(ohc_receipt_begin(&diagnostic,p,authority.pin.attempt,
        originalDeadline,true,peer,&authority));
    if(success || missing)request(&client,p,originalDeadline);
    while(candidate.state!=OHC_N_ACTIVE) {
        if(success)assert(queued(p)==2);
        if(success || missing)assert(ohc_owner_poll(&client,authority.pin.attempt,true,&session)==OHC_OWNER_PENDING);
        assert(ohc_native_tick(&candidate,now()));
        assert(ohc_native_fixed_checkpoint(&authority,&candidate));
    }
    assert(starts==1 && lookups==1 && journal.last.child==OHC_R_RUNNING);
    assert(!ohc_native_fixed_apply(&authority,OHC_N_START_ORIGINAL));
    pid_t owner=originalChild;assert(owner>0 && owner!=guardChild);tag(guardProbe,'L');
    if(success) {
        /* Destroying the unused send-once right can notify the requester;
         * it must not receive a valid diagnostic receipt. */
        assert(queued(p)==1);
        assert(ohc_receipt_poll(&diagnostic,authority.pin.attempt,true)!=OHC_RECEIPT_OBSERVED);
        assert(!foregroundGrant.spent);
        assert(ohc_owner_poll(&client,authority.pin.attempt,true,&session)==OHC_OWNER_PENDING);
        ohc_receipt_cancel(&diagnostic);
        assert(ohc_native_fixed_checkpoint(&authority,&candidate));
        assert(ohc_owner_poll(&client,authority.pin.attempt,true,&session)==OHC_OWNER_GRANTED);
        pid_t peer_pid;read_all(session.control,&peer_pid,sizeof(peer_pid));assert(peer_pid==owner);
        tag(session.control,'C');tag(session.media,'M');write_tag(session.control,'c');write_tag(session.media,'m');tag(session.control,'R');
        ohc_owner_session_close(&session);
        request(&client,p,originalDeadline);
        assert(ohc_native_fixed_checkpoint(&authority,&candidate));
        assert(ohc_owner_poll(&client,authority.pin.attempt,true,&session)!=OHC_OWNER_GRANTED);
    } else if(missing) {
        assert(ohc_owner_poll(&client,authority.pin.attempt,true,&session)==OHC_OWNER_PENDING);
        assert(!foregroundGrant.issuer && !foregroundGrant.observer);
    } else if(stale) {
        wait_until(observer_state.baseline_at+OHC_OBSERVER_WINDOW_MS);
        request(&client,p,originalDeadline);
        assert(ohc_native_fixed_checkpoint(&authority,&candidate));
        assert(ohc_owner_poll(&client,authority.pin.attempt,true,&session)==OHC_OWNER_DENIED && !foregroundGrant.spent);
    } else if(timeout) {
        request(&client,p,originalDeadline);
        wait_until(deadline+1);
        /* Expiry alone revokes launcher custody, before the lifecycle Stop.
         * Do not tick recovery from ACTIVE here: the real Guard persists
         * WAIT_EXIT before a recovery tick can observe and advance past it. */
        assert(ohc_native_fixed_original_state(&authority)==OHC_N_CHILD_RUNNING);
        assert(!candidate.revoked && revokes==0);
        expect_cleared(p);
    } else if(child_exit) {
        request(&client,p,originalDeadline);
        assert(!kill(owner,SIGTERM));
        while(ohc_native_fixed_original_state(&authority)==OHC_N_CHILD_RUNNING)assert(!poll(NULL,0,5));
        expect_cleared(p);
    } else {
        request(&client,p,originalDeadline+1); /* right ms, wrong original ns */
        assert(ohc_native_fixed_checkpoint(&authority,&candidate));
        assert(ohc_owner_poll(&client,authority.pin.attempt,true,&session)!=OHC_OWNER_GRANTED && !foregroundGrant.spent);
    }
    ohc_owner_cancel(&client);
    assert(ohc_native_stop(&candidate,4) && revokes==1);
    assert(ohc_native_fixed_checkpoint(&authority,&candidate));
    assert(journal.last.state==OHC_N_WAIT_EXIT && journal.last.revoked);
    if(!missing)expect_cleared(p);
    assert(ohc_native_fixed_quiesce(&authority));
    assert(ohc_native_fixed_original_state(&authority)==OHC_N_CHILD_EXITED);
    assert(waitpid(owner,NULL,WNOHANG)<0 && errno==ECHILD);
    close_port(p,missing);

    /* This is the order the same-executor adapter must preserve: transaction
     * context cleared before destroying either borrowed input. */
    memset(&observer_state,0,sizeof(observer_state));
    ohc_start_role_issuer_destroy(authority.issuer);
    tag(guardProbe,'E');write_tag(guardProbe,'Q');
    int status;assert(waitpid(guardChild,&status,0)==guardChild && WIFEXITED(status) && !WEXITSTATUS(status));
    close(guardProbe);
    ohc_recovery_journal_close(&journal);
    assert(!unlinkat(authority.directory,"recovery.journal",0) && !unlinkat(authority.directory,"recovery.lock",0));
    assert(!close(authority.directory) && !rmdir(path));
    printf("PASS launcher foreground %s (isolated Darwin transaction)\n",mode);
    return 0;
}
