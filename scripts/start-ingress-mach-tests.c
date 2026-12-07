#define _DARWIN_C_SOURCE 1
#include "../theos/mach-receipt-candidate/StartIngressMach.h"
#include "../theos/mach-receipt-candidate/Rendezvous.h"
#include <assert.h>
#include <poll.h>
#include <spawn.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

#ifndef OHC_START_TEST_UI
#define OHC_START_TEST_UI 0
#endif
enum {GOOD, WRONG_UI, WRONG_LAUNCHER, ABANDON, WRONG_PROFILE, WRONG_PEER, WRONG_SIZE,
      CONFIGURATION, RECOVERY, WRONG_REFUSAL_LAUNCHER, UNKNOWN_REFUSAL, MODES};
static ohc_start_error refusal(int mode) {
    if(mode==CONFIGURATION)return OHC_START_ERROR_CONFIGURATION_REJECTED;
    if(mode==UNKNOWN_REFUSAL)return OHC_START_ERROR_POLICY_MISSING;
    return OHC_START_ERROR_RECOVERY_BACKEND_UNAVAILABLE;
}
static void input(int fd,char expected) {
    struct pollfd event={.fd=fd,.events=POLLIN};char byte=0;
    assert(poll(&event,1,6500)==1 && read(fd,&byte,1)==1 && byte==expected);
}
static void output(int fd,char byte) {assert(write(fd,&byte,1)==1);}
static ohc_start_trust_policy pins(const char *file) {
    ohc_start_trust_policy p={.epoch=42,.media_peer={2},.media_profile={3},
        .video_width=1280,.video_height=720};
    FILE *f=fopen(file,"rb");assert(f);
    assert(fread(p.hash[OHC_START_UI],1,OHC_START_CDHASH_SIZE,f)==OHC_START_CDHASH_SIZE);
    assert(fread(p.hash[OHC_START_LAUNCHER],1,OHC_START_CDHASH_SIZE,f)==OHC_START_CDHASH_SIZE);
    assert(!fclose(f));return p;
}
#if OHC_START_TEST_UI
static const struct timespec turn={.tv_nsec=10000000};
int main(int argc,char **argv) {
    assert(argc==6);alarm(10);
    ohc_start_trust_policy p=pins(argv[2]);
    const int mode=atoi(argv[3]), ready=atoi(argv[4]), finish=atoi(argv[5]);
    mach_port_t ingress=MACH_PORT_NULL;
    assert(bootstrap_look_up(bootstrap_port,argv[1],&ingress)==KERN_SUCCESS);
    if(mode==WRONG_LAUNCHER || mode==WRONG_REFUSAL_LAUNCHER)p.hash[OHC_START_LAUNCHER][0]^=1;
    if(mode==WRONG_PROFILE)p.media_profile[0]^=1;
    if(mode==WRONG_PEER)p.media_peer[0]^=1;
    if(mode==WRONG_SIZE)p.video_width++;
    ohc_start_pending pending={0};ohc_start_offer offer={0};
    assert(ohc_start_mach_begin(ingress,&pending));
    assert(!mach_port_deallocate(mach_task_self(),ingress));
    output(finish,'R');input(ready,'P');
    if(mode==ABANDON) {
        ohc_start_mach_abandon(&pending);output(finish,'X');input(ready,'X');return 0;
    }
    ohc_start_result result=OHC_START_WAIT;
    ohc_start_error failure=OHC_START_ERROR_GENERIC;
    for(int i=0;i<600 && result==OHC_START_WAIT;i++) {
        result=ohc_start_mach_poll(&pending,&p,&offer,&failure);
        if(result==OHC_START_WAIT)(void)nanosleep(&turn,NULL);
    }
    const bool refused=mode==CONFIGURATION || mode==RECOVERY;
    assert(!pending.reply && result==(mode==GOOD?OHC_START_ACCEPTED:refused?OHC_START_REFUSED:OHC_START_REJECTED));
    assert(failure==(refused?refusal(mode):OHC_START_ERROR_GENERIC));
    if(mode==GOOD) {
        assert(offer.attempt==42 && offer.video.generation==7 && offer.launcher.val[7] &&
            offer.width==1280 && offer.height==720 && offer.guard[0]==8);
        const uint64_t original=offer.attempt;
        offer.attempt++;
        assert(ohc_start_mach_cancel(&offer));
        offer.attempt=original;
        assert(ohc_start_mach_cancel(&offer));
        assert(ohc_start_mach_poll(&pending,&p,&offer,&failure)==OHC_START_REJECTED);
    } else assert(!offer.grant && !offer.cancel);
    if(refused) {
        assert(ohc_start_mach_poll(&pending,&p,&offer,&failure)==OHC_START_REJECTED);
        assert(failure==refusal(mode)); /* a consumed request cannot overwrite its first result */
    }
    ohc_start_offer_close(&offer);
    output(finish,'X');input(ready,'X');return 0;
}
#else
static bool refusal_mode(int mode) {return mode>=CONFIGURATION && mode<MODES;}
static uint64_t clock_ns(void) {
    struct timespec t;assert(!clock_gettime(CLOCK_MONOTONIC,&t));
    return (uint64_t)t.tv_sec*UINT64_C(1000000000)+(uint64_t)t.tv_nsec;
}
static mach_port_t make_port(ohc_start_offer *offer,bool grant) {
    mach_port_t port=MACH_PORT_NULL;
    assert(!mach_port_allocate(mach_task_self(),MACH_PORT_RIGHT_RECEIVE,&port));
    assert(!mach_port_insert_right(mach_task_self(),port,port,MACH_MSG_TYPE_MAKE_SEND));
    if(grant)offer->grant=port;else offer->cancel=port;
    return port;
}
static void run(char *ui,char *path,char *service,mach_port_t ingress,int mode) {
    int ready[2],finish[2];assert(!pipe(ready) && !pipe(finish));
    posix_spawn_file_actions_t act;assert(!posix_spawn_file_actions_init(&act));
    assert(!posix_spawn_file_actions_addclose(&act,ready[1]) && !posix_spawn_file_actions_addclose(&act,finish[0]));
    char m[16],a[16],b[16];
    snprintf(m,sizeof(m),"%d",mode);snprintf(a,sizeof(a),"%d",ready[0]);snprintf(b,sizeof(b),"%d",finish[1]);
    char *const argv[]={ui,service,path,m,a,b,NULL},*const env[]={NULL};
    pid_t pid=-1;assert(!posix_spawn(&pid,ui,&act,NULL,argv,env) && pid>0);
    posix_spawn_file_actions_destroy(&act);close(ready[0]);close(finish[1]);
    input(finish[0],'R');
    ohc_start_trust_policy policy=pins(path);
    if(mode==WRONG_UI)policy.hash[OHC_START_UI][0]^=1;
    ohc_start_request request={0};
    assert(ohc_start_mach_take(ingress,&policy,&request)==(mode!=WRONG_UI));
    const audit_token_t ui_token=request.ui;
    const uint64_t deadline=clock_ns()+UINT64_C(4000000000);
    ohc_start_offer offer={.attempt=42,.deadline_ns=deadline,.guard={8},.width=1280,.height=720,
        .video={.instance={1},.peer={2},.profile={3},.generation=7,.deadline=(int64_t)(deadline/UINT64_C(1000000))}};
    const mach_port_t grant=make_port(&offer,true),cancel=make_port(&offer,false);
    assert(ohc_start_request_can_reply(&request)==(mode!=WRONG_UI));
    if(mode==ABANDON){output(ready[1],'P');input(finish[0],'X');}
    if(mode==ABANDON)assert(!ohc_start_request_can_reply(&request));
    if(refusal_mode(mode)) {
        output(ready[1],'P');
        assert(ohc_start_mach_refuse(&request,&policy,refusal(mode))==(mode!=UNKNOWN_REFUSAL));
        assert(!request.reply && !ohc_start_mach_refuse(&request,&policy,OHC_START_ERROR_CONFIGURATION_REJECTED));
        assert(!ohc_start_mach_reply(&request,&policy,&offer));
        input(finish[0],'X');
    } else if(mode!=WRONG_UI) {
        assert(ui_token.val[5]==(uint32_t)pid && ui_token.val[7]);
        assert(ohc_start_mach_reply(&request,&policy,&offer)==(mode!=ABANDON));
        assert(!request.reply && !ohc_start_mach_reply(&request,&policy,&offer));
    } else assert(!request.reply);
    if(mode!=ABANDON && !refusal_mode(mode)){output(ready[1],'P');input(finish[0],'X');}
    if(mode==GOOD) {
        assert(ohc_start_app_live(&ui_token,&policy));
        assert(!ohc_start_mach_cancelled(cancel,&policy,&ui_token,42,deadline));
        assert(ohc_start_mach_cancelled(cancel,&policy,&ui_token,42,deadline));
        assert(!ohc_start_mach_cancelled(cancel,&policy,&ui_token,42,deadline));
    }
    ohc_start_offer_close(&offer);
    assert(!mach_port_mod_refs(mach_task_self(),grant,MACH_PORT_RIGHT_RECEIVE,-1));
    assert(!mach_port_mod_refs(mach_task_self(),cancel,MACH_PORT_RIGHT_RECEIVE,-1));
    output(ready[1],'X');close(ready[1]);close(finish[0]);
    int status=0;assert(waitpid(pid,&status,0)==pid && WIFEXITED(status) && WEXITSTATUS(status)==0);
    if(mode==GOOD)assert(!ohc_start_app_live(&ui_token,&policy));
}
int main(int argc,char **argv) {
    assert(argc==3);alarm(35);
    char name[96];snprintf(name,sizeof(name),"org.openhc.scan-start.fixture.%d.%08x",(int)getpid(),arc4random());
    mach_port_t ingress=MACH_PORT_NULL;
    assert(bootstrap_check_in(bootstrap_port,name,&ingress)==KERN_SUCCESS);
    for(int mode=0;mode<MODES;mode++)run(argv[1],argv[2],name,ingress,mode);
    assert(!mach_port_mod_refs(mach_task_self(),ingress,MACH_PORT_RIGHT_RECEIVE,-1));
    puts("START_MACH_INGRESS_OK=11;SIGNED_PRESENTATION;KERNEL_AUDIT;SINGLE_TERMINAL_REFUSAL;NO_NATIVE_EFFECTS");
    return 0;
}
#endif
