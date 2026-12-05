#include "../theos/scan-owner/ScanLaunchCandidate.h"
#include "../theos/scan-owner/ScanVideoChannel.h"
#include <assert.h>
#include <stdio.h>
#include <string.h>
/* Separate test executable links this inert backend INSTEAD OF unavailable.c.
 * Never linked into App/owner/deployment. No owner admission or platform effect.
 * Exercise original lease grammar, fixed sequencing and recovery consumption. */
struct ohc_launch_actor {ohc_lease_guard lease;ohc_launch_binding binding;};
static struct ohc_launch_actor actor;
static const uint8_t incarnation[16]={7};
static unsigned mode,arm_count,start_count,stop_count,queries;
static bool complete;
static void reset(void) {
    memset(&actor,0,sizeof(actor));mode=arm_count=start_count=stop_count=queries=0;complete=false;
    actor.binding=(ohc_launch_binding){.generation=7,.connection=19,.policy_epoch=2,.deadline=1000};
    actor.binding.instance[0]=1;actor.binding.caller_token[7]=3;actor.binding.guard_token[7]=4;
}
ohc_launch_actor *ohc_launch_platform_open(int fd,bool resume,ohc_launch_binding *b,uint8_t pin[16]) {
    if(fd!=3 || mode==1)return NULL;
    if(!resume)assert(!actor.lease.armed);
    *b=actor.binding;
    if(mode!=19)memcpy(pin,incarnation,16);
    return &actor;
}
bool ohc_launch_platform_arm(ohc_launch_actor *a,const ohc_launch_binding *b) {
    arm_count++;ohc_lease_frame f={OHC_L_ARM,b->generation,1,b->deadline,0,0};
    return mode!=2 && ohc_lease_step(&a->lease,&f,10);
}
bool ohc_launch_platform_start_original(ohc_launch_actor *a,const ohc_launch_binding *b) {
    assert(arm_count==1);start_count++;ohc_lease_frame f={OHC_L_TAKEOVER,b->generation,2,b->deadline,0,0};
    return mode!=3 && ohc_lease_step(&a->lease,&f,11);
}
void ohc_launch_platform_stop(ohc_launch_actor *a,const ohc_launch_binding *b) {
    assert(a==&actor && b->generation==actor.binding.generation);stop_count++;
}
bool ohc_launch_platform_query(ohc_launch_actor *a,uint64_t q,ohc_launch_observation *o) {
    assert(a==&actor);queries++;
    if(mode==4)return false;
    *o=(ohc_launch_observation){.binding=a->binding,.query=q,.actor_live=true,
        .original_execution_exited=complete,.apple_jobs_restored=complete,
        .baseline_registered=complete,.btstack_off_observed=complete,.guard_finalized=complete};
    memcpy(o->guard_incarnation,incarnation,16);
    switch(mode) {
        case 5:o->query--;break;case 6:o->binding.instance[15]^=1;break;
        case 7:o->binding.generation++;break;case 8:o->binding.guard_token[7]++;break;
        case 9:o->binding.deadline++;break;case 10:o->actor_live=false;break;
        case 11:o->original_execution_exited=false;break;case 12:o->apple_jobs_restored=false;break;
        case 13:o->baseline_registered=false;break;case 14:o->btstack_off_observed=false;break;
        case 15:o->guard_finalized=false;break;case 16:o->binding.caller_token[7]++;break;
        case 17:o->binding.connection++;break;case 18:o->binding.policy_epoch++;break;
        case 20:memset(o->guard_incarnation,0,16);break;
        case 21:o->guard_incarnation[15]++;break;
    }return true;
}
void ohc_launch_platform_close(ohc_launch_actor *a) {assert(a==&actor);}
static void launch(void) {
    assert(!ohc_lease_production_available());
    for(unsigned failure=1;failure<=18;failure++) {
        reset();ohc_launch_candidate s;ohc_launch_init(&s);
        if(failure<=3) {
            mode=failure;assert(!ohc_launch_begin(&s,3,10));assert(s.status==OHC_LAUNCH_FENCED);
            assert(failure!=2 || !start_count);
        }else{
            assert(ohc_launch_begin(&s,3,10));assert(s.status==OHC_LAUNCH_ACTIVE && arm_count==1 && start_count==1);
            ohc_launch_stop(&s);ohc_launch_stop(&s);assert(stop_count==1);
            complete=true;mode=failure;assert(!ohc_launch_refresh(&s,20));assert(s.status==OHC_LAUNCH_FENCED);
        }
        ohc_launch_dispose(&s);assert(s.status==OHC_LAUNCH_FENCED);
    }
    reset();ohc_launch_candidate s;ohc_launch_init(&s);assert(ohc_launch_begin(&s,3,10));
    ohc_launch_stop(&s);assert(!ohc_launch_refresh(&s,20));assert(!complete && queries==1);
    /* Cleaned/worker return are separate: original lease permits ASK only when
     * all three original completion flags are present, never marks restored. */
    ohc_lease_frame f={OHC_L_COMPLETE,7,3,1000,7,0};assert(ohc_lease_step(&actor.lease,&f,21));
    f=(ohc_lease_frame){OHC_L_RESTORE,7,4,1000,0,0};assert(ohc_lease_step(&actor.lease,&f,22));
    assert(!actor.lease.restored && !ohc_launch_refresh(&s,23));
    complete=true;assert(ohc_launch_refresh(&s,24));assert(s.status==OHC_LAUNCH_RESTORED);ohc_launch_dispose(&s);
    reset();ohc_launch_init(&s);assert(ohc_launch_begin(&s,3,10));ohc_launch_dispose(&s);
    ohc_launch_init(&s);assert(!ohc_launch_resume(&s,3,20));assert(s.status==OHC_LAUNCH_FENCED);
    complete=true;assert(ohc_launch_refresh(&s,1001));assert(s.status==OHC_LAUNCH_RESTORED);
    ohc_launch_dispose(&s);
    reset();complete=true;ohc_launch_init(&s);assert(ohc_launch_resume(&s,3,1001));
    assert(s.status==OHC_LAUNCH_RESTORED && s.binding.deadline==1000 && queries==1 &&
        !arm_count && !start_count && stop_count==1);
    ohc_launch_dispose(&s);
    const unsigned rejected_resume[]={5,10,19,20,21}; /* stale, historical-only, missing pin, zero, different */
    for(size_t i=0;i<sizeof(rejected_resume)/sizeof(*rejected_resume);i++) {
        reset();mode=rejected_resume[i];complete=true;ohc_launch_init(&s);
        assert(!ohc_launch_resume(&s,3,1001));
        assert(s.status==OHC_LAUNCH_FENCED && !arm_count && !start_count);
        if(mode==19) {
            assert(!s.actor && !queries && !stop_count);
            assert(!ohc_launch_refresh(&s,1002));
        } else assert(queries==1 && stop_count==1 && s.binding.deadline==1000);
        ohc_launch_dispose(&s);assert(s.status==OHC_LAUNCH_FENCED);
    }
    /* A fully populated but untrustworthy final observation cannot unlock
     * another Start, including after closing the observation channel. */
    const unsigned rejected_final[]={4,5,21}; /* source lost, stale query, wrong incarnation */
    for(size_t i=0;i<sizeof(rejected_final)/sizeof(*rejected_final);i++) {
        reset();ohc_launch_init(&s);
        assert(ohc_launch_begin(&s,3,10));
        ohc_launch_stop(&s);
        complete=true;mode=rejected_final[i];
        assert(!ohc_launch_refresh(&s,1001));
        assert(s.status==OHC_LAUNCH_FENCED && queries==1 && stop_count==1);
        assert(!ohc_launch_begin(&s,3,1002));
        ohc_launch_dispose(&s);
        assert(s.status==OHC_LAUNCH_FENCED && !s.actor);
        assert(!ohc_launch_begin(&s,3,1003));
        assert(arm_count==1 && start_count==1 && queries==1 && s.binding.deadline==1000);
    }
    reset();mode=19;ohc_launch_init(&s);assert(!ohc_launch_begin(&s,3,10));
    assert(s.status==OHC_LAUNCH_FENCED && !s.actor && !queries && !arm_count && !start_count);
    puts("RECEIVER_LAUNCH_CANDIDATE_CASES_OK=31;INERT_BACKEND;PRODUCTION_ADMISSION=DENIED");
}
static const uint8_t au[]={0,0,0,1,0x65,0x11,0x22,0x33};
static unsigned units;
static unsigned results;
static bool sink(void *ctx,const uint8_t *b,size_t n,int64_t pts,bool gap) {
    assert(ctx==&units && n==sizeof(au) && !memcmp(b,au,n) && pts==90000 && gap);
    units++;return true;
}
static bool acceptResult(void *ctx,const ohc_video_result *r) {
    assert(ctx==&results && r->sequence==1 && r->state==OHC_VIDEO_RESULT_ENQUEUED);
    assert(r->decoded_frames==0 && r->enqueued_frames==1 && r->displayed_frames==0);
    results++;return true;
}
static void media(void) {
    ohc_video_binding b={.generation=7,.deadline=1000};b.instance[0]=1;b.peer[0]=2;b.profile[0]=3;
    uint8_t tx[512],rx[512],wire[512];ohc_video_channel t,r;size_t n;
    assert(ohc_video_channel_init(&t,&b,tx,sizeof(tx),true,10));
    assert(ohc_video_channel_init(&r,&b,rx,sizeof(rx),false,10));
    assert(ohc_video_channel_queue(&t,au,sizeof(au),90000,true,11));
    assert(!ohc_video_channel_queue(&t,au,sizeof(au),90000,true,11)); // bounded backpressure
    const uint8_t *p=ohc_video_channel_pending(&t,&n,11);memcpy(wire,p,n);size_t count=n;
    for(size_t at=0;at<count;at++) {
        assert(ohc_video_channel_feed(&r,wire+at,1,12,sink,&units));
        assert(units==(at+1==count?1U:0U));
        assert(ohc_video_channel_written(&t,1,12));
    }
    assert(!t.used && t.awaiting_result && r.sequence==1 && units==1);
    assert(!ohc_video_channel_queue(&t,au,sizeof(au),90000,true,12)); // waits for foreground result
    ohc_video_result result={.binding=b,.sequence=1,.enqueued_frames=1,.state=OHC_VIDEO_RESULT_ENQUEUED};
    uint8_t response[OHC_VIDEO_RESULT_FRAME];assert(ohc_video_result_encode(&result,response));
    ohc_video_result_channel rc;assert(ohc_video_result_channel_init(&rc,&b,10));
    for(size_t at=0;at<sizeof(response);at+=3) {
        size_t part=sizeof(response)-at;if(part>3)part=3;
        assert(ohc_video_result_channel_feed(&rc,response+at,part,12,acceptResult,&results));
        assert(results==(at+part==sizeof(response)?1U:0U));
    }
    assert(ohc_video_channel_acknowledged(&t,1,13) && !t.awaiting_result);
    assert(ohc_video_channel_queue(&t,au,sizeof(au),90000,true,13));
    assert(!ohc_video_channel_acknowledged(&t,2,13));
    ohc_video_result_channel_close(&rc);ohc_video_channel_close(&t);
    for(size_t i=0;i<sizeof(tx);i++)assert(!tx[i]);
    assert(!ohc_video_channel_feed(&r,wire,count,13,sink,&units));assert(r.closed && units==1); // replay
    for(unsigned which=0;which<7;which++) {
        ohc_video_binding bad=b;
        if(which==0)bad.instance[15]++;if(which==1)bad.peer[31]++;if(which==2)bad.profile[31]++;
        if(which==3)bad.generation++;if(which==4)bad.deadline++;
        assert(ohc_video_channel_init(&r,&bad,rx,sizeof(rx),false,10));
        uint8_t copy[512];memcpy(copy,wire,count);
        if(which==5)copy[120]=0x7f;if(which==6)copy[127]=1;
        assert(!ohc_video_channel_feed(&r,copy,count,12,sink,&units));assert(r.closed && units==1);
        for(size_t i=0;i<sizeof(rx);i++)assert(!rx[i]);
    }
    assert(ohc_video_channel_init(&r,&b,rx,sizeof(rx),false,10));
    assert(ohc_video_channel_feed(&r,wire,17,11,sink,&units));
    ohc_video_channel_close(&r);assert(!ohc_video_channel_feed(&r,wire+17,count-17,12,sink,&units));
    assert(ohc_video_channel_init(&r,&b,rx,sizeof(rx),false,10));
    assert(!ohc_video_channel_feed(&r,wire,count,1000,sink,&units));
    assert(ohc_video_channel_init(&r,&b,rx,sizeof(rx),false,20));
    assert(!ohc_video_channel_feed(&r,wire,count,19,sink,&units));
    puts("RECEIVER_PRIVATE_AU_RESULT_CASES_OK=15;FRAGMENTED_AU_AND_ACK=1;ONE_SLOT_HELD_UNTIL_ACK=1;VISIBLE=0");
}
int main(void) {launch();media();return 0;}
