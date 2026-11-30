#include "receiver-recovery-test-support.h"
#include <assert.h>
#include <stdio.h>
static unsigned checked;
#define CHECK(v) do {assert(v);checked++;} while(0)
int main(void) {
    ohc_recovery_record r=test_record(),out={0};uint8_t bytes[OHC_RECOVERY_RECORD_SIZE],again[OHC_RECOVERY_RECORD_SIZE];
    CHECK(ohc_recovery_record_encode(&r,bytes));CHECK(ohc_recovery_record_decode(&out,bytes));
    CHECK(ohc_native_bindings_equal(&r.binding,&out.binding));
    CHECK(ohc_recovery_record_encode(&out,again));CHECK(!memcmp(bytes,again,sizeof(bytes)));
    for(unsigned i=0;i<sizeof(bytes);i++) {bytes[i]^=1;CHECK(!ohc_recovery_record_decode(&out,bytes));bytes[i]^=1;}
    for(unsigned i=0;i<13;i++) {
        ohc_recovery_record bad=r;
        switch(i) {
            case 0:bad.sequence=0;break;case 1:bad.sequence=65;break;
            case 2:bad.state=(ohc_native_state)255;break;case 3:bad.child=(ohc_recovery_child)255;break;
            case 4:bad.intent=OHC_N_EFFECT_COUNT+1;break;case 5:memset(bad.guard_incarnation,0,16);break;
            case 6:bad.binding.launch.deadline=0;break;case 7:bad.binding.video.deadline++;break;
            case 8:bad.binding.video.generation++;break;case 9:bad.binding.video.instance[0]++;break;
            case 10:memset(bad.binding.video.peer,0,32);break;
            case 11:memcpy(bad.binding.launch.caller_token,bad.binding.launch.guard_token,32);break;
            case 12:bad.state=OHC_N_RESTORED;break;
        }
        CHECK(!ohc_recovery_record_encode(&bad,again));
    }
    for(unsigned i=0;i<12;i++) {
        ohc_recovery_record bad=r;bad.sequence++;
        switch(i) {
            case 0:bad.binding.launch.instance[0]++;bad.binding.video.instance[0]++;break;
            case 1:bad.binding.launch.caller_token[0]++;break;case 2:bad.binding.launch.guard_token[0]++;break;
            case 3:bad.binding.launch.generation++;bad.binding.video.generation++;break;
            case 4:bad.binding.launch.deadline++;bad.binding.video.deadline++;break;
            case 5:bad.binding.launch.connection++;break;case 6:bad.binding.launch.policy_epoch++;break;
            case 7:bad.binding.video.peer[0]++;break;case 8:bad.binding.video.profile[0]++;break;
            case 9:bad.guard_incarnation[0]++;break;case 10:bad.sequence++;break;
            case 11:bad.child=OHC_R_RUNNING;break;
        }CHECK(!ohc_recovery_record_follows(&r,&bad));
    }
    ohc_recovery_record next=r;next.sequence++;next.state=OHC_N_RELEASE_APPLE;
    CHECK(ohc_recovery_record_follows(&r,&next));r=next;
    next.sequence++;next.state=OHC_N_RELEASE_STACK;CHECK(ohc_recovery_record_follows(&r,&next));r=next;
    next.sequence++;next.state=OHC_N_START;next.child=OHC_R_SPAWN_INTENT;
    next.intent=OHC_N_START_ORIGINAL+1;CHECK(ohc_recovery_record_follows(&r,&next));r=next;
    next.sequence++;next.child=OHC_R_EXITED;CHECK(!ohc_recovery_record_follows(&r,&next));
    next.child=OHC_R_RUNNING;next.intent=0;CHECK(ohc_recovery_record_follows(&r,&next));r=next;
    next.sequence++;next.state=OHC_N_ACTIVE;CHECK(ohc_recovery_record_follows(&r,&next));r=next;
    next.sequence++;next.state=OHC_N_WAIT_EXIT;CHECK(!ohc_recovery_record_follows(&r,&next));
    next.revoked=true;CHECK(ohc_recovery_record_follows(&r,&next));r=next;
    next.sequence++;next.revoked=false;CHECK(!ohc_recovery_record_follows(&r,&next));
    next.revoked=true;next.child=OHC_R_EXITED;CHECK(ohc_recovery_record_follows(&r,&next));r=next;
    for(unsigned state=OHC_N_RESTORE_STACK_ABSENT;state<=OHC_N_RESTORED;state++) {
        next.sequence++;next.state=(ohc_native_state)state;
        CHECK(ohc_recovery_record_follows(&r,&next));CHECK(ohc_recovery_record_encode(&next,again));r=next;
    }
    next.sequence++;CHECK(!ohc_recovery_record_follows(&r,&next));
    r=test_record();r.state=OHC_N_UNRESOLVED;r.child=OHC_R_CHILD_UNKNOWN;
    next=r;next.sequence++;next.child=OHC_R_EXITED;CHECK(!ohc_recovery_record_follows(&r,&next));
    next.child=OHC_R_CHILD_UNKNOWN;next.state=OHC_N_VERIFY_FINAL;CHECK(!ohc_recovery_record_follows(&r,&next));
    next.state=OHC_N_UNRESOLVED;CHECK(ohc_recovery_record_follows(&r,&next));
    /* Full fixed-effect transaction: persisted intent precedes every effect,
     * exact original spawn ordering, wait exit, then fresh final observation.
     * The maximum journal bound must fit the real production progression. */
    r=test_record();
    static const struct {ohc_native_state state;int first,second;} phases[]={
        {OHC_N_NEW,OHC_N_ARM,-1},
        {OHC_N_RELEASE_APPLE,OHC_N_UNLOAD_DAEMON,OHC_N_UNLOAD_TOOL},
        {OHC_N_RELEASE_STACK,OHC_N_UNLOAD_STACK,-1},
        {OHC_N_START,OHC_N_LOAD_STACK,OHC_N_START_ORIGINAL},
        {OHC_N_ACTIVE,OHC_N_REVOKE,-1},
        {OHC_N_WAIT_EXIT,OHC_N_UNLOAD_STACK,-1},
        {OHC_N_RESTORE_STACK_ABSENT,OHC_N_LOAD_TOOL,OHC_N_LOAD_DAEMON},
        {OHC_N_RESTORE_APPLE,OHC_N_LOAD_STACK,-1},
        {OHC_N_VERIFY_BASELINE,-1,-1},
        {OHC_N_VERIFY_OFF,OHC_N_FINALIZE,-1},
        {OHC_N_VERIFY_FINAL,-1,-1}, {OHC_N_RESTORED,-1,-1}
    };
    for(unsigned i=0;i<sizeof(phases)/sizeof(phases[0]);i++) {
        if(r.state!=phases[i].state) {
            next=r;next.sequence++;next.state=phases[i].state;
            if(next.state==OHC_N_WAIT_EXIT)next.child=OHC_R_EXITED;
            CHECK(ohc_recovery_record_follows(&r,&next));r=next;
        }
        int effects[]={phases[i].first,phases[i].second};
        for(unsigned j=0;j<2;j++)if(effects[j]>=0) {
            next=r;next.sequence++;next.intent=(unsigned)effects[j]+1;
            if(effects[j]==OHC_N_REVOKE)next.revoked=true;
            if(effects[j]==OHC_N_START_ORIGINAL)next.child=OHC_R_SPAWN_INTENT;
            CHECK(ohc_recovery_record_follows(&r,&next));CHECK(ohc_recovery_record_encode(&next,again));r=next;
            next=r;next.sequence++;next.intent=0;
            if(effects[j]==OHC_N_START_ORIGINAL)next.child=OHC_R_RUNNING;
            CHECK(ohc_recovery_record_follows(&r,&next));r=next;
        }
    }
    CHECK(r.sequence<=OHC_RECOVERY_MAX_RECORDS && r.state==OHC_N_RESTORED);
    printf("RECOVERY_RECORD_ASSERTIONS=%u;NO_AUTHORITY_OR_EFFECTS\n",checked);return 0;
}
