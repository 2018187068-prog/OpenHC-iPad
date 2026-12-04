#include "receiver-recovery-test-support.h"
#include <assert.h>
#include <stdio.h>
static unsigned checked;
#define CHECK(v) do {assert(v);checked++;} while(0)

/* No issuance, filesystem, clock syscall or deployable authority here. */
enum { TEST_NO_RADIO=1 };
typedef enum { TEST_MISSING, TEST_FRESH, TEST_CONSUMED, TEST_HISTORICAL, TEST_UNKNOWN } test_state;
typedef struct {
    uint8_t boot[16];
    unsigned scope;
    int64_t signed_at;
    ohc_native_binding binding;
} test_terms;
typedef struct {
    test_state state;
    bool persist_ok;
} test_storage;

static void attempt(const test_terms *terms,const test_terms *pinned,
        const int64_t samples[2],test_storage *storage,unsigned *receipts) {
    static const uint8_t zero_boot[16]={0};
    int64_t start=pinned->signed_at,deadline=pinned->binding.launch.deadline;
    if(storage->state!=TEST_FRESH || terms->scope!=TEST_NO_RADIO || pinned->scope!=TEST_NO_RADIO ||
       !memcmp(terms->boot,zero_boot,sizeof(terms->boot)) ||
       memcmp(terms->boot,pinned->boot,sizeof(terms->boot)) ||
       !ohc_native_bindings_equal(&terms->binding,&pinned->binding) ||
       terms->signed_at!=start || start<0 || start>=deadline ||
       samples[0]<start || samples[0]>=deadline || samples[1]<samples[0] || samples[1]>=deadline) return;
    /* Simulate persist-before-action. Uncertain consumption cannot retry. */
    storage->state=storage->persist_ok?TEST_CONSUMED:TEST_UNKNOWN;
    if(storage->state==TEST_CONSUMED)++*receipts;
}

static void test_admin_once(void) {
    unsigned before=checked;
    const test_terms pinned={.boot={1,2,3},.scope=TEST_NO_RADIO,.signed_at=100,.binding=test_binding()};
    const int64_t end=pinned.binding.launch.deadline;
    const int64_t timely[]={pinned.signed_at,end-1};
    test_storage storage={.state=TEST_FRESH,.persist_ok=true};
    unsigned receipts=0;
    attempt(&pinned,&pinned,timely,&storage,&receipts);
    CHECK(receipts==1 && storage.state==TEST_CONSUMED);
    attempt(&pinned,&pinned,timely,&storage,&receipts);
    CHECK(receipts==1 && storage.state==TEST_CONSUMED);
    test_storage reopened={.state=storage.state,.persist_ok=true};
    unsigned after_reopen=0;
    attempt(&pinned,&pinned,timely,&reopened,&after_reopen);
    CHECK(after_reopen==0 && reopened.state==TEST_CONSUMED);

    enum { wrong_boot, no_boot, wrong_scope, wrong_instance, wrong_generation, wrong_peer, renew_deadline,
           changed_start, early_first, early_consume, empty_window,
           expired_first, expires_at_consume, no_first_clock, no_consume_clock, backwards,
           missing, historical, unknown, persist_failure };
    for(unsigned i=wrong_boot;i<=persist_failure;i++) {
        test_terms terms=pinned;
        test_terms observed=pinned;
        int64_t samples[]={timely[0],timely[1]};
        storage=(test_storage){.state=TEST_FRESH,.persist_ok=true};
        switch(i) {
            case wrong_boot: terms.boot[15]++;break;
            case no_boot: memset(terms.boot,0,sizeof(terms.boot));break;
            case wrong_scope: terms.scope++;break;
            case wrong_instance: terms.binding.launch.instance[0]++;terms.binding.video.instance[0]++;break;
            case wrong_generation: terms.binding.launch.generation++;terms.binding.video.generation++;break;
            case wrong_peer: terms.binding.video.peer[0]++;break;
            case renew_deadline: terms.binding.launch.deadline++;terms.binding.video.deadline++;break;
            case changed_start: terms.signed_at--;break;
            case early_first: samples[0]=pinned.signed_at-1;break;
            case early_consume: samples[1]=pinned.signed_at-1;break;
            case empty_window: observed.signed_at=terms.signed_at=end;samples[0]=end;samples[1]=end;break;
            case expired_first: samples[0]=end;samples[1]=end;break;
            case expires_at_consume: samples[1]=end;break;
            case no_first_clock: samples[0]=-1;break;
            case no_consume_clock: samples[1]=-1;break;
            case backwards: samples[1]=samples[0]-1;break;
            case missing: storage.state=TEST_MISSING;break;
            case historical: storage.state=TEST_HISTORICAL;break;
            case unknown: storage.state=TEST_UNKNOWN;break;
            case persist_failure: storage.persist_ok=false;break;
        }
        test_state expected=i==persist_failure?TEST_UNKNOWN:storage.state;
        receipts=0;
        attempt(&terms,&observed,samples,&storage,&receipts);
        CHECK(receipts==0 && storage.state==expected);
    }
    /* Restoring availability must not let an ambiguous consume retry. */
    reopened=(test_storage){.state=storage.state,.persist_ok=true};
    attempt(&pinned,&pinned,timely,&reopened,&receipts);
    CHECK(receipts==0 && reopened.state==TEST_UNKNOWN);
    printf("ADMIN_ONCE_FIXTURE_ASSERTIONS=%u;NO_ISSUANCE_OR_PERSISTENCE\n",checked-before);
}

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
    printf("RECOVERY_RECORD_ASSERTIONS=%u;NO_AUTHORITY_OR_EFFECTS\n",checked);
    test_admin_once();return 0;
}
