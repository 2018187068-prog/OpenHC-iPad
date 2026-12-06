#include "../theos/scan-owner/ScanNativeRecoveryCandidate.h"
#include "../theos/scan-owner/ScanRecoveryProcessInventory.h"
#include "../theos/scan-owner/ScanRecoveryServiceQueryInert.h"
#include <assert.h>
#include <errno.h>
#include <stdio.h>
#include <string.h>
typedef struct {
    ohc_service_query_result transport;
    ohc_service_lookup reply;
    bool leave_reply_untouched;
    unsigned calls;
} service_query_fixture;

static ohc_service_query_result query_fixture(void *context, const char *request, ohc_service_lookup *reply) {
    service_query_fixture *fixture = context;
    assert(!strcmp(request, "system/com.apple.BTServer.le"));
    assert(reply->scope == OHC_SERVICE_SCOPE_UNKNOWN && reply->status == OHC_SERVICE_LOOKUP_FAILED &&
           !reply->label && !reply->label_size);
    fixture->calls++;
    if (!fixture->leave_reply_untouched) {
        *reply = fixture->reply;
    }
    return fixture->transport;
}

/* Separate inert link. None of the native fixed effect code is linked here. */
struct ohc_native_authority {
    ohc_native_binding binding;
    ohc_native_sample sample;
    ohc_process_inventory inventory;
    service_query_fixture service;
};
static struct ohc_native_authority actor;
static const ohc_process_inventory_row unrelated[]={
    {10,"CarDisplaySim-old",sizeof("CarDisplaySim-old")-1},
    {11,"my-carplay_bt",sizeof("my-carplay_bt")-1}};
static const ohc_process_inventory_row helper_a[]={{10,"CarDisplaySim",sizeof("CarDisplaySim")-1}};
static const ohc_process_inventory_row helper_b[]={{10,"carplay_bt",sizeof("carplay_bt")-1}};
static const char btserver_le_label[] = "com.apple.BTServer.le";
static const ohc_service_lookup registered_le = {
    OHC_SERVICE_SCOPE_SYSTEM, OHC_SERVICE_LOOKUP_REGISTERED,
    btserver_le_label, sizeof(btserver_le_label) - 1
};
static const uint8_t incarnation[16]={7};
static unsigned effects[OHC_N_EFFECT_COUNT],mode;static int failedEffect=-1;
static int64_t clockNow,clockAfterSample;
static bool changeBindingDuringSample;
static int64_t fixture_now(void) {return clockNow;}
static bool begin_at(ohc_native_candidate *s,const uint8_t pin[16],int64_t time) {
    clockNow=time;
    return ohc_native_begin(s,&actor,&actor.binding,pin,fixture_now);
}
static bool fixedStateOverride;static ohc_native_child fixedState;static unsigned fixedStateReads;
ohc_native_authority *ohc_native_authority_acquire(void) {return NULL;}
bool ohc_native_authority_binding(ohc_native_authority *a,ohc_native_binding *b) {
    assert(a==&actor);*b=a->binding;return true;
}
bool ohc_native_authority_effect(ohc_native_authority *a,ohc_native_effect e) {(void)a;(void)e;return false;}
bool ohc_native_authority_owner_descriptors(ohc_native_authority *a,int64_t n,int *c,int *m) {(void)a;(void)n;(void)c;(void)m;return false;}
ohc_native_child ohc_native_fixed_original_state(ohc_native_authority *a) {assert(a==&actor);fixedStateReads++;return fixedStateOverride?fixedState:actor.sample.original;}
bool ohc_native_fixed_apply(ohc_native_authority *a,ohc_native_effect e) {
    assert(a==&actor && e>=0 && e<OHC_N_EFFECT_COUNT);effects[e]++;return (int)e!=failedEffect;
}
bool ohc_native_authority_sample(ohc_native_authority *a,uint64_t q,ohc_native_sample *o) {
    assert(a==&actor);*o=a->sample;o->binding=a->binding;o->query=q;
    memcpy(o->guard_incarnation,incarnation,16);
    o->recovery_helpers=ohc_recovery_helpers_observed(&a->inventory);
    const unsigned prior_queries = a->service.calls;
    o->apple_btserver_le_job = ohc_recovery_query_btserver_le(query_fixture, &a->service);
    assert(a->service.calls == prior_queries + 1);
    if(clockAfterSample!=INT64_MIN)clockNow=clockAfterSample;
    if(changeBindingDuringSample)a->binding.video.profile[0]++;
    switch(mode) {
        case 1:return false;case 2:o->query--;break;case 3:o->binding.launch.instance[15]++;break;
        case 4:o->binding.launch.caller_token[7]++;break;case 5:o->binding.launch.guard_token[7]++;break;
        case 6:o->binding.launch.generation++;break;case 7:o->binding.launch.policy_epoch++;break;
        case 8:o->binding.launch.connection++;break;case 9:o->binding.launch.deadline++;break;
        case 10:o->binding.video.instance[15]++;break;case 11:o->binding.video.peer[31]++;break;
        case 12:o->binding.video.profile[31]++;break;case 13:o->binding.video.generation++;break;
        case 14:o->binding.video.deadline++;break;case 15:o->fence=OHC_N_FENCE_UNKNOWN;break;
        case 16:o->original=OHC_N_CHILD_UNKNOWN;break;case 17:o->apple_jobs=OHC_N_UNKNOWN;break;
        case 18:o->apple_processes=OHC_N_UNKNOWN;break;case 19:o->stack_job=OHC_N_UNKNOWN;break;
        case 20:o->off=OHC_N_OFF_UNKNOWN;break;case 21:o->stack_process=OHC_N_UNKNOWN;break;
        case 22:memset(o->guard_incarnation,0,16);break;
        case 23:o->guard_incarnation[15]++;break;
    }return true;
}
static void reset(void) {
    memset(&actor,0,sizeof(actor));memset(effects,0,sizeof(effects));mode=0;failedEffect=-1;fixedStateOverride=false;fixedState=OHC_N_CHILD_UNKNOWN;fixedStateReads=0;
    actor.binding.launch=(ohc_launch_binding){.generation=7,.connection=19,.policy_epoch=2,.deadline=1000};
    actor.binding.launch.instance[0]=1;actor.binding.launch.caller_token[7]=3;actor.binding.launch.guard_token[7]=4;
    actor.binding.video=(ohc_video_binding){.generation=7,.deadline=1000};
    actor.binding.video.instance[0]=1;actor.binding.video.peer[0]=2;actor.binding.video.profile[0]=3;
    clockNow=0;clockAfterSample=INT64_MIN;changeBindingDuringSample=false;
    actor.sample=(ohc_native_sample){.fence=OHC_N_FENCE_PREARM,.original=OHC_N_NOT_STARTED,
        .apple_jobs=OHC_N_PRESENT,.apple_processes=OHC_N_PRESENT,
        .stack_job=OHC_N_PRESENT,.stack_process=OHC_N_PRESENT,.off=OHC_N_OFF_OBSERVED};
    actor.inventory=(ohc_process_inventory){OHC_PROCESS_INVENTORY_COMPLETE,unrelated,2};
    actor.service.transport=OHC_SERVICE_QUERY_COMPLETE;actor.service.reply=registered_le;
}
static void seed(const ohc_native_candidate *s) {
    actor.inventory=(ohc_process_inventory){0};
    actor.service.transport = OHC_SERVICE_QUERY_COMPLETE;
    actor.service.reply = (ohc_service_lookup){0};
    actor.sample=(ohc_native_sample){.fence=OHC_N_FENCE_ARMED,
        .original=s->state<OHC_N_ACTIVE?OHC_N_NOT_STARTED:OHC_N_CHILD_RUNNING,
        .apple_jobs=OHC_N_ABSENT,.apple_processes=OHC_N_ABSENT,
        .stack_job=OHC_N_ABSENT,.stack_process=OHC_N_ABSENT};
    if(s->state>=OHC_N_WAIT_EXIT)actor.sample.original=OHC_N_CHILD_EXITED;
    if(s->state==OHC_N_RELEASE_APPLE || s->state>=OHC_N_RESTORE_APPLE) {
        actor.sample.apple_jobs=OHC_N_PRESENT;actor.sample.apple_processes=OHC_N_PRESENT;
        actor.service.reply = registered_le;
    }
    if(s->state==OHC_N_RELEASE_APPLE)actor.sample.stack_process=OHC_N_PRESENT;
    if(s->state==OHC_N_RELEASE_APPLE || s->state>=OHC_N_VERIFY_BASELINE)actor.sample.stack_job=OHC_N_PRESENT;
    if(s->state==OHC_N_RELEASE_APPLE || s->state>=OHC_N_VERIFY_OFF) {
        actor.sample.off=OHC_N_OFF_OBSERVED;
        actor.inventory=(ohc_process_inventory){OHC_PROCESS_INVENTORY_COMPLETE,unrelated,2};
    }
    if(s->state>=OHC_N_VERIFY_FINAL)actor.sample.fence=OHC_N_FENCE_FINALIZED;
}
static void start(ohc_native_candidate *s) {
    assert(begin_at(s,incarnation,10));
    while(s->state!=OHC_N_ACTIVE) {seed(s);assert(ohc_native_tick(s,20));}
    seed(s);assert(ohc_native_tick(s,21));
}
static void recover(ohc_native_candidate *s) {
    assert(ohc_native_stop(s,7));
    while(s->state!=OHC_N_RESTORED) {seed(s);assert(ohc_native_tick(s,1100));}
}
static void inventory_cases(void) {
    const ohc_process_inventory_row malformed[]={{10,"CarDisplaySim\0suffix",sizeof("CarDisplaySim\0suffix")-1}};
    const ohc_process_inventory_row duplicate[]={ {10,"CarDisplaySim",sizeof("CarDisplaySim")-1},unrelated[0] };
    const ohc_process_inventory_row ambiguous[]={{10,"/bin/carplay_bt",sizeof("/bin/carplay_bt")-1}};
    const ohc_process_inventory_row oversize[]={{10,"x",OHC_RECOVERY_PROCESS_NAME_LIMIT+1}};
    const struct {ohc_process_inventory inventory;ohc_native_presence expected;} tests[]={
        {{OHC_PROCESS_INVENTORY_COMPLETE,helper_a,1},OHC_N_PRESENT},
        {{OHC_PROCESS_INVENTORY_PARTIAL,helper_b,1},OHC_N_PRESENT},
        {{OHC_PROCESS_INVENTORY_COMPLETE,unrelated,2},OHC_N_ABSENT},
        {{OHC_PROCESS_INVENTORY_PARTIAL,NULL,0},OHC_N_UNKNOWN},
        {{OHC_PROCESS_INVENTORY_PARTIAL,unrelated,2},OHC_N_UNKNOWN},
        {{OHC_PROCESS_INVENTORY_FAILED,helper_a,1},OHC_N_UNKNOWN},
        {{OHC_PROCESS_INVENTORY_TRUNCATED,helper_b,1},OHC_N_UNKNOWN},
        {{OHC_PROCESS_INVENTORY_COMPLETE,malformed,1},OHC_N_UNKNOWN},
        {{OHC_PROCESS_INVENTORY_COMPLETE,duplicate,2},OHC_N_UNKNOWN},
        {{OHC_PROCESS_INVENTORY_COMPLETE,ambiguous,1},OHC_N_UNKNOWN},
        {{OHC_PROCESS_INVENTORY_COMPLETE,NULL,0},OHC_N_UNKNOWN},
        {{OHC_PROCESS_INVENTORY_COMPLETE,unrelated,OHC_RECOVERY_PROCESS_LIMIT+1},OHC_N_UNKNOWN},
        {{OHC_PROCESS_INVENTORY_COMPLETE,oversize,1},OHC_N_UNKNOWN},
    };
    for(size_t i=0;i<sizeof(tests)/sizeof(*tests);i++)
        assert(ohc_recovery_helpers_observed(&tests[i].inventory)==tests[i].expected);
    printf("RECOVERY_HELPER_INVENTORY_CASES_OK=%zu;INJECTED_INVENTORIES_ONLY\n",sizeof(tests)/sizeof(*tests));
}
static void service_lookup_cases(void) {
    const char wrong_label[] = "com.apple.BTServer.LE";
    const char embedded_nul[] = "com.apple.BTServer\0le";
    const size_t label_size = sizeof(btserver_le_label) - 1;
    const struct {
        ohc_service_lookup lookup;
        ohc_native_presence expected;
    } tests[] = {
        {registered_le, OHC_N_PRESENT},
        {{OHC_SERVICE_SCOPE_SYSTEM, OHC_SERVICE_LOOKUP_AUTHORITATIVE_NOT_FOUND,
          btserver_le_label, label_size}, OHC_N_ABSENT},
        {{OHC_SERVICE_SCOPE_SYSTEM, OHC_SERVICE_LOOKUP_REGISTERED,
          wrong_label, sizeof(wrong_label) - 1}, OHC_N_UNKNOWN},
        {{OHC_SERVICE_SCOPE_SYSTEM, OHC_SERVICE_LOOKUP_AUTHORITATIVE_NOT_FOUND,
          wrong_label, sizeof(wrong_label) - 1}, OHC_N_UNKNOWN},
        {{OHC_SERVICE_SCOPE_OTHER, OHC_SERVICE_LOOKUP_REGISTERED,
          btserver_le_label, label_size}, OHC_N_UNKNOWN},
        {{OHC_SERVICE_SCOPE_OTHER, OHC_SERVICE_LOOKUP_AUTHORITATIVE_NOT_FOUND,
          btserver_le_label, label_size}, OHC_N_UNKNOWN},
        {{OHC_SERVICE_SCOPE_UNKNOWN, OHC_SERVICE_LOOKUP_REGISTERED,
          btserver_le_label, label_size}, OHC_N_UNKNOWN},
        {{OHC_SERVICE_SCOPE_SYSTEM, OHC_SERVICE_LOOKUP_AUTHORITATIVE_NOT_FOUND,
          NULL, 0}, OHC_N_UNKNOWN},
        {{OHC_SERVICE_SCOPE_SYSTEM, OHC_SERVICE_LOOKUP_AMBIGUOUS,
          btserver_le_label, label_size}, OHC_N_UNKNOWN},
        {{OHC_SERVICE_SCOPE_SYSTEM, OHC_SERVICE_LOOKUP_FAILED,
          btserver_le_label, label_size}, OHC_N_UNKNOWN},
        {{OHC_SERVICE_SCOPE_SYSTEM, OHC_SERVICE_LOOKUP_REGISTERED,
          embedded_nul, sizeof(embedded_nul) - 1}, OHC_N_UNKNOWN},
        {{OHC_SERVICE_SCOPE_SYSTEM, OHC_SERVICE_LOOKUP_REGISTERED,
          btserver_le_label, label_size - 1}, OHC_N_UNKNOWN},
    };
    for (size_t i = 0; i < sizeof(tests) / sizeof(*tests); i++) {
        assert(ohc_recovery_btserver_le_observed(&tests[i].lookup) == tests[i].expected);
    }
    assert(ohc_recovery_btserver_le_observed(NULL) == OHC_N_UNKNOWN);
    printf("RECOVERY_BTSERVER_LE_LOOKUP_CASES_OK=%zu;INJECTED_SERVICE_LOOKUPS_ONLY\n",
           sizeof(tests) / sizeof(*tests) + 1);
}
static void service_query_cases(void) {
    const char wrong_label[] = "com.apple.BTServer.LE";
    const size_t label_size = sizeof(btserver_le_label) - 1;
    const struct {
        service_query_fixture fixture;
        ohc_native_presence expected;
    } tests[] = {
        {{OHC_SERVICE_QUERY_COMPLETE, registered_le, false, 0}, OHC_N_PRESENT},
        {{OHC_SERVICE_QUERY_COMPLETE, {OHC_SERVICE_SCOPE_SYSTEM, OHC_SERVICE_LOOKUP_AUTHORITATIVE_NOT_FOUND,
          btserver_le_label, label_size}, false, 0}, OHC_N_ABSENT},
        {{OHC_SERVICE_QUERY_COMPLETE, {OHC_SERVICE_SCOPE_OTHER, OHC_SERVICE_LOOKUP_REGISTERED,
          btserver_le_label, label_size}, false, 0}, OHC_N_UNKNOWN},
        {{OHC_SERVICE_QUERY_COMPLETE, {OHC_SERVICE_SCOPE_SYSTEM, OHC_SERVICE_LOOKUP_REGISTERED,
          wrong_label, sizeof(wrong_label) - 1}, false, 0}, OHC_N_UNKNOWN},
        {{OHC_SERVICE_QUERY_COMPLETE, {OHC_SERVICE_SCOPE_SYSTEM, OHC_SERVICE_LOOKUP_AUTHORITATIVE_NOT_FOUND,
          NULL, 0}, false, 0}, OHC_N_UNKNOWN},
        {{OHC_SERVICE_QUERY_COMPLETE, {OHC_SERVICE_SCOPE_UNKNOWN, OHC_SERVICE_LOOKUP_REGISTERED,
          btserver_le_label, label_size}, false, 0}, OHC_N_UNKNOWN},
        {{OHC_SERVICE_QUERY_COMPLETE, {OHC_SERVICE_SCOPE_SYSTEM, OHC_SERVICE_LOOKUP_FAILED,
          btserver_le_label, label_size}, false, 0}, OHC_N_UNKNOWN},
        {{OHC_SERVICE_QUERY_COMPLETE, {OHC_SERVICE_SCOPE_SYSTEM, OHC_SERVICE_LOOKUP_AMBIGUOUS,
          btserver_le_label, label_size}, false, 0}, OHC_N_UNKNOWN},
        {{OHC_SERVICE_QUERY_FAILED, registered_le, false, 0}, OHC_N_UNKNOWN},
        {{OHC_SERVICE_QUERY_FAILED, {OHC_SERVICE_SCOPE_SYSTEM, OHC_SERVICE_LOOKUP_AUTHORITATIVE_NOT_FOUND,
          btserver_le_label, label_size}, false, 0}, OHC_N_UNKNOWN},
        {{(ohc_service_query_result)EPERM, registered_le, false, 0}, OHC_N_UNKNOWN},
        {{OHC_SERVICE_QUERY_COMPLETE, registered_le, true, 0}, OHC_N_UNKNOWN},
    };
    for (size_t i = 0; i < sizeof(tests) / sizeof(*tests); i++) {
        service_query_fixture fixture = tests[i].fixture;
        assert(ohc_recovery_query_btserver_le(query_fixture, &fixture) == tests[i].expected);
        assert(fixture.calls == 1);
    }
    assert(ohc_recovery_query_btserver_le(NULL, NULL) == OHC_N_UNKNOWN);
    printf("RECOVERY_BTSERVER_LE_QUERY_CASES_OK=%zu;INJECTED_TRANSPORT_ONLY\n",
           sizeof(tests) / sizeof(*tests) + 1);
}
static void prearm_cases(void) {
    unsigned cases=0;
    const unsigned bad[]={1,2,3,6,9,12,15,16,17,18,19,20,21,22,23};
    const unsigned noEffects[OHC_N_EFFECT_COUNT]={0};
    for(size_t i=0;i<sizeof(bad)/sizeof(*bad);i++) {
        reset();ohc_native_candidate s={0};mode=bad[i];
        assert(!begin_at(&s,incarnation,10) && s.state==OHC_N_UNRESOLVED && s.query==1);
        assert(!memcmp(effects,noEffects,sizeof(effects)));
        assert(!begin_at(&s,incarnation,11) && !ohc_native_tick(&s,11) && s.query==1);cases++;
    }
    for(unsigned i=0;i<7;i++) {
        reset();ohc_native_candidate s={0};
        if(i==0)actor.sample.fence=OHC_N_FENCE_ARMED;
        if(i==1)actor.sample.fence=OHC_N_FENCE_FINALIZED;
        if(i==2)actor.service.transport=OHC_SERVICE_QUERY_FAILED;
        if(i==3)actor.inventory=(ohc_process_inventory){OHC_PROCESS_INVENTORY_COMPLETE,helper_a,1};
        if(i==4){fixedStateOverride=true;fixedState=OHC_N_CHILD_RUNNING;}
        if(i==5)changeBindingDuringSample=true;
        if(i==6)actor.inventory=(ohc_process_inventory){OHC_PROCESS_INVENTORY_PARTIAL,NULL,0};
        assert(!begin_at(&s,incarnation,10) && s.query==1 && s.state==OHC_N_UNRESOLVED);
        assert(!memcmp(effects,noEffects,sizeof(effects)));cases++;
    }
    const int64_t rejectedTimes[]={9,-1,1000,1001};
    for(size_t i=0;i<sizeof(rejectedTimes)/sizeof(*rejectedTimes);i++) {
        reset();ohc_native_candidate s={0};clockAfterSample=rejectedTimes[i];
        assert(!begin_at(&s,incarnation,10) && s.query==1 && s.state==OHC_N_UNRESOLVED);
        assert(!memcmp(effects,noEffects,sizeof(effects)));cases++;
    }
    reset();ohc_native_candidate s={0};clockAfterSample=999;
    assert(begin_at(&s,incarnation,10) && s.query==1 && s.last_now==999 && effects[OHC_N_ARM]==1);
    assert(!effects[OHC_N_UNLOAD_DAEMON] && !effects[OHC_N_UNLOAD_TOOL]);
    seed(&s);
    assert(ohc_native_tick(&s,999) && s.query==2 && effects[OHC_N_UNLOAD_DAEMON]==1);cases++;
    for(unsigned i=0;i<2;i++) {
        reset();s=(ohc_native_candidate){0};assert(begin_at(&s,incarnation,10));seed(&s);
        if(i==0)actor.sample.off=OHC_N_OFF_UNKNOWN;
        else actor.sample.fence=OHC_N_FENCE_PREARM;
        assert(!ohc_native_tick(&s,11) && s.query==2 && s.state==OHC_N_UNRESOLVED);
        assert(effects[OHC_N_ARM]==1 && effects[OHC_N_REVOKE]==1 && !effects[OHC_N_UNLOAD_DAEMON] &&
            !effects[OHC_N_UNLOAD_TOOL] && !effects[OHC_N_START_ORIGINAL]);cases++;
    }
    printf("NATIVE_GUARD_PREARM_BASELINE_CASES_OK=%u;INERT_LINK\n",cases);
}
int main(void) {
    unsigned cases=0;
    inventory_cases();
    service_lookup_cases();
    service_query_cases();
    prearm_cases();
    for(unsigned mutation=1;mutation<=15;mutation++) {
        reset();ohc_native_candidate s={0};start(&s);mode=mutation;seed(&s);
        assert(!ohc_native_tick(&s,30));assert(s.state==OHC_N_UNRESOLVED);
        assert(effects[OHC_N_REVOKE]==1 && !effects[OHC_N_LOAD_TOOL] && !effects[OHC_N_FINALIZE]);cases++;
    }
    for(unsigned mutation=16;mutation<=20;mutation++) {
        reset();ohc_native_candidate s={0};start(&s);recover(&s);mode=mutation;seed(&s);
        ohc_launch_observation o={0};assert(!ohc_native_recovery_observation(&s,1,1101,&o));
        assert(s.state==OHC_N_UNRESOLVED && !o.actor_live);cases++;
    }
    for(int effect=0;effect<OHC_N_EFFECT_COUNT;effect++) {
        reset();ohc_native_candidate s={0};failedEffect=effect;
        if(effect==OHC_N_ARM)assert(!begin_at(&s,incarnation,10));
        else {
            assert(begin_at(&s,incarnation,10));
            for(unsigned n=0;n<20 && s.state!=OHC_N_UNRESOLVED;n++) {
                if(s.state==OHC_N_ACTIVE)(void)ohc_native_stop(&s,7);
                if(s.state!=OHC_N_UNRESOLVED) {seed(&s);(void)ohc_native_tick(&s,20);}
            }
        }
        assert(s.state==OHC_N_UNRESOLVED && (effect==OHC_N_FINALIZE || effects[OHC_N_FINALIZE]==0));cases++;
    }
    reset();ohc_native_candidate s={0};start(&s);
    assert(!ohc_native_stop(&s,8) && !effects[OHC_N_REVOKE]);
    assert(ohc_native_stop(&s,7) && ohc_native_stop(&s,7) && effects[OHC_N_REVOKE]==1);
    seed(&s);actor.sample.original=OHC_N_CHILD_RUNNING;
    unsigned before=effects[OHC_N_UNLOAD_STACK];assert(!ohc_native_tick(&s,30));
    assert(s.state==OHC_N_WAIT_EXIT && effects[OHC_N_UNLOAD_STACK]==before);
    recover(&s);seed(&s);ohc_launch_observation result={0};
    assert(ohc_native_recovery_observation(&s,42,1101,&result));
    assert(result.query==42 && result.binding.generation==7 && result.binding.deadline==1000 &&
        !memcmp(result.guard_incarnation,incarnation,16) && result.original_execution_exited &&
        result.apple_jobs_restored && result.baseline_registered &&
        result.btstack_off_observed && result.guard_finalized);cases++;
    /* Sample says RUNNING, then our own direct-child wait query reaps it.
     * Preserve WAIT_EXIT with no recovery effect; stable EXITED reads on the
     * next tick advance exactly once and never revisit the old child. */
    reset();s=(ohc_native_candidate){0};start(&s);assert(ohc_native_stop(&s,7));seed(&s);
    actor.sample.original=OHC_N_CHILD_RUNNING;fixedStateOverride=true;fixedState=OHC_N_CHILD_EXITED;
    unsigned unloadBefore=effects[OHC_N_UNLOAD_STACK];unsigned readsBefore=fixedStateReads;
    assert(!ohc_native_tick(&s,1100));
    assert(s.state==OHC_N_WAIT_EXIT && effects[OHC_N_UNLOAD_STACK]==unloadBefore &&
        fixedStateReads==readsBefore+1);
    fixedState=OHC_N_CHILD_EXITED;seed(&s);
    readsBefore=fixedStateReads;assert(ohc_native_tick(&s,1101));
    assert(s.state==OHC_N_RESTORE_STACK_ABSENT && effects[OHC_N_UNLOAD_STACK]==unloadBefore+1 &&
        fixedStateReads==readsBefore+1);
    seed(&s);readsBefore=fixedStateReads;assert(ohc_native_tick(&s,1102));
    assert(s.state==OHC_N_RESTORE_APPLE && fixedStateReads==readsBefore+1);cases++;
    /* Reverse or unknown disagreement remains fail-closed. */
    reset();s=(ohc_native_candidate){0};start(&s);assert(ohc_native_stop(&s,7));seed(&s);
    actor.sample.original=OHC_N_CHILD_EXITED;fixedStateOverride=true;fixedState=OHC_N_CHILD_RUNNING;
    unloadBefore=effects[OHC_N_UNLOAD_STACK];assert(!ohc_native_tick(&s,1100));
    assert(s.state==OHC_N_UNRESOLVED && effects[OHC_N_UNLOAD_STACK]==unloadBefore);cases++;
    reset();s=(ohc_native_candidate){0};start(&s);seed(&s);assert(!ohc_native_tick(&s,1000));
    assert(s.state==OHC_N_WAIT_EXIT && effects[OHC_N_REVOKE]==1);
    seed(&s);actor.sample.original=OHC_N_CHILD_UNKNOWN;assert(!ohc_native_tick(&s,1001));
    assert(s.state==OHC_N_WAIT_EXIT);cases++;
    reset();s=(ohc_native_candidate){0};start(&s);seed(&s);assert(!ohc_native_tick(&s,9));
    assert(s.state==OHC_N_UNRESOLVED && effects[OHC_N_REVOKE]==1);cases++;
    reset();s=(ohc_native_candidate){0};assert(!begin_at(&s,incarnation,1000));cases++;
    reset();s=(ohc_native_candidate){0};actor.binding.video.peer[0]=0;
    assert(!begin_at(&s,incarnation,10) && !effects[OHC_N_ARM]);cases++;
    reset();s=(ohc_native_candidate){0};actor.binding.video.deadline++;
    assert(!begin_at(&s,incarnation,10) && !effects[OHC_N_ARM]);cases++;
    reset();s=(ohc_native_candidate){0};start(&s);
    assert(!begin_at(&s,incarnation,30) && effects[OHC_N_ARM]==1);cases++;
    reset();s=(ohc_native_candidate){0};assert(begin_at(&s,incarnation,10));
    seed(&s);assert(ohc_native_tick(&s,20));seed(&s);mode=21;
    /* Absence of the independent stack process sample is required before
     * starting original work, not inferred from a launchctl exit code. */
    assert(ohc_native_tick(&s,21));seed(&s);assert(!ohc_native_tick(&s,22));
    assert(s.state==OHC_N_UNRESOLVED && !effects[OHC_N_START_ORIGINAL]);cases++;
    const uint8_t zero[16]={0};
    reset();s=(ohc_native_candidate){0};assert(!begin_at(&s,zero,10));
    assert(s.state==OHC_N_UNRESOLVED && !effects[OHC_N_ARM]);cases++;
    /* Exact sample predicate used for initial fixed-launch readiness. */
    ohc_native_sample ready={0};assert(ohc_native_authority_sample(&actor,1,&ready));
    assert(ohc_native_sample_matches(&ready,&actor.binding,incarnation,1));
    assert(!ohc_native_sample_matches(&ready,&actor.binding,incarnation,2));
    assert(!ohc_native_sample_matches(&ready,&actor.binding,zero,1));
    ready.guard_incarnation[15]++;
    assert(!ohc_native_sample_matches(&ready,&actor.binding,incarnation,1));
    memset(ready.guard_incarnation,0,16);
    assert(!ohc_native_sample_matches(&ready,&actor.binding,incarnation,1));cases++;
    for(unsigned mutation=22;mutation<=23;mutation++) {
        reset();s=(ohc_native_candidate){0};assert(begin_at(&s,incarnation,10));
        mode=mutation;seed(&s);assert(!ohc_native_tick(&s,20));
        assert(s.state==OHC_N_UNRESOLVED && effects[OHC_N_REVOKE]==1 &&
            !effects[OHC_N_UNLOAD_DAEMON] && !effects[OHC_N_START_ORIGINAL]);cases++;
    }
    const unsigned stale_or_wrong[]={2,22,23};
    for(size_t i=0;i<sizeof(stale_or_wrong)/sizeof(*stale_or_wrong);i++) {
        reset();s=(ohc_native_candidate){0};start(&s);assert(ohc_native_stop(&s,7));
        while(s.state!=OHC_N_VERIFY_OFF) {seed(&s);assert(ohc_native_tick(&s,1100));}
        mode=stale_or_wrong[i];seed(&s);assert(!ohc_native_tick(&s,1100));
        assert(s.state==OHC_N_UNRESOLVED && !effects[OHC_N_FINALIZE]);cases++;

        reset();s=(ohc_native_candidate){0};start(&s);recover(&s);seed(&s);
        unsigned saved[OHC_N_EFFECT_COUNT];memcpy(saved,effects,sizeof(saved));
        mode=stale_or_wrong[i];result=(ohc_launch_observation){0};
        assert(!ohc_native_recovery_observation(&s,42,1101,&result));
        assert(s.state==OHC_N_UNRESOLVED && !result.actor_live && !result.guard_finalized &&
            !memcmp(saved,effects,sizeof(saved)));cases++;
    }
    /* Even a fresh, correctly pinned sample with both fixed Apple jobs, the
     * process and the baseline/OFF evidence cannot fill in the LE job. */
    const ohc_native_state apple_gates[]={OHC_N_RESTORE_APPLE,OHC_N_VERIFY_BASELINE,
        OHC_N_VERIFY_OFF,OHC_N_VERIFY_FINAL,OHC_N_RESTORED};
    const struct {
        ohc_service_query_result transport;
        ohc_service_lookup_status status;
    } unproven_le[] = {
        {OHC_SERVICE_QUERY_COMPLETE, OHC_SERVICE_LOOKUP_AMBIGUOUS},
        {OHC_SERVICE_QUERY_COMPLETE, OHC_SERVICE_LOOKUP_AUTHORITATIVE_NOT_FOUND},
        {OHC_SERVICE_QUERY_FAILED, OHC_SERVICE_LOOKUP_REGISTERED},
    };
    for(size_t i=0;i<sizeof(apple_gates)/sizeof(*apple_gates);i++) {
        for(size_t j=0;j<sizeof(unproven_le)/sizeof(*unproven_le);j++) {
            reset();s=(ohc_native_candidate){0};start(&s);assert(ohc_native_stop(&s,7));
            while(s.state!=apple_gates[i]) {seed(&s);assert(ohc_native_tick(&s,1100));}
            seed(&s);
            unsigned saved[OHC_N_EFFECT_COUNT];
            memcpy(saved, effects, sizeof(saved));
            if (s.state == OHC_N_RESTORED) {
                ohc_launch_observation prior = {0};
                assert(ohc_native_recovery_observation(&s, 42, 1101, &prior));
                assert(prior.actor_live && prior.apple_jobs_restored && prior.guard_finalized);
                uint64_t previous = s.query;
                const unsigned prior_calls = actor.service.calls;
                actor.service.transport = unproven_le[j].transport;
                actor.service.reply.status = unproven_le[j].status;
                result = (ohc_launch_observation){0};
                unsigned char untouched[sizeof(result)];
                memcpy(untouched, &result, sizeof(result));
                assert(!ohc_native_recovery_observation(&s, 43, 1102, &result));
                assert(s.query == previous + 1 && actor.service.calls == prior_calls + 1);
                assert(!memcmp(untouched, &result, sizeof(result)));
            } else {
                actor.service.transport = unproven_le[j].transport;
                actor.service.reply.status = unproven_le[j].status;
                assert(!ohc_native_tick(&s, 1101));
            }
            assert(s.state == OHC_N_UNRESOLVED && !memcmp(saved, effects, sizeof(saved)));
            cases++;
        }
    }
    /* A registered baseline is not evidence that BTstack is OFF. Losing the
     * independent OFF observation also invalidates a prior successful query. */
    const ohc_native_state off_gates[]={OHC_N_VERIFY_OFF,OHC_N_VERIFY_FINAL,OHC_N_RESTORED};
    for(size_t i=0;i<sizeof(off_gates)/sizeof(*off_gates);i++) {
        reset();s=(ohc_native_candidate){0};start(&s);assert(ohc_native_stop(&s,7));
        while(s.state!=off_gates[i]) {seed(&s);assert(ohc_native_tick(&s,1100));}
        seed(&s);
        unsigned saved[OHC_N_EFFECT_COUNT];memcpy(saved,effects,sizeof(saved));
        assert(saved[OHC_N_FINALIZE]==(unsigned)(s.state!=OHC_N_VERIFY_OFF));
        if(s.state==OHC_N_RESTORED) {
            ohc_launch_observation prior={0};
            assert(ohc_native_recovery_observation(&s,42,1101,&prior));
            assert(prior.btstack_off_observed && prior.guard_finalized);
            const uint64_t previous=s.query;
            actor.sample.off=OHC_N_OFF_UNKNOWN;
            unsigned char untouched[sizeof(prior)];memcpy(untouched,&prior,sizeof(prior));
            assert(!ohc_native_recovery_observation(&s,43,1102,&prior));
            assert(s.query==previous+1 && !memcmp(untouched,&prior,sizeof(prior)));
        } else {
            actor.sample.off=OHC_N_OFF_UNKNOWN;
            assert(!ohc_native_tick(&s,1101));
        }
        assert(s.state==OHC_N_UNRESOLVED && !memcmp(saved,effects,sizeof(saved)));cases++;
    }
    const ohc_native_state helper_gates[]={OHC_N_VERIFY_OFF,OHC_N_VERIFY_FINAL,OHC_N_RESTORED};
    const ohc_process_inventory unsafe_helpers[]={
        {OHC_PROCESS_INVENTORY_PARTIAL,NULL,0},
        {OHC_PROCESS_INVENTORY_COMPLETE,helper_a,1}};
    for(size_t i=0;i<sizeof(helper_gates)/sizeof(*helper_gates);i++) {
        for(size_t j=0;j<sizeof(unsafe_helpers)/sizeof(*unsafe_helpers);j++) {
            reset();s=(ohc_native_candidate){0};start(&s);assert(ohc_native_stop(&s,7));
            while(s.state!=helper_gates[i]) {seed(&s);assert(ohc_native_tick(&s,1100));}
            seed(&s);actor.inventory=unsafe_helpers[j];
            unsigned saved[OHC_N_EFFECT_COUNT];memcpy(saved,effects,sizeof(saved));
            result=(ohc_launch_observation){0};
            if(s.state==OHC_N_RESTORED) {
                /* Previous complete-absent samples allowed finalization. The
                 * next correctly bound query must classify its own inventory. */
                uint64_t previous=s.query;
                assert(saved[OHC_N_FINALIZE]==1);
                assert(!ohc_native_recovery_observation(&s,42,1101,&result));
                assert(s.query==previous+1 && !result.actor_live &&
                    !result.original_execution_exited && !result.guard_finalized);
            } else assert(!ohc_native_tick(&s,1101));
            assert(s.state==OHC_N_UNRESOLVED && !memcmp(saved,effects,sizeof(saved)));cases++;
        }
    }
    printf("RECEIVER_NATIVE_RECOVERY_CANDIDATE_CASES_OK=%u;INERT_LINK;TARGET_UNPROVEN\n",cases);return 0;
}
