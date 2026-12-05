#include "../theos/scan-owner/ScanConfigSealCandidate.h"
#include <assert.h>
#include <stdio.h>

/* Link the real binding/shape checks. Nothing in the test provides authority. */
bool ohc_native_authority_binding(ohc_native_authority *a,ohc_native_binding *b) {(void)a;(void)b;return false;}
bool ohc_native_authority_sample(ohc_native_authority *a,uint64_t q,ohc_native_sample *s) {(void)a;(void)q;(void)s;return false;}
bool ohc_native_fixed_apply(ohc_native_authority *a,ohc_native_effect e) {(void)a;(void)e;return false;}
ohc_native_child ohc_native_fixed_original_state(ohc_native_authority *a) {(void)a;return OHC_N_CHILD_UNKNOWN;}

static const ohc_config_test_commitment source_policy={1},derived={2},changed={3};
static ohc_native_binding binding(void) {
    ohc_native_binding b={0};
    b.launch.generation=b.video.generation=8;b.launch.deadline=b.video.deadline=100;
    b.launch.connection=12;b.launch.policy_epoch=2;
    b.launch.instance[0]=b.video.instance[0]=1;
    b.launch.caller_token[0]=1;b.launch.guard_token[0]=2;
    b.video.profile[0]=3;b.video.peer[0]=4;
    return b;
}
int main(void) {
    ohc_native_binding b=binding(),other=b;
    ohc_config_seal_candidate s={0};
    assert(!ohc_config_seal_controller(&s,&b,false,10,source_policy,derived));
    assert(ohc_config_seal_begin(&s,&b,10,source_policy));
    assert(!ohc_config_seal_controller(&s,&b,false,11,source_policy,derived));
    assert(!ohc_config_seal_observed(&s,&b,false,11,source_policy,derived));
    assert(!ohc_config_seal_source_validated(&s,&b,true,12,source_policy));
    assert(ohc_config_seal_source_validated(&s,&b,false,12,source_policy));
    assert(!ohc_config_seal_source_validated(&s,&b,false,13,source_policy));
    assert(!ohc_config_seal_observed(&s,&b,false,13,source_policy,derived));
    other.launch.instance[0]=other.video.instance[0]=2;
    assert(!ohc_config_seal_controller(&s,&other,false,14,source_policy,derived));
    other=b;other.launch.generation++;other.video.generation++;
    assert(!ohc_config_seal_controller(&s,&other,false,14,source_policy,derived));
    other=b;other.launch.deadline++;other.video.deadline++;
    assert(!ohc_config_seal_controller(&s,&other,false,14,source_policy,derived));
    assert(!ohc_config_seal_controller(&s,&b,true,14,source_policy,derived));
    assert(!ohc_config_seal_controller(&s,&b,false,14,source_policy,NULL));
    assert(ohc_config_seal_controller(&s,&b,false,14,source_policy,derived));
    assert(ohc_config_seal_observed(&s,&b,false,15,source_policy,derived));
    assert(!ohc_config_seal_observed(&s,&b,false,15,source_policy,changed));
    assert(!ohc_config_seal_controller(&s,&b,false,16,source_policy,changed));
    assert(!ohc_config_seal_begin(&s,&b,16,source_policy));
    assert(!ohc_config_seal_observed(&s,&b,false,100,source_policy,derived));
    assert(!ohc_config_seal_observed(&s,&b,false,17,source_policy,derived));
    assert(!ohc_config_seal_begin(&s,&b,17,source_policy));

    /* Independent lifetimes, not a reset of an existing transaction. */
    ohc_config_seal_candidate lost={0},cancelled={0},expired={0},rollback={0},wrong={0};
    ohc_config_seal_candidate *const cases[]={&lost,&cancelled,&expired,&rollback,&wrong};
    for(size_t i=0;i<sizeof(cases)/sizeof(cases[0]);i++) {
        assert(ohc_config_seal_begin(cases[i],&b,20,source_policy));
        assert(ohc_config_seal_source_validated(cases[i],&b,false,21,source_policy));
    }
    assert(!ohc_config_seal_controller(&lost,&b,false,22,NULL,derived));
    ohc_config_seal_revoke(&cancelled);
    assert(!ohc_config_seal_controller(&expired,&b,false,100,source_policy,derived));
    assert(!ohc_config_seal_controller(&rollback,&b,false,20,source_policy,derived));
    assert(!ohc_config_seal_controller(&wrong,&b,false,22,changed,derived));
    for(size_t i=0;i<sizeof(cases)/sizeof(cases[0]);i++) {
        assert(!ohc_config_seal_controller(cases[i],&b,false,23,source_policy,derived));
        assert(!ohc_config_seal_begin(cases[i],&b,23,source_policy));
    }
    puts("config seal ordering: PASS");
    return 0;
}
