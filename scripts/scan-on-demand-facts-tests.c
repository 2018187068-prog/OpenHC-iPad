#include "../theos/scan-owner/ScanOnDemandFacts.h"
#include "../theos/scan-owner/ScanRecoveryJournal.h"
#include <assert.h>
#include <string.h>
#include <stdio.h>

/* Link the observation matcher without the native effect backend. */
bool ohc_native_fixed_apply(ohc_native_authority *authority, ohc_native_effect effect) {
    (void)authority;
    (void)effect;
    assert(0 && "offline test attempted a native effect");
    return false;
}

ohc_native_child ohc_native_fixed_original_state(ohc_native_authority *authority) {
    (void)authority;
    return OHC_N_CHILD_UNKNOWN;
}

static const ohc_native_binding binding = {.launch = {.generation = 42}, .video = {.generation = 42}};
static const uint8_t guard[16] = {7};
static const uint64_t query = 3;

static bool matches(ohc_on_demand_facts facts, ohc_on_demand_checkpoint checkpoint) {
    return ohc_on_demand_facts_match(&facts, &binding, guard, query, checkpoint);
}

static void check_transport_fence(void) {
    ohc_recovery_record load={.sequence=10,.state=OHC_N_RELEASE_STACK,.guard_incarnation={7},
        .intent=OHC_N_LOAD_STACK+1,.absent_baseline_query=1,
        .binding={.launch={.instance={1},.caller_token={2},.guard_token={3},.generation=42,
                          .policy_epoch=1,.connection=1,.deadline=1000},
                  .video={.instance={1},.peer={1},.profile={1},.generation=42,.deadline=1000}}};
    ohc_recovery_record spawn=load;
    spawn.sequence++;spawn.stack_child=OHC_R_SPAWN_INTENT;spawn.stack_session_device=4;spawn.stack_session_inode=5;
    spawn.stack_transport_blocked=true;
    assert(ohc_recovery_record_follows(&load,&spawn));
    ohc_recovery_record running=spawn;
    running.sequence++;running.stack_child=OHC_R_RUNNING;
    assert(ohc_recovery_record_follows(&spawn,&running));
    ohc_recovery_record crash=running;
    crash.sequence++;crash.state=OHC_N_UNRESOLVED;crash.stack_child=OHC_R_CHILD_UNKNOWN;
    assert(ohc_recovery_record_follows(&running,&crash));
    uint8_t bytes[OHC_RECOVERY_RECORD_SIZE];ohc_recovery_record decoded;
    assert(ohc_recovery_record_encode(&crash,bytes));
    assert(!memcmp(bytes,"OHCRJ006",8) && ohc_recovery_record_decode(&decoded,bytes) && decoded.stack_transport_blocked);
    ohc_recovery_record completion=running;
    completion.sequence++;completion.intent=0;
    assert(!ohc_recovery_record_follows(&running,&completion));
    ohc_recovery_record granted=running;
    granted.sequence++;granted.stack_transport_blocked=false;
    assert(ohc_recovery_record_follows(&running,&granted));
    assert(ohc_recovery_record_encode(&granted,bytes));
    assert(!memcmp(bytes,"OHCRJ004",8) && ohc_recovery_record_decode(&decoded,bytes) && !decoded.stack_transport_blocked);
    crash.sequence++;assert(!ohc_recovery_record_follows(&granted,&crash));
    completion.sequence++;completion.stack_transport_blocked=false;
    assert(!ohc_recovery_record_follows(&spawn,&granted));
    assert(ohc_recovery_record_follows(&granted,&completion));
}

int main(void) {
    check_transport_fence();
    const ohc_on_demand_facts baseline = {
        .sample = {.binding = binding, .guard_incarnation = {7}, .query = query,
            .original = OHC_N_NOT_STARTED, .fence = OHC_N_FENCE_PREARM,
            .apple_jobs = OHC_N_PRESENT, .apple_processes = OHC_N_PRESENT,
            .apple_btserver_le_job = OHC_N_PRESENT, .stack_job = OHC_N_ABSENT,
            .stack_process = OHC_N_ABSENT, .off = OHC_N_OFF_UNKNOWN,
            .recovery_helpers = OHC_N_ABSENT},
        .endpoint = OHC_OD_ENDPOINT_ABSENT, .competing_session = OHC_N_ABSENT
    };
    assert(matches(baseline, OHC_OD_BEFORE_ARM));
    ohc_on_demand_facts down=baseline;
    down.sample.apple_jobs=down.sample.apple_processes=down.sample.apple_btserver_le_job=OHC_N_ABSENT;
    assert(matches(down,OHC_OD_BEFORE_ARM));
    down.sample.apple_btserver_le_job=OHC_N_UNKNOWN;
    assert(!matches(down,OHC_OD_BEFORE_ARM));
    down.sample.apple_btserver_le_job=OHC_N_PRESENT;
    assert(!matches(down,OHC_OD_BEFORE_ARM));
    assert(!matches(baseline, OHC_OD_BEFORE_LOAD));
    assert(!matches(baseline, OHC_OD_BEFORE_OWNER));
    assert(!ohc_on_demand_facts_match(&baseline, &binding, guard, query + 1, OHC_OD_BEFORE_ARM));
    assert(!ohc_on_demand_facts_match(&baseline, &binding, (uint8_t[16]){8}, query, OHC_OD_BEFORE_ARM));
    assert(!matches((ohc_on_demand_facts){0}, OHC_OD_BEFORE_ARM));

    assert(!matches(baseline, OHC_OD_BEFORE_RELEASE_APPLE));
    ohc_on_demand_facts released = baseline;
    released.sample.fence = OHC_N_FENCE_ARMED;
    assert(matches(released, OHC_OD_BEFORE_RELEASE_APPLE));
    released.competing_session = OHC_N_PRESENT;
    assert(!matches(released, OHC_OD_BEFORE_RELEASE_APPLE));
    released.competing_session = OHC_N_ABSENT;
    released.sample.apple_jobs = OHC_N_ABSENT;
    released.sample.apple_processes = OHC_N_ABSENT;
    assert(!matches(released, OHC_OD_BEFORE_LOAD));
    released.sample.apple_btserver_le_job = OHC_N_ABSENT;
    assert(matches(released, OHC_OD_BEFORE_LOAD));
    released.sample.off = OHC_N_OFF_OBSERVED;
    assert(!matches(released, OHC_OD_BEFORE_LOAD));
    released.sample.off = OHC_N_OFF_UNKNOWN;
    released.endpoint = OHC_OD_ENDPOINT_UNKNOWN;
    assert(!matches(released, OHC_OD_BEFORE_LOAD));

    ohc_on_demand_facts booted = released;
    booted.sample.stack_job = OHC_N_ABSENT;
    booted.sample.stack_process = OHC_N_PRESENT;
    booted.sample.off = OHC_N_OFF_OBSERVED;
    assert(!matches(booted, OHC_OD_BEFORE_OWNER));
    booted.endpoint = OHC_OD_ENDPOINT_OWNED;
    booted.session_device=1;booted.session_inode=29;booted.endpoint_inode=30;
    assert(matches(booted, OHC_OD_BEFORE_OWNER));
    booted.sample.stack_job = OHC_N_PRESENT;
    assert(!matches(booted, OHC_OD_BEFORE_OWNER));
    booted.sample.stack_job = OHC_N_UNKNOWN;
    assert(!matches(booted, OHC_OD_BEFORE_OWNER));
    booted.sample.stack_job = OHC_N_ABSENT;
    booted.endpoint_inode=0;
    assert(!matches(booted,OHC_OD_BEFORE_OWNER));
    booted.endpoint_inode=30;
    booted.competing_session = OHC_N_UNKNOWN;
    assert(!matches(booted, OHC_OD_BEFORE_OWNER));
    booted.competing_session = OHC_N_PRESENT;
    assert(!matches(booted, OHC_OD_BEFORE_OWNER));
    booted.competing_session = OHC_N_ABSENT;
    booted.sample.off = OHC_N_OFF_UNKNOWN;
    assert(!matches(booted, OHC_OD_BEFORE_OWNER));

    ohc_on_demand_facts restored = baseline;
    restored.sample.fence = OHC_N_FENCE_ARMED;
    assert(!matches(restored, OHC_OD_BEFORE_FINALIZE));
    restored.child_proof = OHC_OD_CHILD_PROOF_NOT_SPAWNED;
    assert(matches(restored, OHC_OD_BEFORE_FINALIZE)); /* Cancelled before spawn. */
    assert(!matches(restored, OHC_OD_AFTER_FINALIZE));
    restored.sample.fence = OHC_N_FENCE_FINALIZED;
    assert(matches(restored, OHC_OD_AFTER_FINALIZE));
    restored.sample.original = OHC_N_CHILD_EXITED;
    assert(!matches(restored, OHC_OD_AFTER_FINALIZE));
    restored.child_proof = OHC_OD_CHILD_PROOF_DIRECTLY_REAPED;
    assert(matches(restored, OHC_OD_AFTER_FINALIZE));
    restored.sample.original = OHC_N_CHILD_UNKNOWN;
    assert(!matches(restored, OHC_OD_AFTER_FINALIZE));
    restored.sample.original = OHC_N_NOT_STARTED;
    assert(!matches(restored, OHC_OD_AFTER_FINALIZE)); /* Cannot relabel a reaped child. */
    restored.sample.original = OHC_N_CHILD_EXITED;
    restored.endpoint = OHC_OD_ENDPOINT_OWNED;
    assert(!matches(restored, OHC_OD_AFTER_FINALIZE));
    restored.endpoint = OHC_OD_ENDPOINT_ABSENT;
    restored.sample.stack_process = OHC_N_UNKNOWN;
    assert(!matches(restored, OHC_OD_AFTER_FINALIZE));
    restored.sample.stack_process = OHC_N_ABSENT;
    restored.sample.apple_btserver_le_job = OHC_N_UNKNOWN;
    assert(!matches(restored, OHC_OD_AFTER_FINALIZE));
    restored.sample.apple_btserver_le_job = OHC_N_PRESENT;
    restored.sample.apple_btserver_le_job = OHC_N_ABSENT;
    assert(!matches(restored, OHC_OD_AFTER_FINALIZE));
    restored.sample.apple_btserver_le_job = OHC_N_PRESENT;
    restored.sample.recovery_helpers = OHC_N_PRESENT;
    assert(!matches(restored, OHC_OD_AFTER_FINALIZE));
    assert(ohc_native_authority_acquire() == NULL);
    puts("SCAN_ON_DEMAND_FACTS_OK;DURABLE_PREGRANT_FENCE;OFFLINE;ADMISSION_DENIED");
}
