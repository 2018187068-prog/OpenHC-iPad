#include "receiver-recovery-test-support.h"
#include "../theos/scan-owner/ScanConfigSnapshotInert.h"
#include <assert.h>
#include <stdio.h>

/* Values invented for the existing FE35 v1 decoder. A and B each have valid
 * shape and the same device ID, but differ in one byte of bridge material. */
static const uint8_t a[] = {1, 3, 's', 'i', 'm', 5, 1, 1, 1, 1, 1,
                            5, 2, 2, 2, 2, 2, 5, 3, 3, 3, 3, 3};
static const uint8_t zero[sizeof(ohc_inert_config_snapshot)] = {0};

typedef struct { unsigned lease, runtime; } effects;

/* Mirrors the proposed placement before obtaining the lease adapter or runtime.
 * The test does not link or start either production implementation. */
static bool owner(ohc_inert_config_snapshot *custodian, const ohc_native_binding *binding,
        int64_t now, const uint8_t *offered, size_t offered_size, effects *calls) {
    fe35_bridge_input input;
    memset(&input, 0xff, sizeof(input));
    if (!ohc_inert_config_take(custodian, binding, now, offered, offered_size, &input)) {
        assert(!memcmp(&input, zero, sizeof(input)));
        return false;
    }
    ++calls->lease;
    assert(!strcmp(input.device_id, "sim") && input.root_key[0] == 1);
    ++calls->runtime;
    fe35_bridge_input_wipe(&input, sizeof(input));
    return true;
}

int main(void) {
    ohc_native_binding binding = test_record().binding;
    const int64_t end = binding.launch.deadline;
    uint8_t b[sizeof(a)];
    memcpy(b, a, sizeof(a));
    b[6] = 9;
    fe35_bridge_input other;
    assert(fe35_bridge_input_decode(b, sizeof(b), &other));
    assert(fe35_bridge_input_shape_valid(&other) && !strcmp(other.device_id, "sim"));
    fe35_bridge_input_wipe(&other, sizeof(other));

    enum { SAME, SWAP, EARLY, EXPIRED, EXTENDED, BACKWARDS, SHORT, GUARD_SWAP, POST_GUARD_MUTATION };
    for (int scenario = SAME; scenario <= POST_GUARD_MUTATION; ++scenario) {
        ohc_inert_config_snapshot custody = {0};
        effects calls = {0};
        uint8_t source[sizeof(a)], offered[sizeof(a)];
        memcpy(source, a, sizeof(source));
        assert(ohc_inert_config_pin(&custody, &binding, end - 3, source, sizeof(source)));
        memcpy(source, b, sizeof(source)); /* Replace the provisioner's original buffer. */
        assert(!ohc_inert_config_pin(&custody, &binding, end - 3, source, sizeof(source)));
        memcpy(offered, scenario == GUARD_SWAP ? b : a, sizeof(offered));
        if (scenario != EARLY) {
            assert(ohc_inert_config_guard(&custody, &binding, end - 2, offered, sizeof(offered)) ==
                   (scenario != GUARD_SWAP));
        }
        const uint8_t *owner_record = scenario == SWAP ? b : offered;
        /* Same address, length, ID and binding; only the bytes changed after guard. */
        if (scenario == POST_GUARD_MUTATION) memcpy(offered, b, sizeof(offered));
        ohc_native_binding requested = binding;
        if (scenario == EXTENDED) { ++requested.launch.deadline; ++requested.video.deadline; }
        const int64_t now = scenario == EXPIRED ? end :
                            scenario == BACKWARDS ? end - 3 : end - 1;
        assert(owner(&custody, &requested, now, owner_record, sizeof(offered) - (scenario == SHORT), &calls) ==
               (scenario == SAME));
        /* No retry with the original bytes; the grant is consumed on refusal too. */
        assert(!owner(&custody, &binding, end - 1, a, sizeof(a), &calls));
        assert(calls.lease == (unsigned)(scenario == SAME) && calls.runtime == calls.lease);
        assert(custody.phase == OHC_CONFIG_CLOSED && !custody.size &&
               !memcmp(custody.record, zero, sizeof(custody.record)));
    }
    puts("CONFIG_SNAPSHOT_INERT_CASES_OK=9;FE35_RECORD_ONLY;NO_TARGET_AUTHORITY_OR_EFFECTS");
    return 0;
}
