#ifndef OHC_SCAN_CONFIG_SNAPSHOT_INERT_H
#define OHC_SCAN_CONFIG_SNAPSHOT_INERT_H

#include "ScanNativeRecoveryCandidate.h"
#include "../fe35-control-bridge.h"

/* Offline transaction model, not linked into deployment. Only the independent
 * provisioner holds this storage; guard/owner supply bounded, exclusively held
 * candidate bytes, never a trusted digest or write access to the pin. This
 * checks custody of the FE35 bridge record only, not the source or lifetime of
 * Objective-C trust/network/profile objects or target process attribution. */
typedef struct {
    ohc_native_binding binding;
    uint8_t record[FE35_BRIDGE_INPUT_MAX];
    size_t size;
    int64_t guard_at;
    enum {OHC_CONFIG_NEW, OHC_CONFIG_PINNED, OHC_CONFIG_CHECKED, OHC_CONFIG_CLOSED} phase;
} ohc_inert_config_snapshot;

static inline void ohc_inert_config_discard(ohc_inert_config_snapshot *snapshot) {
    fe35_bridge_input_wipe(snapshot, sizeof(*snapshot));
    snapshot->phase = OHC_CONFIG_CLOSED;
}

/* One pin on a fresh, zero-initialized provisioner transaction. The provisioner
 * chooses its source independent of either consumer. Validate the copy that
 * will actually be held, not a path or a later read. */
static inline bool ohc_inert_config_pin(ohc_inert_config_snapshot *snapshot,
        const ohc_native_binding *binding, int64_t now, const uint8_t *record, size_t size) {
    if (snapshot->phase != OHC_CONFIG_NEW) return false;
    if (!binding || now < 0 || binding->launch.deadline <= now ||
        binding->launch.deadline - now > OHC_LEASE_MAX_MS ||
        !record || !size || size > sizeof(snapshot->record)) {
        ohc_inert_config_discard(snapshot);
        return false;
    }
    snapshot->binding = *binding;
    snapshot->guard_at = now;
    memcpy(snapshot->record, record, size);
    fe35_bridge_input input = {0};
    bool valid = fe35_bridge_input_decode(snapshot->record, size, &input) &&
                 fe35_bridge_input_shape_valid(&input);
    fe35_bridge_input_wipe(&input, sizeof(input));
    if (!valid) {
        ohc_inert_config_discard(snapshot);
        return false;
    }
    snapshot->size = size;
    snapshot->phase = OHC_CONFIG_PINNED;
    return true;
}

static inline bool ohc_inert_config_matches(const ohc_inert_config_snapshot *snapshot,
        const ohc_native_binding *binding, int64_t now, const uint8_t *record, size_t size) {
    if (!binding || !record || !size || size != snapshot->size ||
        now < snapshot->guard_at || now >= snapshot->binding.launch.deadline ||
        !ohc_native_bindings_equal(binding, &snapshot->binding)) return false;
    unsigned difference = 0;
    for (size_t i = 0; i < size; ++i) difference |= record[i] ^ snapshot->record[i];
    return difference == 0;
}

static inline bool ohc_inert_config_guard(ohc_inert_config_snapshot *snapshot,
        const ohc_native_binding *binding, int64_t now, const uint8_t *record, size_t size) {
    if (snapshot->phase != OHC_CONFIG_PINNED ||
        !ohc_inert_config_matches(snapshot, binding, now, record, size)) {
        ohc_inert_config_discard(snapshot);
        return false;
    }
    snapshot->guard_at = now;
    snapshot->phase = OHC_CONFIG_CHECKED;
    return true;
}

/* Consume even on refusal. Export the exact checked bytes, not an encoding
 * of the offer. Output is separate, owned storage of FE35_BRIDGE_INPUT_MAX
 * bytes. Return zero with empty output on refusal; caller wipes on use. */
static inline size_t ohc_inert_config_take_record(ohc_inert_config_snapshot *snapshot,
        const ohc_native_binding *binding, int64_t now, const uint8_t *record, size_t size,
        uint8_t output[FE35_BRIDGE_INPUT_MAX]) {
    size_t taken = 0;
    if (output) {
        fe35_bridge_input_wipe(output, FE35_BRIDGE_INPUT_MAX);
        if (snapshot->phase == OHC_CONFIG_CHECKED &&
            ohc_inert_config_matches(snapshot, binding, now, record, size)) {
            taken = snapshot->size;
            memcpy(output, snapshot->record, taken);
        }
    }
    ohc_inert_config_discard(snapshot);
    return taken;
}

/* Decode the provisioner's checked copy, never the offered buffer again. */
static inline bool ohc_inert_config_take(ohc_inert_config_snapshot *snapshot,
        const ohc_native_binding *binding, int64_t now, const uint8_t *record, size_t size,
        fe35_bridge_input *input) {
    if (input) fe35_bridge_input_wipe(input, sizeof(*input));
    uint8_t checked[FE35_BRIDGE_INPUT_MAX];
    size_t taken = ohc_inert_config_take_record(snapshot, binding, now, record, size, input ? checked : NULL);
    bool valid = taken && fe35_bridge_input_decode(checked, taken, input);
    fe35_bridge_input_wipe(checked, sizeof(checked));
    return valid;
}
#endif
