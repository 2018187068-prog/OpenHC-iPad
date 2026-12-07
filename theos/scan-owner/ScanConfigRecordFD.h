#ifndef OHC_SCAN_CONFIG_RECORD_FD_H
#define OHC_SCAN_CONFIG_RECORD_FD_H

#include "../fe35-control-bridge.h"
#include <errno.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>

typedef struct {
    uint8_t bytes[FE35_BRIDGE_INPUT_MAX];
    size_t size;
} ohc_config_record;

static inline bool ohc_config_input_matches(const fe35_bridge_input *input,const fe35_bridge_input *checked) {
    if (!fe35_bridge_input_shape_valid(input) || !fe35_bridge_input_shape_valid(checked) ||
        strcmp(input->device_id, checked->device_id) || input->root_key_size != checked->root_key_size) return false;
    unsigned different=0;
    for(size_t i=0;i<input->root_key_size;i++)
        different|=(input->root_key[i]^checked->root_key[i]) |
            (input->const_a[i]^checked->const_a[i]) | (input->const_b[i]^checked->const_b[i]);
    return !different;
}

typedef int64_t (*ohc_config_clock)(void *context);

typedef enum {
    OHC_CONFIG_READ_INVALID_ARGUMENT,
    OHC_CONFIG_READ_CLOCK_BEFORE_RECV,
    OHC_CONFIG_READ_DEADLINE_BEFORE_RECV,
    OHC_CONFIG_READ_RECV_ERROR,
    OHC_CONFIG_READ_EMPTY_EOF,
    OHC_CONFIG_READ_CLOCK_AT_EOF,
    OHC_CONFIG_READ_DEADLINE_AT_EOF,
    OHC_CONFIG_READ_OVERSIZE,
    OHC_CONFIG_READ_COMPLETE_EOF
} ohc_config_read_stage;

/* Payload-free witness from the same attempt. Close failure is independent
 * of the read stage, and bytes_stored excludes the single excess byte. */
typedef struct {
    ohc_config_read_stage stage;
    size_t bytes_stored;
    int recv_errno, close_errno;
} ohc_config_read_evidence;

/* The caller transfers exclusive ownership of an already issued stream socket.
 * The producer must have queued the whole record and EOF before the take.
 * An empty receive queue, interruption, or other error fails this attempt.
 * The caller decodes exact v1 framing and wipes successful output after use. */
static inline bool ohc_config_record_read_owned_evidence(int fd, int64_t deadline,
        ohc_config_clock clock, void *context, ohc_config_record *record,
        ohc_config_read_evidence *evidence) {
    ohc_config_read_evidence result = {.stage = OHC_CONFIG_READ_INVALID_ARGUMENT};
    if (record) fe35_bridge_input_wipe(record, sizeof(*record));
    if (fd >= 0 && clock && record) {
        int64_t previous = 0;
        uint8_t excess = 0;
        for (;;) {
            const int64_t now = clock(context);
            if (now < previous || now >= deadline) {
                result.stage = now < previous ? OHC_CONFIG_READ_CLOCK_BEFORE_RECV :
                                                OHC_CONFIG_READ_DEADLINE_BEFORE_RECV;
                break;
            }
            previous = now;
            const size_t remaining = sizeof(record->bytes) - record->size;
            const ssize_t received = recv(fd, remaining ? record->bytes + record->size : &excess,
                                          remaining ? remaining : 1, MSG_DONTWAIT);
            if (received < 0) {
                result.recv_errno = errno;
                result.stage = OHC_CONFIG_READ_RECV_ERROR;
                break;
            }
            if (received == 0) {
                result.stage = OHC_CONFIG_READ_EMPTY_EOF;
                if (record->size) {
                    const int64_t finished = clock(context);
                    result.stage = finished < previous ? OHC_CONFIG_READ_CLOCK_AT_EOF :
                        finished >= deadline ? OHC_CONFIG_READ_DEADLINE_AT_EOF : OHC_CONFIG_READ_COMPLETE_EOF;
                }
                break;
            }
            if (!remaining) {
                result.stage = OHC_CONFIG_READ_OVERSIZE;
                break;
            }
            record->size += (size_t)received;
        }
        fe35_bridge_input_wipe(&excess, sizeof(excess));
        result.bytes_stored = record->size;
    }
    bool complete = result.stage == OHC_CONFIG_READ_COMPLETE_EOF;
    if (fd >= 0 && close(fd) != 0) {
        result.close_errno = errno;
        complete = false;
    }
    if (!complete && record) fe35_bridge_input_wipe(record, sizeof(*record));
    if (evidence) *evidence = result;
    return complete;
}

static inline bool ohc_config_record_read_owned(int fd, int64_t deadline,
        ohc_config_clock clock, void *context, ohc_config_record *record) {
    return ohc_config_record_read_owned_evidence(fd, deadline, clock, context, record, NULL);
}

#endif
