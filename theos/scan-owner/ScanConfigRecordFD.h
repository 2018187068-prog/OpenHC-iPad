#ifndef OHC_SCAN_CONFIG_RECORD_FD_H
#define OHC_SCAN_CONFIG_RECORD_FD_H

#include "../fe35-control-bridge.h"
#include <sys/socket.h>
#include <unistd.h>

typedef struct {
    uint8_t bytes[FE35_BRIDGE_INPUT_MAX];
    size_t size;
} ohc_config_record;

typedef int64_t (*ohc_config_clock)(void *context);

/* The caller transfers exclusive ownership of an already issued stream socket.
 * The producer must have queued the whole record and EOF before the take.
 * An empty receive queue, interruption, or other error fails this attempt.
 * The caller decodes exact v1 framing and wipes successful output after use. */
static inline bool ohc_config_record_read_owned(int fd, int64_t deadline,
        ohc_config_clock clock, void *context, ohc_config_record *record) {
    bool complete = false;
    if (record) fe35_bridge_input_wipe(record, sizeof(*record));
    if (fd < 0) return false;
    if (clock && record) {
        int64_t previous = 0;
        uint8_t excess = 0;
        for (;;) {
            const int64_t now = clock(context);
            if (now < previous || now >= deadline) break;
            previous = now;
            const size_t remaining = sizeof(record->bytes) - record->size;
            const ssize_t received = recv(fd, remaining ? record->bytes + record->size : &excess,
                                          remaining ? remaining : 1, MSG_DONTWAIT);
            if (received <= 0) {
                if (received == 0 && record->size) {
                    const int64_t finished = clock(context);
                    complete = finished >= previous && finished < deadline;
                }
                break;
            }
            if (!remaining) break;
            record->size += (size_t)received;
        }
        fe35_bridge_input_wipe(&excess, sizeof(excess));
    }
    if (close(fd) != 0) complete = false;
    if (!complete && record) fe35_bridge_input_wipe(record, sizeof(*record));
    return complete;
}

#endif
