#ifndef OHC_DEMO_START_ADMISSION_H
#define OHC_DEMO_START_ADMISSION_H
#include <stdbool.h>
#include <stdatomic.h>

/* One token per Start. Main may cancel while a Keychain operation or a
 * preflight connect is stalled; I/O claims only just before the Start frame.
 * Once claimed, the whole frame and Stop are ordered by the socket executor. */
enum { DEMO_START_AWAITING, DEMO_START_ADMITTED, DEMO_START_CANCELLED };
typedef atomic_int demo_start_admission;

static inline bool demo_start_cancel(demo_start_admission *token) {
    int expected = DEMO_START_AWAITING;
    return atomic_compare_exchange_strong(token, &expected, DEMO_START_CANCELLED);
}

static inline bool demo_start_cancelled(const demo_start_admission *token) {
    return atomic_load(token) == DEMO_START_CANCELLED;
}

static inline bool demo_start_claim(demo_start_admission *token) {
    int expected = DEMO_START_AWAITING;
    return atomic_compare_exchange_strong(token, &expected, DEMO_START_ADMITTED);
}
#endif
