#pragma once
#include "IssuerTransaction.h"
#include <time.h>

#define OHC_ISSUER_EXEC_DIR "/var/jb/usr/libexec/openhc-mach-issuer-test/"
#define OHC_ISSUER_LAUNCHER_PATH OHC_ISSUER_EXEC_DIR "launcher"
#define OHC_ISSUER_GUARD_PATH OHC_ISSUER_EXEC_DIR "guard"

enum { OHC_ISSUER_PRIVATE_FD = 3, OHC_ISSUER_LEASE_FD = 4 };
typedef struct {
    uint64_t nonce;
    uint64_t deadline;
} ohc_issuer_challenge;

static inline uint64_t ohc_issuer_now(void) {
    struct timespec now;
    if (clock_gettime(CLOCK_MONOTONIC, &now) || now.tv_sec < 0) return 0;
    return (uint64_t)now.tv_sec * UINT64_C(1000000000) + (uint64_t)now.tv_nsec;
}

int ohc_issuer_child_main(ohc_issuer_entry entry);
