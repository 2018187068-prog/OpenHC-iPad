#pragma once
#include <stdbool.h>
#include <stdint.h>

typedef enum {
    OHC_ISSUER_LAUNCHER_ENTRY = 1,
    OHC_ISSUER_GUARD_ENTRY = 2,
} ohc_issuer_entry;

typedef struct {
    uint64_t nonce[2];
    uint64_t deadline;
    unsigned consumed;
    bool revoked;
} ohc_issuer_transaction;

static inline bool ohc_issuer_consume(ohc_issuer_transaction *transaction, ohc_issuer_entry entry,
    uint64_t nonce, uint64_t deadline, uint64_t now, bool app_live, bool role_matches) {
    if (!app_live || !now || now >= transaction->deadline) transaction->revoked = true;
    if (transaction->revoked || !role_matches || !nonce || deadline != transaction->deadline ||
        (entry != OHC_ISSUER_LAUNCHER_ENTRY && entry != OHC_ISSUER_GUARD_ENTRY) ||
        transaction->consumed != (unsigned)entry - 1 || nonce != transaction->nonce[entry - 1]) return false;
    transaction->consumed = (unsigned)entry;
    return true;
}
