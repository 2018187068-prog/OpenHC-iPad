#include "IssuerTransaction.h"
#include <assert.h>

int main(void) {
    ohc_issuer_transaction transaction = {.nonce = {12, 25}, .deadline = 100};
    assert(!ohc_issuer_consume(&transaction, OHC_ISSUER_GUARD_ENTRY, 25, 100, 20, true, true));
    assert(!ohc_issuer_consume(&transaction, OHC_ISSUER_LAUNCHER_ENTRY, 12, 100, 21, true, false));
    assert(!ohc_issuer_consume(&transaction, OHC_ISSUER_LAUNCHER_ENTRY, 25, 100, 22, true, true));
    assert(!ohc_issuer_consume(&transaction, OHC_ISSUER_LAUNCHER_ENTRY, 12, 101, 23, true, true));
    assert(ohc_issuer_consume(&transaction, OHC_ISSUER_LAUNCHER_ENTRY, 12, 100, 24, true, true));
    assert(!ohc_issuer_consume(&transaction, OHC_ISSUER_LAUNCHER_ENTRY, 12, 100, 25, true, true));
    assert(ohc_issuer_consume(&transaction, OHC_ISSUER_GUARD_ENTRY, 25, 100, 26, true, true));
    assert(!ohc_issuer_consume(&transaction, OHC_ISSUER_GUARD_ENTRY, 25, 100, 27, true, true));

    transaction.consumed = 0;
    assert(!ohc_issuer_consume(&transaction, OHC_ISSUER_LAUNCHER_ENTRY, 12, 100, 100, true, true));
    assert(transaction.revoked);

    transaction.revoked = false;
    assert(ohc_issuer_consume(&transaction, OHC_ISSUER_LAUNCHER_ENTRY, 12, 100, 24, true, true));
    assert(!ohc_issuer_consume(&transaction, OHC_ISSUER_GUARD_ENTRY, 25, 100, 25, false, true));
    assert(!ohc_issuer_consume(&transaction, OHC_ISSUER_GUARD_ENTRY, 25, 100, 26, true, true));
    assert(transaction.consumed == OHC_ISSUER_LAUNCHER_ENTRY);
}
