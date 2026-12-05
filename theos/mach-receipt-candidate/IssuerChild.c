#include "IssuerDiagnostic.h"
#include "IssuerLease.h"
#include "MachReceipt.h"
#include "ReceiptIdentity.h"
#include "Rendezvous.h"
#include <unistd.h>

int ohc_issuer_child_main(ohc_issuer_entry entry) {
    ohc_issuer_challenge challenge;
    if (read(OHC_ISSUER_PRIVATE_FD, &challenge, sizeof(challenge)) != sizeof(challenge)) return 70;
    if (entry == OHC_ISSUER_GUARD_ENTRY) close(OHC_ISSUER_PRIVATE_FD);

    ohc_receipt_identity issuer;
    if (!ohc_identity_load_role(&issuer, OHC_ISSUER_RESPONDER)) return 71;
    mach_port_t endpoint = MACH_PORT_NULL;
    if (bootstrap_look_up(bootstrap_port, OHC_RENDEZVOUS_LABEL, &endpoint) != KERN_SUCCESS) return 72;
    ohc_receipt_attempt receipt = {0};
    bool sent = ohc_receipt_begin(&receipt, endpoint, challenge.nonce, challenge.deadline,
        true, ohc_identity_check, &issuer);
    if (MACH_PORT_VALID(endpoint)) mach_port_deallocate(mach_task_self(), endpoint);
    if (!sent) return 73;

    const struct timespec interval = {.tv_nsec = 10 * 1000 * 1000};
    ohc_receipt_result result;
    while ((result = ohc_receipt_poll(&receipt, challenge.nonce, true)) == OHC_RECEIPT_PENDING) {
        if (nanosleep(&interval, NULL) != 0) {
            ohc_receipt_cancel(&receipt);
            return 74;
        }
    }
    if (result != OHC_RECEIPT_OBSERVED) return 74;
    uint64_t now = ohc_issuer_now();
    if (!now || now >= challenge.deadline) return 74;
    bool guard = entry == OHC_ISSUER_GUARD_ENTRY;
    ohc_issuer_lease_tag lease;
    int fd = ohc_issuer_lease_receive(OHC_ISSUER_LEASE_FD, challenge.nonce, challenge.deadline, guard, &lease);
    if (guard) close(OHC_ISSUER_LEASE_FD);
    if (fd < 0) return 76;
    bool probed = ohc_issuer_lease_probe(fd, &lease, guard);
    close(fd);
    if (!probed) return 76;
    if (guard) return 0;
    execl(OHC_ISSUER_GUARD_PATH, OHC_ISSUER_GUARD_PATH, (char *)NULL);
    return 75;
}
