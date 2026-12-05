#include "IssuerDiagnostic.h"
#include "IssuerLease.h"
#include <assert.h>
#include <sys/socket.h>
#include <unistd.h>

int main(void) {
    uint64_t deadline = ohc_issuer_now() + UINT64_C(1000000000);
    const ohc_issuer_lease_tag owner = {3, deadline, 11}, guard = {3, deadline, 12};
    ohc_issuer_lease_pair pair = OHC_ISSUER_LEASE_EMPTY;
    int channel[2];
    assert(ohc_issuer_socket_pair(SOCK_DGRAM, channel));
    assert(ohc_issuer_lease_open(&pair));
    assert(!ohc_issuer_lease_offer(&pair, 2, channel[0], &owner));
    assert(!ohc_issuer_lease_offer(&pair, 1, channel[0], &guard));
    assert(!ohc_issuer_lease_offer(&pair, 0, channel[0], &(ohc_issuer_lease_tag){3, 1, 11}));
    assert(ohc_issuer_lease_offer(&pair, 0, channel[0], &owner));
    assert(!ohc_issuer_lease_offer(&pair, 0, channel[0], &owner));
    ohc_issuer_lease_tag accepted;
    int fd = ohc_issuer_lease_receive(channel[1], owner.nonce, owner.deadline, false, &accepted);
    assert(fd >= 0 && accepted.attempt == owner.attempt);
    assert(ohc_issuer_lease_probe(fd, &accepted, false));
    close(fd);
    assert(ohc_issuer_lease_offer(&pair, 1, channel[0], &guard));
    fd = ohc_issuer_lease_receive(channel[1], guard.nonce, guard.deadline, true, &accepted);
    assert(fd >= 0);
    assert(accepted.attempt == guard.attempt);
    assert(ohc_issuer_lease_probe(fd, &accepted, true));
    close(fd);
    ohc_issuer_lease_close(&pair);
    assert(!ohc_issuer_lease_offer(&pair, 1, channel[0], &guard));

    /* EOF and a valid descriptor cannot replace the paired lease marker. */
    assert(ohc_issuer_lease_open(&pair));
    assert(ohc_issuer_lease_offer(&pair, 0, channel[0], &owner));
    fd = ohc_issuer_lease_receive(channel[1], owner.nonce, owner.deadline, false, &accepted);
    assert(fd >= 0);
    close(fd);
    assert(ohc_issuer_lease_offer(&pair, 1, channel[0], &guard));
    fd = ohc_issuer_lease_receive(channel[1], guard.nonce, guard.deadline, true, &accepted);
    assert(fd >= 0);
    assert(!ohc_issuer_lease_probe(fd, &accepted, true));
    close(fd);
    ohc_issuer_lease_close(&pair);

    assert(ohc_issuer_lease_open(&pair));
    assert(ohc_issuer_lease_offer(&pair, 0, channel[0], &owner));
    assert(ohc_issuer_lease_receive(channel[1], guard.nonce, guard.deadline, false, &accepted) == -1);
    ohc_issuer_lease_close(&pair);

    assert(ohc_issuer_lease_open(&pair));
    assert(ohc_issuer_lease_offer(&pair, 0, channel[0], &owner));
    fd = ohc_issuer_lease_receive(channel[1], owner.nonce, owner.deadline, false, &accepted);
    assert(fd >= 0);
    ohc_issuer_lease_close(&pair);
    char extra;
    assert(recv(fd, &extra, 1, 0) == 0 && !ohc_issuer_lease_probe(fd, &accepted, false));
    close(fd);

    assert(ohc_issuer_lease_open(&pair));
    assert(ohc_issuer_lease_offer(&pair, 0, channel[0], &owner));
    int owner_fd = ohc_issuer_lease_receive(channel[1], owner.nonce, owner.deadline, false, &accepted);
    assert(owner_fd >= 0);
    assert(ohc_issuer_lease_offer(&pair, 1, channel[0], &guard));
    int guard_fd = ohc_issuer_lease_receive(channel[1], guard.nonce, guard.deadline, true, &accepted);
    assert(guard_fd >= 0);
    ohc_issuer_lease_close(&pair);
    assert(recv(owner_fd, &extra, 1, 0) == 0 && recv(guard_fd, &extra, 1, 0) == 0);
    close(owner_fd);close(guard_fd);
    close(channel[0]);close(channel[1]);
}
