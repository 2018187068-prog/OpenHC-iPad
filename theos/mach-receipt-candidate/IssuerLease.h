#pragma once
#include <stdbool.h>
#include <stdint.h>
#include <stddef.h>

/* Isolated diagnostic transport, never an authority or production lease. */
typedef struct {
    uint64_t attempt, deadline, nonce;
} ohc_issuer_lease_tag;

typedef struct { int end[2], anchor; } ohc_issuer_lease_pair;
#define OHC_ISSUER_LEASE_EMPTY { {-1, -1}, -1 }

bool ohc_issuer_socket_pair(int type, int pair[2]);
bool ohc_issuer_lease_open(ohc_issuer_lease_pair *);
void ohc_issuer_lease_close(ohc_issuer_lease_pair *);
/* Transport only: caller must authenticate the exact peer and challenge before
 * offering or accepting a message. Send does not take ownership; receive owns
 * all received descriptors, closes them on malformed framing, and marks valid
 * descriptors CLOEXEC. No authority follows from a successful transport. */
bool ohc_issuer_rights_send(int channel, const void *data, size_t bytes,
    const int *fds, size_t count);
bool ohc_issuer_rights_receive(int channel, void *data, size_t bytes,
    int *fds, size_t count);
bool ohc_issuer_lease_offer(ohc_issuer_lease_pair *, unsigned role, int channel, const ohc_issuer_lease_tag *);
int ohc_issuer_lease_receive(int channel, uint64_t nonce, uint64_t deadline, bool guard, ohc_issuer_lease_tag *);
bool ohc_issuer_lease_probe(int fd, const ohc_issuer_lease_tag *, bool guard);
