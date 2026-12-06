#ifndef OHC_SCAN_GUARD_FOREGROUND_HANDOFF_H
#define OHC_SCAN_GUARD_FOREGROUND_HANDOFF_H
#include "ScanNativeGuardProvision.h"
#include "ScanRecoveryJournal.h"
#include "ScanRecoveryObserverAdapter.h"

/* Only the trusted launcher/provider can supply the dedicated endpoints and
 * pins. A connected local socket or a matching frame conveys no authority. */
typedef struct {
    ohc_guard_provision_pins guard;
    uint64_t deadline_ns;
} ohc_guard_foreground_pin;
typedef struct {
    int fd;
    bool attempted;
    bool accepted;
    ohc_guard_foreground_pin pin;
} ohc_guard_foreground_receiver;

bool ohc_guard_foreground_prepare(int fd);
bool ohc_guard_foreground_publish(int fd,const ohc_guard_foreground_pin *,
    const ohc_native_candidate *,const ohc_recovery_journal *,const ohc_native_sample *);
typedef enum {
    OHC_GUARD_FOREGROUND_DENIED,
    OHC_GUARD_FOREGROUND_PENDING,
    OHC_GUARD_FOREGROUND_ACCEPTED,
} ohc_guard_foreground_result;
/* Poll on the serialized launcher while the original attempt is live. An
 * empty channel does not consume the attempt; one nonempty read (including
 * a partial frame), EOF, any other error, or expiry is terminal. A second
 * call after admission returns DENIED, not another grant. */
ohc_guard_foreground_result ohc_guard_foreground_poll(ohc_guard_foreground_receiver *);
/* Call on the launcher's serialized transaction immediately before using the
 * observation. Stop must independently revoke the original issuer and roles. */
bool ohc_guard_foreground_live(const ohc_guard_foreground_receiver *);
#endif
