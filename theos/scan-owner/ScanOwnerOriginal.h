#ifndef OHC_SCAN_OWNER_ORIGINAL_H
#define OHC_SCAN_OWNER_ORIGINAL_H
#include "ScanOwner.h"
#include "ScanNativeRecoveryCandidate.h"
#include "ScanLeaseChannel.h"
/* Private executable assembly, never endpoint admission. The sealed issuer
 * must validate all three roles against its original exec transaction and
 * fresh caller incarnation; socket/PID/token/config equality is insufficient.
 * Deployment implementation refuses, independently of test compiler flags. */
bool ohc_native_authority_owner_validate(ohc_native_authority *,
    const ohc_native_binding *,int control,int media,int lease,int64_t now,ohc_owner_peer *);
bool ohc_owner_original_peer(ohc_native_authority *,const ohc_native_binding *,
    int control,int media,int lease,int64_t now,ohc_owner_peer *);
/* Borrowed descriptors. Emits ARM only after the complete original binding
 * and issuer gate pass. Public START remains denied and cannot renew this run. */
bool ohc_owner_start_original(ohc_owner *,ohc_owner_connection *,ohc_native_authority *,
    const ohc_native_binding *,int control,int media,int lease,int64_t now);
/* Serialized cancellation, also during ARM/TAKEOVER. Disconnect the original
 * connection so late ready/working callbacks cannot start or renew work. */
void ohc_owner_cancel_original(ohc_owner *,ohc_owner_connection *,uint64_t generation,int64_t now);
/* Caller retains fd on failure; successful adoption transfers exactly once. */
bool ohc_lease_adopt_original(ohc_lease_channel *,int fd,ohc_native_authority *,
    const ohc_native_binding *,int control,int media,int64_t now);
#endif
