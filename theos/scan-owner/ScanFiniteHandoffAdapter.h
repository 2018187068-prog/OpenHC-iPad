#ifndef OHC_SCAN_HANDOFF_ADAPTER_H
#define OHC_SCAN_HANDOFF_ADAPTER_H
#include "ScanNativeRecoveryCandidate.h"
#include "ScanPrivateDescriptors.h"
#include "ScanRecoveryObserverAdapter.h"
#include <stdatomic.h>

typedef struct {
    ohc_native_binding binding; uint8_t guard[16];
    uint64_t attempt, nonce;
    int64_t deadline;
} ohc_start_handoff_request;
typedef struct {
    ohc_native_binding binding; uint8_t guard[16];
    uint64_t attempt, nonce;
    int64_t deadline, issued_at;
    int control, media, lease;
} ohc_start_handoff;
typedef enum { OHC_HANDOFF_PENDING, OHC_HANDOFF_CONSUMED, OHC_HANDOFF_REVOKED,
    OHC_HANDOFF_EXPIRED, OHC_HANDOFF_FAILED, OHC_HANDOFF_ASSEMBLED } ohc_handoff_state;
typedef int64_t (*ohc_handoff_clock)(void *);
typedef void (*ohc_handoff_close)(void *,int);
/* Provider runs only on a serial executor, never UIKit main. It may only obtain
 * role descriptors from the sealed issuer, never from request fields. */
typedef bool (*ohc_handoff_issue)(void *,const ohc_start_handoff_request *,ohc_start_handoff *);
typedef struct {
    ohc_native_authority *authority;
    ohc_handoff_clock clock;
    void *clock_context;
    ohc_handoff_issue issue;
    ohc_handoff_close close_descriptor;
    void *issue_context;
    ohc_native_binding binding; uint8_t guard[16];
    uint64_t attempt, nonce;
    int64_t deadline, last_now, issued_at;
    int control, media, lease;
    atomic_int state;
} ohc_handoff_transaction;
typedef struct { bool started, stopped, backgrounded; uint64_t attempt; } ohc_handoff_fence;

bool ohc_handoff_production_issue(void *,const ohc_start_handoff_request *,ohc_start_handoff *);

/* Zero-init once. Serialize init/take/claim on one executor; only revoke
 * may run concurrently, after init. Do not copy or reuse a transaction.
 * Caller owns successful take FDs, even when claim fails. Do not close or
 * replace them before claim. Final delivery still needs the main-queue fence. */
bool ohc_handoff_init(ohc_handoff_transaction *,ohc_native_authority *,uint64_t attempt,
    const ohc_native_binding *,const uint8_t guard[16],ohc_handoff_clock,void *,ohc_handoff_issue,void *,ohc_handoff_close);
bool ohc_handoff_take(ohc_handoff_transaction *,uint64_t attempt,uint64_t nonce,
    const ohc_native_binding *,ohc_start_handoff *);
void ohc_handoff_revoke(ohc_handoff_transaction *,ohc_handoff_state);
bool ohc_handoff_validated_fence(const ohc_handoff_fence *,uint64_t attempt);
/* Consume the permission to assemble exactly once; not a client delivery. */
bool ohc_handoff_claim_assembly(ohc_handoff_transaction *,const ohc_start_handoff *,
    const ohc_recovery_observer *,const ohc_handoff_fence *);
#endif
