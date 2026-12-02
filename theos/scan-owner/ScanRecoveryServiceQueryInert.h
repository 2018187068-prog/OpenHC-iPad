#ifndef OHC_SCAN_RECOVERY_SERVICE_QUERY_INERT_H
#define OHC_SCAN_RECOVERY_SERVICE_QUERY_INERT_H

#include "ScanRecoveryServiceLookup.h"

typedef enum {
    OHC_SERVICE_QUERY_FAILED = 0,
    /* Explicit completion tag, separate from command statuses and errno. */
    OHC_SERVICE_QUERY_COMPLETE = 0x4f484351
} ohc_service_query_result;

/* Inert transport interface. Translate transport outcomes explicitly. Reply
 * identity and status must come from the lookup. Any borrowed label bytes
 * must stay readable until the caller finishes classifying the reply. */
typedef ohc_service_query_result (*ohc_service_query_fn)(
    void *context, const char *request, ohc_service_lookup *reply);

static inline ohc_native_presence ohc_recovery_query_btserver_le(
    ohc_service_query_fn query, void *context) {
    ohc_service_lookup reply = {0};
    if (!query || query(context, "system/com.apple.BTServer.le", &reply) != OHC_SERVICE_QUERY_COMPLETE) {
        return OHC_N_UNKNOWN;
    }
    return ohc_recovery_btserver_le_observed(&reply);
}

#endif
