#ifndef OHC_NO_RADIO_GRANT_H
#define OHC_NO_RADIO_GRANT_H
#include "../scan-owner/ScanRecoveryJournal.h"

enum { OHC_ONCE_NO_RADIO=1 };
typedef struct {
    uint8_t boot[16];
    unsigned scope;
    int64_t signed_at;
    ohc_native_binding binding;
} ohc_once_terms;

/* Internal storage only. Caller must already have independently verified the
 * fixed, isolated directory and administrator/job provenance, respectively.
 * No FD, API return or record field establishes that provenance here. The
 * directory and its namespace must remain under the trusted issuer's control.
 * No cleanup or reset: one grant per provisioned directory, even after reboot. */
bool ohc_once_publish(int directory,const ohc_once_terms *);
/* pinned comes from the same authorized transaction, not the grant reader.
 * clock reports monotonic ms or a negative value for unknown. A true result
 * means durable consumption, not caller authority or an effect receipt. */
bool ohc_once_consume(int directory,const ohc_once_terms *pinned,int64_t (*clock_ms)(void));
#endif
