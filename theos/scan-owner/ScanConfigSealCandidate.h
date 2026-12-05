#ifndef OHC_SCAN_CONFIG_SEAL_CANDIDATE_H
#define OHC_SCAN_CONFIG_SEAL_CANDIDATE_H
#include "ScanRecoveryJournal.h"
#include <string.h>

/* Host-only ordering model. Zero-initialize once per original transaction;
 * serialize calls; never copy/reset a live or retired object. Inputs model
 * independently checked evidence, not a source of authority. No publication,
 * lease, configuration bytes, platform call or effect crosses this API. */
typedef enum { OHC_CONFIG_SEAL_NEW=0, OHC_CONFIG_SEAL_PENDING,
    OHC_CONFIG_SEAL_SOURCE_OK, OHC_CONFIG_SEAL_SEALED,
    OHC_CONFIG_SEAL_RETIRED } ohc_config_seal_state;
typedef uint8_t ohc_config_test_commitment[32];
typedef struct {
    ohc_native_binding binding;
    ohc_config_test_commitment source_policy, controller;
    int64_t last_now;
    ohc_config_seal_state state;
} ohc_config_seal_candidate;

/* Explicit source loss, cancellation or issuer exit is terminal. */
static inline void ohc_config_seal_revoke(ohc_config_seal_candidate *s) {
    if(s) { memset(s,0,sizeof(*s)); s->state=OHC_CONFIG_SEAL_RETIRED; }
}
static inline bool ohc_config_seal_nonzero(const ohc_config_test_commitment value) {
    if(!value)return false;
    unsigned any=0;
    for(size_t i=0;i<sizeof(ohc_config_test_commitment);i++)any|=value[i];
    return any!=0;
}
static inline bool ohc_config_seal_begin(ohc_config_seal_candidate *s,
        const ohc_native_binding *original,int64_t now,const ohc_config_test_commitment source_policy) {
    if(!s || s->state!=OHC_CONFIG_SEAL_NEW)return false;
    if(original && original->launch.generation<=INT64_MAX && now>=0 && original->launch.deadline>now &&
       original->launch.deadline-now<=OHC_LEASE_MAX_MS && ohc_config_seal_nonzero(source_policy)) {
        /* Same structural binding check used by configuration_checked. */
        ohc_recovery_record probe={.binding=*original,.sequence=1};
        uint8_t encoded[OHC_RECOVERY_RECORD_SIZE];
        probe.guard_incarnation[0]=1;
        if(ohc_recovery_record_encode(&probe,encoded)) {
            s->binding=*original;s->last_now=now;
            memcpy(s->source_policy,source_policy,sizeof(s->source_policy));
            s->state=OHC_CONFIG_SEAL_PENDING;
            return true;
        }
    }
    ohc_config_seal_revoke(s);return false;
}
/* Like custody, owner=false denotes the Guard role. That role must already
 * be independently verified by the caller; the bool never authenticates it.
 * A wrong role or attempt cannot advance or cancel the pinned transaction. */
static inline bool ohc_config_seal_check(ohc_config_seal_candidate *s,
        const ohc_native_binding *b,bool owner,int64_t now,const ohc_config_test_commitment observed_source_policy) {
    if(!s || s->state==OHC_CONFIG_SEAL_NEW || s->state==OHC_CONFIG_SEAL_RETIRED ||
       owner || !b || !ohc_native_bindings_equal(&s->binding,b))return false;
    if(now<s->last_now || now>=s->binding.launch.deadline ||
       !observed_source_policy || memcmp(s->source_policy,observed_source_policy,sizeof(s->source_policy))) {
        ohc_config_seal_revoke(s);return false;
    }
    s->last_now=now;
    return true;
}
static inline bool ohc_config_seal_source_validated(ohc_config_seal_candidate *s,
        const ohc_native_binding *b,bool owner,int64_t now,const ohc_config_test_commitment observed_source_policy) {
    if(!ohc_config_seal_check(s,b,owner,now,observed_source_policy) ||
       s->state!=OHC_CONFIG_SEAL_PENDING)return false;
    s->state=OHC_CONFIG_SEAL_SOURCE_OK;
    return true;
}
static inline bool ohc_config_seal_controller(ohc_config_seal_candidate *s,
        const ohc_native_binding *b,bool owner,int64_t now,const ohc_config_test_commitment observed_source_policy,
        const ohc_config_test_commitment derived) {
    if(!ohc_config_seal_check(s,b,owner,now,observed_source_policy) ||
       s->state!=OHC_CONFIG_SEAL_SOURCE_OK || !ohc_config_seal_nonzero(derived))return false;
    memcpy(s->controller,derived,sizeof(s->controller));
    s->state=OHC_CONFIG_SEAL_SEALED;
    return true;
}
/* Observable only while the same attempt/source remains live. Even true is
 * NOT full configuration, a custody grant, PREARM, ARMED or recovery. */
static inline bool ohc_config_seal_observed(ohc_config_seal_candidate *s,
        const ohc_native_binding *b,bool owner,int64_t now,const ohc_config_test_commitment observed_source_policy,
        const ohc_config_test_commitment derived) {
    return ohc_config_seal_check(s,b,owner,now,observed_source_policy) &&
        s->state==OHC_CONFIG_SEAL_SEALED && derived && !memcmp(s->controller,derived,sizeof(s->controller));
}
/* Future seam: the separate issuer can validate source/policy and hold the
 * sealed configuration before acquire/custody. This model cannot replace
 * Guard's full preflight before lease or Owner's one-shot custody take.
 * If controller evidence is unavailable before preflight, continue denying. */
#endif
