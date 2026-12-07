#ifndef OHC_SCAN_ON_DEMAND_GUARD_H
#define OHC_SCAN_ON_DEMAND_GUARD_H
#include "ScanOnDemandJournal.h"
#include "ScanRecoveryObserverChannel.h"

/* Uninstalled candidate. Caller owns the fresh journal and the exclusive,
 * independently provisioned OHCO04 channel. Neither pointer authorizes effects. */
typedef bool (*ohc_on_demand_owner_effect)(ohc_native_authority *,const ohc_recovery_journal *,ohc_native_effect);
typedef struct {
    ohc_recovery_journal *journal;
    ohc_recovery_source observer;
    ohc_native_authority *authority;
    uint64_t query;
    /* Successful unloads owned by this still-live Guard, after durable intent completion. */
    bool daemon_unloaded, tool_unloaded;
    int64_t off_pending_since;
    bool (*start_live)(void *);
    void *start_context;
    ohc_on_demand_owner_effect direct_owner;
    bool failed;
} ohc_on_demand_guard;

bool ohc_on_demand_guard_begin(ohc_on_demand_guard *,ohc_recovery_journal *,
    ohc_observer_channel *,ohc_native_authority *,bool (*start_live)(void *),void *);
/* The direct-entry variant routes only START/REVOKE to the fixed executor.
 * Private stack and platform effects never use the shared fixed backend. */
bool ohc_on_demand_guard_begin_direct(ohc_on_demand_guard *,ohc_recovery_journal *,
    ohc_observer_channel *,ohc_native_authority *,bool (*start_live)(void *),void *,ohc_on_demand_owner_effect,
    ohc_native_presence expected_baseline);
/* Stop is sticky. One observation per transition and an intent for each
 * effect. A stop request immediately revokes. Inspect journal for completion. */
bool ohc_on_demand_guard_tick(ohc_on_demand_guard *,bool stop);

/* Collect fresh evidence for the original foreground grant. Caller must
 * independently hold an armed original Owner lease and live publisher. The
 * returned view does not convey effect authority or readiness to pair. */
bool ohc_on_demand_guard_observe_foreground(ohc_on_demand_guard *,ohc_native_candidate *,ohc_native_sample *);

/* Only a separate, sealed target link may supply this backend. It must check
 * the original authority, stage, exact written intent and current deadline
 * before mutating; stack effects operate on this session's direct child only.
 * START/REVOKE must maintain direct child custody, without a saved PID. */
/* Read-only device preflight. No admission, journal write or service effect.
 * A device backend must prove that it can provision, stop and restore the
 * original transaction before the Guard is allowed to arm it. */
bool ohc_on_demand_guard_bind_recovery(ohc_native_authority *,const ohc_native_binding *,ohc_observer_channel *);
bool ohc_on_demand_guard_recovery_ready(ohc_native_authority *,const ohc_native_binding *);
/* Failure cleanup cancels and reaps only this Guard's private stack child.
 * It grants no OFF evidence, restore, or journal completion. */
bool ohc_on_demand_guard_quiesce(ohc_native_authority *);
bool ohc_on_demand_guard_effect(ohc_native_authority *,ohc_recovery_journal *,ohc_native_effect);
#endif
