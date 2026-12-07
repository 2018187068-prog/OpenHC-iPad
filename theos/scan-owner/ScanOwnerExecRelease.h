#ifndef OHC_SCAN_OWNER_EXEC_RELEASE_H
#define OHC_SCAN_OWNER_EXEC_RELEASE_H
#include "ScanPrivateStackOwnerChannel.h"

/* The on-demand target link implements these from the original authenticated
 * Start. No socket metadata, exec argument or gate byte supplies these pins. */
typedef struct {
    ohc_start_role_pin pin;
    ohc_private_stack_owner_channel *channel; /* borrowed */
    bool (*live)(void *);
    void *context;
} ohc_owner_release_source;
bool ohc_native_authority_owner_release_source(ohc_native_authority *,const ohc_recovery_journal *,
    ohc_owner_release_source *);
bool ohc_native_authority_owner_release_guard(ohc_native_authority *,const ohc_native_binding *,
    ohc_private_stack_peer_identity *);

/* Guard callback after actual exec and before the durable RUNNING checkpoint.
 * Owner entry consumes its matching gate before assembling or sending ARM. */
bool ohc_owner_exec_release_guard(ohc_native_authority *,const ohc_recovery_journal *,pid_t,int,int64_t,bool *definitely_unsent,void *);
bool ohc_owner_exec_wait_release(ohc_native_authority *,const ohc_native_binding *,int owned_fd);
#endif
