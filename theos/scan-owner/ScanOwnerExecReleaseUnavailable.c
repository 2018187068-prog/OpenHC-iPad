#include "ScanOwnerExecRelease.h"

/* The partial on-demand link cannot select release pins or claim a private
 * daemon receipt. Never substitute a probe or the bare rendezvous for custody. */
#ifndef OHC_GUARD_PRIVATE_STACK_EXEC
bool ohc_native_authority_owner_release_source(ohc_native_authority *a,const ohc_recovery_journal *j,
    ohc_owner_release_source *out) {
    (void)a;(void)j;if(out)*out=(ohc_owner_release_source){0};return false;
}
#endif
bool ohc_native_authority_owner_release_guard(ohc_native_authority *a,const ohc_native_binding *b,
    ohc_private_stack_peer_identity *out) {
    (void)a;(void)b;if(out)*out=(ohc_private_stack_peer_identity){0};return false;
}
