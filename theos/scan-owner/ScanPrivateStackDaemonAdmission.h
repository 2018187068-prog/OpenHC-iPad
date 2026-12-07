#ifndef OHC_PRIVATE_STACK_DAEMON_ADMISSION_H
#define OHC_PRIVATE_STACK_DAEMON_ADMISSION_H
#include "ScanPrivateStackOwnerChannel.h"
/* Serial daemon run-loop storage. Guard owns the borrowed cancellation stream.
 * The sealed provider supplies independently retained original issuer pins and
 * source. This mechanism never obtains authority from argv or the endpoint. */
typedef struct {
    ohc_private_stack_peer_roles roles;
    ohc_private_stack_owner_channel *owner_channel;
    int guard;
    bool attempted;
} ohc_private_stack_daemon_admission;
bool ohc_private_stack_daemon_admission_begin(ohc_private_stack_daemon_admission *,int guard,
    const ohc_private_stack_role_pins *,ohc_private_stack_role_source);
/* Adopts the already authenticated issuer channel for late owner delivery.
 * The caller keeps its storage alive; admission controls lifetime from success.
 * The separate sealed provider still owns original work/recovery authorization. */
bool ohc_private_stack_daemon_admission_begin_with_owner_channel(ohc_private_stack_daemon_admission *,int,
    const ohc_private_stack_role_pins *,ohc_private_stack_role_source,ohc_private_stack_owner_channel *);
void ohc_private_stack_daemon_admission_revoke(ohc_private_stack_daemon_admission *);
/* Serial run-loop tick. Failure permanently revokes this admission. */
bool ohc_private_stack_daemon_admission_refresh(ohc_private_stack_daemon_admission *);
/* Fixed entry before transport initialization; the session argument is an
 * independently checked canonical directory, never an authority source. */
bool ohc_private_stack_daemon_provision_session(ohc_private_stack_daemon_admission *,int guard,const char *session);
/* The unmodified vendor recipe still builds a refusing candidate. */
bool ohc_private_stack_daemon_provision(ohc_private_stack_daemon_admission *,int guard);
bool ohc_private_stack_daemon_listening(ohc_private_stack_daemon_admission *);
#endif
