#ifndef OHC_SCAN_RECOVERY_OBSERVER_CHANNEL_H
#define OHC_SCAN_RECOVERY_OBSERVER_CHANNEL_H
#include "ScanRecoveryObserverAdapter.h"

/* Internal POSIX transport. Both peers must be provisioned by a trusted
 * launcher with an exclusive, already-connected AF_UNIX endpoint and original
 * pins BEFORE either peer reads IPC. Adopting a socket is not authentication.
 * No production provisioning or live radio collector is supplied here. */
typedef struct {
    int fd;
    ohc_native_binding binding;
    uint8_t guard[16];
    uint64_t last_query;
    bool (*verify_peer)(int,void *);
    void *peer_context;
    bool active, on_demand;
} ohc_observer_channel;

/* Zero-initialize once. Transferred fd is consumed on success or failure.
 * Serialize all calls on a single executor per endpoint. */
bool ohc_observer_channel_adopt(ohc_observer_channel *,int,
    const ohc_native_binding *,const uint8_t guard[16]);
/* The on-demand endpoint is locally provisioned for OHCO04 with endpoint/session identity and separate Apple job registrations. Never negotiate from wire; OHCO01 remains unchanged. */
bool ohc_observer_channel_adopt_on_demand(ohc_observer_channel *,int,
    const ohc_native_binding *,const uint8_t guard[16]);
/* Device link for either end. The verifier and its context are local, never
 * IPC inputs. Context must retain the original peer identity until close. */
bool ohc_observer_channel_adopt_verified_on_demand(ohc_observer_channel *,int,
    const ohc_native_binding *,const uint8_t guard[16],bool (*verify_peer)(int,void *),void *);
void ohc_observer_channel_close(ohc_observer_channel *);
/* Channel outlives the observer. Close it once on teardown. */
bool ohc_observer_channel_source(ohc_observer_channel *,ohc_recovery_source *);
/* Collector half. The collector supplies its own live sample and cleanup
 * timestamp; it must meet the absolute budget and never copy facts from IPC.
 * idle_limit is an absolute upper bound on this serve call. */
bool ohc_observer_channel_serve(ohc_observer_channel *,int64_t idle_limit,
    bool (*collect)(void *,uint64_t,ohc_observer_phase,int64_t,ohc_observer_reply *),void *);
#endif
