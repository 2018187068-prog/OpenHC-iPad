#ifndef OPENHC_FE35_CONTROL_BRIDGE_H
#define OPENHC_FE35_CONTROL_BRIDGE_H

#include <stddef.h>
#include <stdint.h>
#include <stdbool.h>
#include <string.h>

#define FE35_BRIDGE_MAX_FRAME 65552
#define FE35_BRIDGE_MAX_EVENTS 32
#define FE35_BRIDGE_INPUT_MAX 327

/* Volatile stores prevent optimization from eliding key-buffer cleanup. */
static inline void fe35_bridge_input_wipe(void *bytes,size_t size) {
    volatile uint8_t *p=(volatile uint8_t *)bytes;
    while(size) {*p++=0;--size;}
}

/* guard_ready appends at most this suffix, including its terminating NUL. */
#define FE35_GUARD_MARKER_PATH_SIZE 512
#define FE35_GUARD_DEADLINE_SUFFIX "/deadline"
#define FE35_GUARD_RUN_DIRECTORY_MAX (FE35_GUARD_MARKER_PATH_SIZE - sizeof(FE35_GUARD_DEADLINE_SUFFIX))

typedef struct {
    char device_id[129];
    uint8_t root_key[64];
    uint8_t const_a[64];
    uint8_t const_b[64];
    size_t root_key_size;
    size_t const_a_size;
    size_t const_b_size;
} fe35_bridge_input;

/* Decode the existing bounded v1 bridge record without granting authority.
 * Legacy CLI accepts 1..64-byte key fields here; stricter cipher shape remains
 * enforced by fe35_bridge_input_shape_valid at the consumer gate. */
static inline bool fe35_bridge_input_decode(const uint8_t *record,size_t size,fe35_bridge_input *output) {
    size_t at=0;
    if(output)memset(output,0,sizeof(*output));
    if(!record || !output || size<2 || size>FE35_BRIDGE_INPUT_MAX || record[at++]!=1)return false;
    size_t id_size=record[at++];
    if(!id_size || id_size>sizeof(output->device_id)-1 || id_size>size-at)goto invalid;
    if(memchr(record+at,0,id_size))goto invalid;
    at+=id_size;
    size_t lengths[3],starts[3];
    for(size_t i=0;i<3;i++) {
        if(at>=size)goto invalid;
        size_t part_size=record[at++];
        if(!part_size || part_size>64 || part_size>size-at)goto invalid;
        starts[i]=at;lengths[i]=part_size;at+=part_size;
    }
    if(at!=size)goto invalid;
    memcpy(output->device_id,record+2,id_size);output->device_id[id_size]=0;
    memcpy(output->root_key,record+starts[0],lengths[0]);output->root_key_size=lengths[0];
    memcpy(output->const_a,record+starts[1],lengths[1]);output->const_a_size=lengths[1];
    memcpy(output->const_b,record+starts[2],lengths[2]);output->const_b_size=lengths[2];
    return true;
invalid:
    memset(output,0,sizeof(*output));
    return false;
}

/* Structural only: FE35 and Nearby TCP both construct NearbyFrameCipher,
 * which requires three equal lengths of at least five bytes. No key bytes
 * are inspected, and passing this check establishes no provenance. */
static inline bool fe35_bridge_input_shape_valid(const fe35_bridge_input *input) {
    return input && input->device_id[0] && memchr(input->device_id,0,sizeof(input->device_id)) &&
        input->root_key_size>=5 && input->root_key_size<=sizeof(input->root_key) &&
        input->const_a_size<=sizeof(input->const_a) && input->const_b_size<=sizeof(input->const_b) &&
        input->root_key_size==input->const_a_size && input->root_key_size==input->const_b_size;
}

typedef struct {
    char kind[48];
    int32_t channel;
    uint8_t uuid[16];
    size_t uuid_size;
    uint8_t frame[FE35_BRIDGE_MAX_FRAME];
    size_t frame_size;
} fe35_bridge_event;

typedef void *fe35_bridge_handle;
typedef void *fe35_bridge_batch;

fe35_bridge_handle fe35_bridge_create(const fe35_bridge_input *input);
fe35_bridge_batch fe35_bridge_start(fe35_bridge_handle bridge, int64_t now_ms);
fe35_bridge_batch fe35_bridge_feed(fe35_bridge_handle bridge, const uint8_t *data, size_t size);
fe35_bridge_batch fe35_bridge_listener_ready(fe35_bridge_handle bridge, int channel);
fe35_bridge_batch fe35_bridge_tick(fe35_bridge_handle bridge, int64_t now_ms);
size_t fe35_bridge_event_count(fe35_bridge_batch batch);
int fe35_bridge_copy_event(fe35_bridge_batch batch, size_t index, fe35_bridge_event *event);
void fe35_bridge_release_batch(fe35_bridge_batch batch);
void fe35_bridge_close(fe35_bridge_handle bridge);

/* A serialized, borrowed ScanReceiverSession binding. The owner starts the common
 * session first, supplies that generation, and keeps context alive until return.
 * notify delivers common events to the owner's in-memory sink; return 1 when a
 * CLOSE_CONTROL_TRANSPORT action occurs, -1 on bridge failure, otherwise 0.
 * A readable/hung-up stop_fd requests Stop; -1 disables external cancellation.
 * Never run this bounded blocking API on the UI thread. It consumes control_bridge. */
typedef struct {
    void *context;
    int64_t generation;
    int stop_fd;
    int (*notify)(void *context, int64_t generation, const char *kind,
                  int channel, int64_t now_ms);
} fe35_scan_transport;

/* ObjC binding: context is a borrowed OHCBScanReceiverSession. The sink receives
 * a borrowed NSArray<OHCBScanReceiverEvent *>; retain only for foreground delivery.
 * It must process CLEAR_PAIRING and generation changes and must never log QR/PIN. */
typedef void (*fe35_scan_event_sink)(void *sink_context, void *events);
typedef struct {
    void *session;
    void *sink_context;
    fe35_scan_event_sink sink;
} fe35_scan_binding;
int fe35_scan_notify(void *binding, int64_t generation, const char *kind,
                     int channel, int64_t now_ms);
/* Returned by value only after the synchronous worker returns. status retains
 * the original 0=protocol success/nonzero=failure convention independently of
 * cleanup. cleanup_confirmed means known resources were released using the
 * existing unregister processing barrier/CID-close acknowledgement, with no
 * unresolved registration; not a remote absence query, process-exit, power or
 * restoration proof. false includes rejected/not-attempted/uncertain cleanup.
 * CLEANED is only the final teardown callback, emitted even on cleanup failure
 * before this return; never infer cleanup_confirmed or lease authority from it.
 * A zero-initialized result is not a completed worker. No result exists if the
 * worker has not returned; an external owner must handle that independently. */
typedef struct {
    bool returned;
    bool cleanup_confirmed;
    int status;
} fe35_scan_completion;
fe35_scan_completion openhc_btstack_scan_inbound(
    const char *run_dir, fe35_bridge_handle control_bridge, fe35_scan_transport *scan);

/* Optional trusted, borrowed authentication binding, never populated from wire
 * input. step: 0=waiting, 1=verified candidate, -1=failed. SEND effects occur
 * outside bridge locks and must complete before step may return a candidate.
 * Bounded-auth commit runs after confirmed transport cleanup and a final owner poll.
 * Explicit WiFi continuation commits privately after auth listener cleanup while
 * retaining FE35, original owner/lease/deadline, and revocable continuing-session secret.
 * The Demo may retain the verified auth CID until confirmed closed by final cleanup;
 * other WiFi paths require auth-CID cleanup before commit. The commit independently
 * serializes owner/generation/deadline validation with
 * one-shot key delivery. An unconfigured binding must reject, never use defaults.
 * incarnation is assigned by this transport (not the daemon's reusable CID). */
enum fe36_io_event { FE36_IO_CONNECTED, FE36_IO_DATA, FE36_IO_TICK };
typedef int (*fe36_io_send)(void *, const uint8_t *, size_t);
typedef struct {
    void *context;
    int (*step)(void *, enum fe36_io_event, int64_t incarnation,
                const uint8_t *, size_t, int64_t now_ms, fe36_io_send, void *);
    int (*commit)(void *, int64_t incarnation, int64_t now_ms);
    void (*cancel)(void *);
} fe36_auth_transport;
fe35_scan_completion openhc_btstack_scan_auth_inbound(
    const char *run_dir, fe35_bridge_handle control_bridge,
    fe35_scan_transport *scan, fe36_auth_transport *auth);

/* Explicit opt-in continuation; no default network provider. Provider owns its listener through
 * cancel; C owns accepted TCP until final close. No detached session/key is returned. step returns
 * a retained common batch, including empty waiting batches. Peer IPv4 is in network byte order.
 * cancel must revoke secrets and release its resources; false delegates unknown cleanup. */
enum fe35_wifi_io { FE35_WIFI_BEGIN, FE35_WIFI_NETWORK, FE35_WIFI_LISTEN, FE35_WIFI_ACCEPT };
typedef struct {
    void *context;
    fe35_bridge_batch (*step)(void *, enum fe35_wifi_io, fe35_bridge_handle, int64_t now_ms,
                              int accepted_fd, int *listener_fd, uint32_t *peer_ipv4);
    bool (*cancel)(void *);
    /* Optional live mode. C retains the accepted socket and original scan/lease until
     * terminal/Stop/deadline. EOF is one callback with NULL bytes and SIZE_MAX size:
     * only TCP_CONTROL_DETACHED authorizes retaining DMSDP under the same lease.
     * NULL preserves the borrowed bounded boundary. */
    fe35_bridge_batch (*tcp_step)(void *, int fd, const uint8_t *, size_t, int64_t now_ms);
} fe35_wifi_transport;
fe35_scan_completion openhc_btstack_scan_wifi_inbound(
    const char *run_dir, fe35_bridge_handle control_bridge,
    fe35_scan_transport *scan, fe36_auth_transport *auth, fe35_wifi_transport *wifi);
/* Internal integration seam for the admitted private-daemon owner. Takes
 * ownership of an already authenticated, exclusive Unix stream. Caller must
 * validate original Guard/session/daemon identity and owner role before call;
 * pass the original absolute CLOCK_MONOTONIC deadline (milliseconds), never a
 * newly minted lease, and the original canonical local BD_ADDR. The worker
 * verifies this against its controller before publishing either service.
 * Invalid/expired inputs fail closed without a pathname
 * connection or legacy marker check. */
fe35_scan_completion openhc_btstack_scan_wifi_authenticated_fd(int daemon_fd,
    int64_t original_deadline_ms, const char *expected_local_address,
    fe35_bridge_handle control_bridge, fe35_scan_transport *scan,
    fe36_auth_transport *auth, fe35_wifi_transport *wifi);

#endif
