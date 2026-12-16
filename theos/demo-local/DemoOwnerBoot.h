#ifndef OHC_DEMO_OWNER_BOOT_H
#define OHC_DEMO_OWNER_BOOT_H
#include "DemoLocal.h"
#include "DemoNetworkInput.h"
#include "../scan-owner/ScanHotspotRadio.h"

typedef struct {
    ohc_video_binding video;
    /* First Owner discovery slot; zero unless Guard durably authorized ON
     * and its Observer confirmed successful ON and discovery before exit. */
    int64_t hotspot_next_discovery;
    demo_network_input network;
} demo_owner_input;
/* Do not put the alignment padding after the snapshot on the stream. */
#define DEMO_OWNER_INPUT_WIRE_SIZE (offsetof(demo_owner_input, network)+sizeof(demo_network_input))
/* A private FD 3 input from the same validated Guard; no extra argv or App
 * command. Only independent tests holding durable hotspot custody send it. */
#define DEMO_OWNER_TEST_RADIO (-1)
typedef struct {
    uint32_t stage, sample;
    int32_t rc, query_errno;
    uint32_t length;
} demo_owner_test_radio;
_Static_assert(sizeof(demo_owner_test_radio)==20,"test radio reply layout");

typedef struct {
    int32_t error;
    int32_t detail;
    ohc_video_binding video;
} demo_owner_boot;

/* Valid only after the original Owner reaches its authenticated FE36 factory.
 * Wire: one arm tag followed by the original generation; one int32 ACK.
 * Zero adopts the Guard-prepared hotspot; -1 borrows an existing ON/up hotspot
 * without recovery custody; positive values are errors. */
#define DEMO_OWNER_HOTSPOT_ARM_BYTE 'H'
#define DEMO_OWNER_HOTSPOT_BORROWED_ACK (-1)
int demo_owner_hotspot_arm(int fd,uint64_t generation,int64_t deadline,bool *borrowed);

/* Bounded completion report over the existing private Owner/Guard socket. */
#define DEMO_OWNER_RESULT_BYTE 'R'
#define DEMO_OWNER_RESULT_PREFIX_SIZE 7
/* The existing prefix is unchanged. A fixed completion trailer holds the
 * sample ordinal (zero if absent), then rc, errno and length as BE32.
 * Bit 7 distinguishes a channel query from the original mode samples 1/2. */
#define DEMO_OWNER_RADIO_CHANNEL_FLAG 0x80u
#define DEMO_OWNER_RESULT_RADIO_SIZE 13
#define DEMO_OWNER_RESULT_WIRE_SIZE (DEMO_OWNER_RESULT_PREFIX_SIZE+DEMO_OWNER_RESULT_RADIO_SIZE)
static inline void demo_owner_result_put32(uint8_t *out,uint32_t bits) {
    out[0]=(uint8_t)(bits>>24);out[1]=(uint8_t)(bits>>16);
    out[2]=(uint8_t)(bits>>8);out[3]=(uint8_t)bits;
}
static inline uint32_t demo_owner_result_get32(const uint8_t *in) {
    return ((uint32_t)in[0]<<24)|((uint32_t)in[1]<<16)|((uint32_t)in[2]<<8)|in[3];
}
/* On the self-start path only, the two result flag bytes keep their old
 * booleans in bit 0 and carry a diagnostic snapshot in bits 1..7. */
enum { DEMO_DISCOVERY_WAITING=1, DEMO_DISCOVERY_AUTH_POLL=2 };
enum {
    DEMO_DISCOVERY_DUE=1, DEMO_DISCOVERY_UNAVAILABLE, DEMO_DISCOVERY_AVAILABLE,
    DEMO_DISCOVERY_ENTERED, DEMO_DISCOVERY_RETURNED_FALSE, DEMO_DISCOVERY_RETURNED_TRUE
};
#define DEMO_DISCOVERY_PROGRESS_BITS 3
static inline uint8_t demo_discovery_progress(unsigned source,unsigned progress) {
    return (uint8_t)((source<<DEMO_DISCOVERY_PROGRESS_BITS)|progress);
}
enum { DEMO_DISCOVERY_BRIDGE_UNSAMPLED=0, DEMO_DISCOVERY_BRIDGE_READY=1,
       DEMO_DISCOVERY_BRIDGE_STAGE_OFFSET=2 };
#endif
