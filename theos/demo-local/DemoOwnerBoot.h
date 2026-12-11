#ifndef OHC_DEMO_OWNER_BOOT_H
#define OHC_DEMO_OWNER_BOOT_H
#include "DemoLocal.h"
#include "DemoNetworkInput.h"

typedef struct {
    ohc_video_binding video;
    demo_network_input network;
} demo_owner_input;
/* Do not put the alignment padding after the snapshot on the stream. */
#define DEMO_OWNER_INPUT_WIRE_SIZE (offsetof(demo_owner_input, network)+sizeof(demo_network_input))
typedef struct {
    int32_t error;
    int32_t detail;
    ohc_video_binding video;
} demo_owner_boot;

/* Valid only after the original Owner reaches its authenticated FE36 factory.
 * Wire: one arm tag followed by the original generation; one int32 errno ACK.
 * Zero assigns durable Guard recovery; the Owner still checks the original
 * deadline, Guard channel and current OFF/down baseline before requesting ON. */
#define DEMO_OWNER_HOTSPOT_ARM_BYTE 'H'
int demo_owner_hotspot_arm(int fd,uint64_t generation,int64_t deadline);

/* Bounded completion report over the existing private Owner/Guard socket. */
#define DEMO_OWNER_RESULT_BYTE 'R'
#define DEMO_OWNER_RESULT_WIRE_SIZE 7
#endif
