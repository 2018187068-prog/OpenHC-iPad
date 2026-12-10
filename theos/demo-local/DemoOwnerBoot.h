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
#endif
