#pragma once
#include <stdint.h>

/* Local, same-architecture v1 frame. No addresses, strings, or ioctl buffers. */
enum { AP_V1 = 1, AP_SAMPLES = 2 };
enum { AP_COMPLETE, AP_OPEN_ERROR, AP_NO_INTERFACE, AP_CHANGED, AP_CLOSE_ERROR };
enum { AP_SKIPPED, AP_VALID, AP_IOCTL_ERROR, AP_BAD_LENGTH, AP_BAD_VERSION, AP_BAD_VALUE };
typedef struct { int32_t result, rc, error; } ap_field;
typedef struct { ap_field mode, bssid, channel; } ap_sample;
typedef struct {
    uint32_t version, status;
    int32_t error;
    ap_sample samples[AP_SAMPLES];
    uint32_t host_mode, bssid_present, channel_present, channel;
} ap_report;
_Static_assert(sizeof(ap_report) == 100, "unexpected v1 frame layout");
void ap_probe(ap_report *out);
