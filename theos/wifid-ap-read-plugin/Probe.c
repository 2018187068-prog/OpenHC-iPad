#define _DARWIN_C_SOURCE 1
#include "Probe.h"
#include "../scan-owner/ScanHotspotRadioABI.h"
#include <errno.h>
#include <string.h>

#ifdef OHC_AP_FIXTURE
int fixture_open(void);
int fixture_close(int);
unsigned fixture_index(void);
int fixture_get(int, int, void *, uint32_t *);
#define radio_open fixture_open
#define radio_close fixture_close
#define radio_index fixture_index
#define radio_get fixture_get
#else
#include <fcntl.h>
#include <net/if.h>
#include <sys/ioctl.h>
#include <sys/socket.h>
#include <unistd.h>

static const char interface[] = "ap1";
struct radio_ioctl {
    char name[IFNAMSIZ];
    int type, value;
    uint32_t length;
    void *data;
};
_Static_assert(sizeof(struct radio_ioctl) == 40, "expected arm64 request layout");
static int radio_open(void) {
    int fd = socket(AF_INET, SOCK_DGRAM, 0);
    if (fd >= 0 && fcntl(fd, F_SETFD, FD_CLOEXEC) < 0) {
        int saved = errno;
        close(fd);
        errno = saved;
        return -1;
    }
    return fd;
}
static int radio_close(int fd) { return close(fd); }
static unsigned radio_index(void) { return if_nametoindex(interface); }
static int radio_get(int fd, int kind, void *value, uint32_t *length) {
    struct radio_ioctl request = {.type = kind, .length = *length, .data = value};
    memcpy(request.name, interface, sizeof(interface));
    const int rc = ioctl(fd, _IOWR('i', 201, struct radio_ioctl), &request);
    *length = request.length;
    return rc;
}
#endif

static ap_field query(int fd, int kind, void *value, uint32_t size) {
    uint32_t length = size;
    const int rc = radio_get(fd, kind, value, &length);
    const int error = rc == -1 ? errno : 0;
    if (rc) return (ap_field){AP_IOCTL_ERROR, rc, error};
    return (ap_field){length == size ? AP_VALID : AP_BAD_LENGTH, 0, 0};
}

/* These bytes stay inside the probe, never in the IPC frame. */
typedef struct { ohc_ap_bssid bssid; ohc_ap_channel channel; } raw_sample;
static void sample(int fd, ap_sample *s, raw_sample *raw) {
    ohc_ap_mode mode = {0};
    s->mode = query(fd, OHC_AP_GET_MODE, &mode, sizeof(mode));
    if (s->mode.result == AP_VALID) {
        if (mode.version != 1) s->mode.result = AP_BAD_VERSION;
        else if (mode.mode != OHC_AP_HOST_MODE) s->mode.result = AP_BAD_VALUE;
    }
    /* Independent diagnostics, not an authorization or fallback path. */
    ohc_ap_bssid *b = &raw->bssid;
    s->bssid = query(fd, OHC_AP_GET_BSSID, b, sizeof(*b));
    if (s->bssid.result == AP_VALID) {
        if (b->version != 1) s->bssid.result = AP_BAD_VERSION;
        else if ((b->address[0] & 1) || !memcmp(b->address, (uint8_t[6]){0}, 6))
            s->bssid.result = AP_BAD_VALUE;
    }
    ohc_ap_channel *c = &raw->channel;
    s->channel = query(fd, OHC_AP_GET_CHANNEL, c, sizeof(*c));
    if (s->channel.result == AP_VALID) {
        uint32_t band = c->flags & (OHC_AP_BAND_2 | OHC_AP_BAND_5);
        if (c->version != 1 || c->channel_version != 1) s->channel.result = AP_BAD_VERSION;
        else if (!((band == OHC_AP_BAND_2 && c->number >= 1 && c->number <= 14) ||
                   (band == OHC_AP_BAND_5 && c->number >= 32 && c->number <= 177)))
            s->channel.result = AP_BAD_VALUE;
    }
}

void ap_probe(ap_report *out) {
    *out = (ap_report){.version = AP_V1};
    int fd = radio_open();
    if (fd < 0) { out->error = errno; out->status = AP_OPEN_ERROR; return; }
    raw_sample raw[AP_SAMPLES] = {0};
    errno = 0;
    unsigned index = radio_index();
    if (!index) { out->error = errno; out->status = AP_NO_INTERFACE; }
    for (int i = 0; index && i < AP_SAMPLES; ++i) {
        sample(fd, &out->samples[i], &raw[i]);
        errno = 0;
        unsigned after = radio_index();
        if (after != index) {
            out->error = after ? 0 : errno;
            out->status = AP_CHANGED;
            break;
        }
    }
    if (radio_close(fd)) { out->error = errno; out->status = AP_CLOSE_ERROR; }
    if (out->status != AP_COMPLETE) return;
    const ap_sample *a = &out->samples[0], *b = &out->samples[1];
    out->host_mode = a->mode.result == AP_VALID && b->mode.result == AP_VALID;
    out->bssid_present = a->bssid.result == AP_VALID && b->bssid.result == AP_VALID &&
        !memcmp(raw[0].bssid.address, raw[1].bssid.address, 6);
    out->channel_present = a->channel.result == AP_VALID && b->channel.result == AP_VALID &&
        raw[0].channel.number == raw[1].channel.number &&
        raw[0].channel.flags == raw[1].channel.flags;
    if (out->host_mode && out->channel_present) out->channel = raw[0].channel.number;
}
