#include "Probe.h"
#include "../scan-owner/ScanHotspotRadioABI.h"
#include <assert.h>
#include <errno.h>
#include <stdio.h>
#include <string.h>

static enum { GOOD, NO_AP, DENIED_MODE, DENIED_BSSID, BAD_SIZE, BAD_VERSION, ZERO_MAC,
              MULTICAST, NEW_MAC, NEW_CHANNEL, BOTH_BANDS, SUPPORTED_LIST_SIZE,
              MISSING_HOST, CHANGED_INTERFACE, CLOSE_ERROR, DENIED_CHANNEL } scenario;
static unsigned calls, indices;
static const uint8_t fake[6] = {0x02, 0xd3, 0xbe, 0xef, 0x9a, 0x7b};
int fixture_open(void) { return 7; }
int fixture_close(int fd) { assert(fd == 7); errno = EIO; return scenario == CLOSE_ERROR ? -1 : 0; }
unsigned fixture_index(void) {
    if (scenario == NO_AP) { errno = ENXIO; return 0; }
    return scenario == CHANGED_INTERFACE && ++indices == 2 ? 8 : 7;
}
int fixture_get(int fd, int kind, void *out, uint32_t *length) {
    static const int get[] = {15, 9, 4};
    assert(fd == 7 && calls < 6 && kind == get[calls % 3]);
    bool second = calls++ >= 3;
    errno = EBUSY; /* A successful ioctl does not define errno. */
    if (kind == OHC_AP_GET_MODE) {
        assert(*length == 8);
        if (scenario == DENIED_MODE) { errno = EACCES; return -1; }
        *(ohc_ap_mode *)out = (ohc_ap_mode){1, scenario == MISSING_HOST ? 1 : OHC_AP_HOST_MODE};
    } else if (kind == OHC_AP_GET_BSSID) {
        assert(*length == 12);
        if (scenario == DENIED_BSSID && second) { errno = EACCES; return -1; }
        ohc_ap_bssid *b = out;
        b->version = 1;
        if (scenario != ZERO_MAC) memcpy(b->address, fake, 6);
        if (scenario == MULTICAST) b->address[0] |= 1;
        if (scenario == NEW_MAC && second) ++b->address[5];
        if (scenario == BAD_SIZE) --*length;
    } else {
        assert(*length == 16);
        if (scenario == DENIED_CHANNEL) { errno = ENOTTY; return -1; }
        ohc_ap_channel *c = out;
        *c = (ohc_ap_channel){1, 1, 36, OHC_AP_BAND_5};
        if (scenario == BOTH_BANDS) c->flags |= OHC_AP_BAND_2;
        if (scenario == NEW_CHANNEL && second) c->number = 40;
        if (scenario == BAD_VERSION) c->channel_version = 2;
        if (scenario == SUPPORTED_LIST_SIZE) *length = 240;
    }
    return 0;
}

static ap_report run(int test) {
    scenario = test;
    calls = indices = 0;
    ap_report r;
    memset(&r, 0xff, sizeof(r));
    ap_probe(&r);
    assert(r.version == AP_V1 && calls == (test == NO_AP ? 0u : test == CHANGED_INTERFACE ? 3u : 6u));
    for (size_t i = 0; i <= sizeof(r) - sizeof(fake); ++i)
        assert(memcmp((const char *)&r + i, fake, sizeof(fake)));
    return r;
}

int main(void) {
    ap_report r = run(GOOD);
    assert(r.status == AP_COMPLETE && r.host_mode && r.bssid_present && r.channel_present && r.channel == 36);
    assert(!r.samples[0].mode.error && !r.samples[1].bssid.error && !r.samples[1].channel.error);
    r = run(NO_AP);
    assert(r.status == AP_NO_INTERFACE && r.error == ENXIO && !r.bssid_present && !r.channel);
    r = run(DENIED_MODE);
    assert(r.samples[0].mode.result == AP_IOCTL_ERROR && r.samples[0].mode.error == EACCES &&
           !r.host_mode && r.bssid_present && r.channel_present && !r.channel);
    r = run(DENIED_BSSID);
    assert(r.samples[1].bssid.rc == -1 && r.samples[1].bssid.error == EACCES && !r.bssid_present && r.channel == 36);
    for (int i = ZERO_MAC; i <= NEW_MAC; ++i) assert(!run(i).bssid_present);
    assert(run(BAD_SIZE).samples[0].bssid.result == AP_BAD_LENGTH);
    assert(run(BAD_VERSION).samples[0].channel.result == AP_BAD_VERSION);
    assert(run(SUPPORTED_LIST_SIZE).samples[0].channel.result == AP_BAD_LENGTH);
    assert(!run(NEW_CHANNEL).channel && !run(BOTH_BANDS).channel && !run(MISSING_HOST).channel);
    r = run(CHANGED_INTERFACE);
    assert(r.status == AP_CHANGED && !r.bssid_present && !r.channel && r.samples[1].mode.result == AP_SKIPPED);
    r = run(CLOSE_ERROR);
    assert(r.status == AP_CLOSE_ERROR && !r.bssid_present && !r.channel);
    r = run(DENIED_CHANNEL);
    assert(r.bssid_present && !r.channel && r.samples[0].channel.error == ENOTTY);
    puts("AP_READ_SYNTHETIC_OK cases=16; no device or IPC");
    return 0;
}
