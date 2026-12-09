#include "DemoDarwin.h"
#include "../scan-owner/ScanTargetRecoveryFacts.h"
#include <errno.h>
#include <stdio.h>
#include <unistd.h>

int main(int argc, char **argv) {
    (void)argv;
    if (argc != 1 || !demo_parent_is(OHC_DEMO_GUARD)) return 78;
    ohc_demo_bluetooth_sample sample;
    int result = ohc_target_demo_sample(&sample, demo_now() + 5000);
    if (demo_write(3, &result, sizeof(result), demo_now() + 1000) ||
        demo_write(3, &sample, sizeof(sample), demo_now() + 1000)) return 74;
    close(3);
    return result ? 1 : 0;
}
