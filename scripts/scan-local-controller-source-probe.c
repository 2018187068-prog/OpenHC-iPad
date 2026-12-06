#include "../theos/scan-owner/ScanLocalControllerIdentity.h"
#include <stdio.h>
#include <string.h>

int main(void) {
    uint8_t first[6]={0},second[6]={0};
    bool available=ohc_owner_read_local_bd_addr(first) &&
        ohc_owner_read_local_bd_addr(second) && !memcmp(first,second,sizeof(first));
    puts(available ? "LOCAL_CONTROLLER_SOURCE=STABLE_AVAILABLE" : "LOCAL_CONTROLLER_SOURCE=UNAVAILABLE");
    return available ? 0 : 1;
}
