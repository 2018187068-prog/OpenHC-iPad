#include "ScanLocalControllerIdentity.h"
#include <string.h>

int main(void) {
    uint8_t address[6] = {1, 2, 3, 4, 5, 6};
    const uint8_t empty[6] = {0};
    return ohc_owner_read_local_bd_addr(address) || memcmp(address, empty, sizeof(address)) != 0;
}
