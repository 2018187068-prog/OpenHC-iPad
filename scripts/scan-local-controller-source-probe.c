#include "../theos/scan-owner/ScanLocalControllerIdentity.h"
#include <CommonCrypto/CommonDigest.h>
#include <stdio.h>
#include <string.h>

int main(int argc,char **argv) {
    bool digest_mode=argc==2 && !strcmp(argv[1],"--binding-sha256");
    if (argc!=1 && !digest_mode) return 64;
    uint8_t first[6]={0},second[6]={0};
    bool available=ohc_owner_read_local_bd_addr(first) &&
        ohc_owner_read_local_bd_addr(second) && !memcmp(first,second,sizeof(first));
    if (digest_mode && available) {
        uint8_t digest[CC_SHA256_DIGEST_LENGTH];
        if (!CC_SHA256(first,sizeof(first),digest)) return 1;
        for (size_t i=0;i<sizeof(digest);i++) printf("%02x",(unsigned)digest[i]);
        putchar('\n');
        return 0;
    }
    if (digest_mode) {
        fputs("LOCAL_CONTROLLER_SOURCE=UNAVAILABLE\n",stderr);
        return 1;
    }
    puts(available ? "LOCAL_CONTROLLER_SOURCE=STABLE_AVAILABLE" : "LOCAL_CONTROLLER_SOURCE=UNAVAILABLE");
    return available ? 0 : 1;
}
