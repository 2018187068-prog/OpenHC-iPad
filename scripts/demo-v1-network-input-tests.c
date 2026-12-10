#include "DemoNetworkInput.h"
#include <assert.h>
#include <stdio.h>

int main(void) {
    demo_network_input input={0};
    assert(demo_network_valid(&input) && input.state==DEMO_NETWORK_UNSET);
    input.state=DEMO_NETWORK_UNAVAILABLE;
    assert(demo_network_valid(&input));
    const char name[]=" Fixture \xe7\xbd\x91 ";
    const char secret[]=" synthetic+only-123 ";
    demo_network_pack(&input,name,sizeof(name)-1,secret,sizeof(secret)-1);
    assert(demo_network_valid(&input) && input.state==DEMO_NETWORK_CONFIGURED);
    assert(input.name_len==sizeof(name)-1 && !memcmp(input.name,name,input.name_len));
    assert(input.passphrase_len==sizeof(secret)-1 && !memcmp(input.passphrase,secret,input.passphrase_len));
    input.name[input.name_len]=1;
    assert(!demo_network_valid(&input));
    demo_network_pack(&input,name,sizeof(name)-1,"A\0B",3);
    assert(demo_network_valid(&input) && input.state==DEMO_NETWORK_INVALID);
    demo_network_pack(&input,name,0,secret,sizeof(secret)-1);
    assert(demo_network_valid(&input) && input.state==DEMO_NETWORK_INVALID);
    char max_name[32], max_passphrase[64];
    memset(max_name,'N',sizeof(max_name));memset(max_passphrase,'P',sizeof(max_passphrase));
    demo_network_pack(&input,max_name,sizeof(max_name),max_passphrase,sizeof(max_passphrase));
    assert(demo_network_valid(&input) && input.state==DEMO_NETWORK_CONFIGURED);
    input.passphrase_len=65;
    assert(!demo_network_valid(&input));
    demo_network_wipe(&input);
    demo_network_input cleared={0};
    assert(!memcmp(&input,&cleared,sizeof(input)));
    puts("Demo hotspot input: fictional values, absence, malformed input, limits and wipe passed");
}
