#include "DemoHotspotNetwork.h"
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
    assert(demo_hotspot_credentials_valid(&input));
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
    assert(!demo_hotspot_credentials_valid(&input));
    memset(max_passphrase,'a',sizeof(max_passphrase));
    demo_network_pack(&input,max_name,sizeof(max_name),max_passphrase,sizeof(max_passphrase));
    assert(demo_hotspot_credentials_valid(&input));
    input.passphrase_len=65;
    assert(!demo_network_valid(&input));
    const char *invalid_names[]={"a##b","a\nb","\"fixture\""};
    for(unsigned i=0;i<sizeof(invalid_names)/sizeof(*invalid_names);i++) {
        demo_network_pack(&input,invalid_names[i],strlen(invalid_names[i]),secret,sizeof(secret)-1);
        assert(demo_network_valid(&input) && !demo_hotspot_credentials_valid(&input));
    }
    demo_network_pack(&input,name,sizeof(name)-1,"abc##def",8);
    assert(!demo_hotspot_credentials_valid(&input));
    demo_network_pack(&input,name,sizeof(name)-1,"short",5);
    assert(!demo_hotspot_credentials_valid(&input));
    demo_network_wipe(&input);
    demo_network_input cleared={0};
    assert(!memcmp(&input,&cleared,sizeof(input)));
    /* 172.20.10.1/28 offers .2; .2 cannot offer itself. */
    assert(demo_hotspot_phone_address(0xac140a01,0xfffffff0)==0xac140a02);
    assert(demo_hotspot_phone_address(0xac140a02,0xfffffff0)==0xac140a03);
    assert(demo_hotspot_phone_address(0xac140a11,0xfffffff0)==0xac140a12);
    /* .113/28 can offer .114 even though every preferred .2-.100 is outside. */
    assert(demo_hotspot_phone_address(0xac140a71,0xfffffff0)==0xac140a72);
    assert(demo_hotspot_phone_address(0xac140a72,0xfffffff0)==0xac140a71);
    assert(demo_hotspot_phone_address(0xac140afe,0xfffffffc)==0xac140afd);
    assert(demo_hotspot_phone_address(0xac140a61,0xfffffff0)==0xac140a62);
    assert(!demo_hotspot_phone_address(0xac140a0f,0xfffffff0));
    assert(!demo_hotspot_phone_address(0xac140af0,0xfffffff0));
    assert(!demo_hotspot_phone_address(0xac140aff,0xfffffff0));
    assert(!demo_hotspot_phone_address(0xac140a01,0xfffffffa));
    assert(!demo_hotspot_phone_address(0xac140a01,0xfffffffe));
    puts("Demo hotspot input: private snapshot, Nearby grammar, wipe and offered subnet address passed");
}
