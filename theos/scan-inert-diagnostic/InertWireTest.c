#include "InertWire.h"
#include "InertStorage.h"
#include <assert.h>
#include <stdio.h>
int main(void) {
    const char *app="/var/mobile/Containers/Data/Application/01234567-0123-abCD-4567-0123456789AB";
    assert(id_data_home(app));
    assert(!id_data_home(NULL));
    assert(!id_data_home("/var/mobile"));
    assert(!id_data_home("/var/mobile/Containers/Shared/AppGroup/01234567-0123-abCD-4567-0123456789AB"));
    assert(!id_data_home("/var/mobile/Containers/Data/Application/01234567-0123-abCD-4567-0123456789AB/.."));
    assert(!id_data_home("/var/mobile/Containers/Data/Application/01234567-0123-abCD-4567-0123456789AG"));
    assert(id_data_library(app,"/private/var/mobile/Containers/Data/Application/01234567-0123-abCD-4567-0123456789AB/Library"));
    assert(!id_data_library(app,"/var/mobile/Containers/Data/Application/01234567-0123-abCD-4567-0123456789AC/Library"));
    assert(!id_data_library(app,"/var/mobile/Library"));
    assert(!id_data_library(app,"/var/mobile/Containers/Data/Application/01234567-0123-abCD-4567-0123456789AB/Library/.."));
    puts("INERT_APP_CONTAINER_PATH_CHECKS_OK");
    uint8_t n[ID_NONCE]={1,2};uint8_t pin[ID_FRAME],msg[ID_FRAME];
    id_frame(pin,ID_PIN,n,17,900);id_frame(msg,ID_CONFIG,n,17,900);
    assert(id_pin(pin,100));assert(id_config(pin,msg));
    for(unsigned i=0;i<ID_FRAME;i++) {
        msg[i]^=0x10;assert(!id_config(pin,msg));msg[i]^=0x10;
    }
    uint8_t reply[ID_FRAME];memcpy(reply,msg,sizeof(reply));
    assert(!id_match(msg,reply,ID_RECEIPT));reply[4]=ID_RECEIPT;
    assert(id_match(msg,reply,ID_RECEIPT));reply[ID_META+2]^=1;
    assert(!id_match(msg,reply,ID_RECEIPT));
    assert(!id_pin(pin,900));assert(!id_pin(pin,-1));
    id_frame(pin,ID_PIN,n,17,3101);assert(!id_pin(pin,100));
    id_frame(pin,ID_PIN,n,0,900);assert(!id_pin(pin,100));
    memset(n,0,sizeof(n));id_frame(pin,ID_PIN,n,17,900);assert(!id_pin(pin,100));
    int64_t last=100;
    assert(id_time(&last,101,900));assert(!id_time(&last,100,900));
    assert(!id_time(&last,900,900));assert(last==101);
    assert(id_time(&last,899,900));assert(!id_time(&last,-1,900));
    puts("INERT_WIRE_OK");return 0;
}
