#include "../theos/scan-owner/ScanPrivateStackClientAdmission.h"
#include <assert.h>
#include <stdio.h>
#include <string.h>

static bool allow_only_seven(int fd,void *context){
    return context==(void *)0x51 && fd==7;
}
static bool live=true;
static unsigned requests;
static bool accept_live(int fd,void *context) {return live && allow_only_seven(fd,context);}
static bool state_only(int fd,uint16_t type,uint16_t channel,const uint8_t *data,uint16_t size,void *context) {
    requests++;
    return accept_live(fd,context) && type==1 && !channel && size==3 &&
        !memcmp(data,(const uint8_t[]){1,0xf4,0},3);
}
#ifdef OHC_START_BTDAEMON_POLICY
static ohc_private_stack_client_role role(int fd,void *context) {
    if(accept_live(fd,context))return OHC_PRIVATE_STACK_OWNER;
    if(fd==8)return OHC_PRIVATE_STACK_OBSERVER;
    return OHC_PRIVATE_STACK_DENIED;
}
static bool owner_session(int fd,uint16_t type,uint16_t channel,const uint8_t *data,uint16_t size,void *context) {
    (void)type;(void)channel;(void)data;(void)size;
    return accept_live(fd,context);
}
static void scan_policy(void) {
    uint8_t sdp[]={0x30,0xf4,35,0x35,33,0x09,0,1,0x35,3,0x19,0xfe,0x35,
        0x09,0,4,0x35,12,0x35,3,0x19,1,0,0x35,5,0x19,0,3,0x08,16,
        0x09,0,5,0x35,3,0x19,0x10,2};
    const uint8_t auth_sdp[]={0x30,0xf4,49,0x35,47,0x09,0,1,0x35,17,0x1c,
        0xd3,0xc6,0x17,0x9b,0xb7,0x25,0x4f,0xb4,0x8b,0xc2,1,2,3,4,5,6,
        0x09,0,4,0x35,12,0x35,3,0x19,1,0,0x35,5,0x19,0,3,0x08,17,
        0x09,0,5,0x35,3,0x19,0x10,2};
    const uint8_t address[]={9,0x10,0},state[]={1,0xf4,0},registration[]={0x42,0xf4,3,16,0,2};
    const uint8_t accept[]={0x44,0xf4,2,1,0},close[]={0x41,0xf4,3,1,0,0};
    const uint8_t unregister_sdp[]={0x31,0xf4,4,0,0,1,0},unregister_rfcomm[]={0x43,0xf4,2,16,0};
    assert(ohc_private_stack_client_admission_install_roles(role,owner_session,(void *)0x51));
    assert(ohc_private_stack_client_request_allows(7,1,0,address,sizeof(address)));
    assert(ohc_private_stack_client_request_allows(7,1,0,state,sizeof(state)));
    assert(ohc_private_stack_client_request_allows(7,1,0,registration,sizeof(registration)));
    assert(ohc_private_stack_client_request_allows(7,1,0,sdp,sizeof(sdp)));
    assert(ohc_private_stack_client_request_allows(7,1,0,auth_sdp,sizeof(auth_sdp)));
    assert(ohc_private_stack_client_request_allows(7,1,0,accept,sizeof(accept)));
    assert(ohc_private_stack_client_request_allows(7,7,1,state,sizeof(state)));
    assert(ohc_private_stack_client_request_allows(7,1,0,close,sizeof(close)));
    assert(ohc_private_stack_client_request_allows(7,1,0,unregister_sdp,sizeof(unregister_sdp)));
    assert(ohc_private_stack_client_request_allows(7,1,0,unregister_rfcomm,sizeof(unregister_rfcomm)));
    assert(ohc_private_stack_client_request_allows(8,1,0,state,sizeof(state)));
    assert(!ohc_private_stack_client_request_allows(7,1,0,address,sizeof(address)-1));
    assert(!ohc_private_stack_client_request_allows(7,1,0,(uint8_t[]){2,0xf4,1,1},4));
    assert(!ohc_private_stack_client_request_allows(7,1,0,(uint8_t[]){3,0x0c,0},3));
    assert(!ohc_private_stack_client_request_allows(7,1,0,(uint8_t[]){0x40,0xf4,7,0,0,0,0,0,0,1},10));
    assert(!ohc_private_stack_client_request_allows(7,1,0,(uint8_t[]){0x42,0xf4,3,15,0,2},6));
    sdp[29]=24;
    assert(!ohc_private_stack_client_request_allows(7,1,0,sdp,sizeof(sdp)));
    sdp[29]=16;sdp[26]=4;
    assert(!ohc_private_stack_client_request_allows(7,1,0,sdp,sizeof(sdp)));
    assert(!ohc_private_stack_client_request_allows(7,7,1,(uint8_t[513]){0},513));
    assert(!ohc_private_stack_client_request_allows(8,1,0,address,sizeof(address)));
    assert(!ohc_private_stack_client_request_allows(8,1,0,registration,sizeof(registration)));
    assert(!ohc_private_stack_client_request_allows(9,1,0,state,sizeof(state)));
    live=false;
    assert(!ohc_private_stack_client_request_allows(7,1,0,state,sizeof(state)));
    puts("SCAN_PRIVATE_STACK_P1_REQUESTS_OK;FE35_REGISTER_AND_CLEANUP;ROLE_AND_SHAPE_DENIALS");
}
#endif
int main(int argc,char **argv){
#ifdef OHC_START_BTDAEMON_POLICY
    if(argc==2 && !strcmp(argv[1],"p1-scan")) {scan_policy();return 0;}
#else
    (void)argv;
#endif
    const uint8_t state[]={1,0xf4,0},power[]={2,0xf4,1,1};
    assert(!ohc_private_stack_client_request_allows(7,1,0,state,sizeof(state)));
    if(argc==1) {
        assert(!ohc_private_stack_client_admission_install_guarded(NULL,state_only,NULL));
        assert(!ohc_private_stack_client_admission_install_guarded(accept_live,NULL,NULL));
        assert(ohc_private_stack_client_admission_install_guarded(accept_live,state_only,(void *)0x51));
        assert(!ohc_private_stack_client_admission_install_guarded(accept_live,state_only,(void *)0x51));
        assert(!ohc_private_stack_client_admission_install(accept_live,(void *)0x51));
        assert(ohc_private_stack_client_request_allows(7,1,0,state,sizeof(state)));
        assert(!ohc_private_stack_client_request_allows(7,1,0,power,sizeof(power)));
        assert(!ohc_private_stack_client_request_allows(7,2,0,state,sizeof(state)));
        assert(!ohc_private_stack_client_request_allows(7,1,1,state,sizeof(state)));
        assert(!ohc_private_stack_client_request_allows(7,1,0,state,2));
        assert(!ohc_private_stack_client_request_allows(7,1,0,NULL,3));
        unsigned before=requests;
        live=false;
        assert(!ohc_private_stack_client_request_allows(7,1,0,state,sizeof(state)) && requests==before);
        puts("SCAN_PRIVATE_STACK_REQUEST_ADMISSION_OK;OBSERVER_STATE_ONLY;LIVE_REVALIDATION;DEFAULT_DENY");
        return 0;
    }
    assert(argc==2);
    assert(!ohc_private_stack_client_admission_allows(7));
    assert(!ohc_private_stack_client_admission_install(NULL,NULL));
    assert(ohc_private_stack_client_admission_install(allow_only_seven,(void *)0x51));
    assert(!ohc_private_stack_client_admission_install(allow_only_seven,(void *)0x51));
    assert(!ohc_private_stack_client_admission_allows(-1));
    assert(!ohc_private_stack_client_admission_allows(6));
    assert(ohc_private_stack_client_admission_allows(7));
    assert(!ohc_private_stack_client_request_allows(7,1,0,state,sizeof(state)));
    puts("SCAN_PRIVATE_STACK_CLIENT_ADMISSION_OK;DEFAULT_DENY");
}
