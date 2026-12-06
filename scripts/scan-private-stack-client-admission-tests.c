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
int main(int argc,char **argv){
    (void)argv;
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
