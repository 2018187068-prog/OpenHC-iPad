#include "../theos/scan-owner/ScanPrivateStackClientAdmission.h"
#include <assert.h>
#include <stdio.h>

static bool allow_only_seven(int fd,void *context){
    return context==(void *)0x51 && fd==7;
}
int main(void){
    assert(!ohc_private_stack_client_admission_allows(7));
    assert(!ohc_private_stack_client_admission_install(NULL,NULL));
    assert(ohc_private_stack_client_admission_install(allow_only_seven,(void *)0x51));
    assert(!ohc_private_stack_client_admission_install(allow_only_seven,(void *)0x51));
    assert(!ohc_private_stack_client_admission_allows(-1));
    assert(!ohc_private_stack_client_admission_allows(6));
    assert(ohc_private_stack_client_admission_allows(7));
    puts("SCAN_PRIVATE_STACK_CLIENT_ADMISSION_OK;DEFAULT_DENY");
}
