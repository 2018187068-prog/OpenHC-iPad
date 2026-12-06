#include "ScanPrivateStackClientAdmission.h"
static ohc_private_stack_client_validator validator;
static void *validator_context;
static ohc_private_stack_request_validator request_validator;
bool ohc_private_stack_client_admission_install(ohc_private_stack_client_validator next,void *context){
    if(validator || !next)return false;
    validator=next;validator_context=context;return true;
}
bool ohc_private_stack_client_admission_allows(int fd){
    return fd>=0 && validator && validator(fd,validator_context);
}
bool ohc_private_stack_client_admission_install_guarded(ohc_private_stack_client_validator next,
    ohc_private_stack_request_validator requests,void *context) {
    if(validator || !next || !requests)return false;
    validator=next;request_validator=requests;validator_context=context;return true;
}
bool ohc_private_stack_client_request_allows(int fd,uint16_t packet_type,
    uint16_t channel,const uint8_t *payload,uint16_t length) {
    return payload && request_validator && ohc_private_stack_client_admission_allows(fd) &&
        request_validator(fd,packet_type,channel,payload,length,validator_context);
}
