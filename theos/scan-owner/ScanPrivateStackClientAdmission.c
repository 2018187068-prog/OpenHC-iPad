#include "ScanPrivateStackClientAdmission.h"
static ohc_private_stack_client_validator validator;
static ohc_private_stack_role_validator role_validator;
static void *validator_context;
static ohc_private_stack_request_validator request_validator;
bool ohc_private_stack_client_admission_install(ohc_private_stack_client_validator next,void *context){
    if(validator || role_validator || !next)return false;
    validator=next;validator_context=context;return true;
}
bool ohc_private_stack_client_admission_allows(int fd){
    return fd>=0 && ohc_private_stack_client_role_for(fd)!=OHC_PRIVATE_STACK_DENIED;
}
bool ohc_private_stack_client_admission_install_guarded(ohc_private_stack_client_validator next,
    ohc_private_stack_request_validator requests,void *context) {
    if(validator || role_validator || !next || !requests)return false;
    validator=next;request_validator=requests;validator_context=context;return true;
}
bool ohc_private_stack_client_request_allows(int fd,uint16_t packet_type,
    uint16_t channel,const uint8_t *payload,uint16_t length) {
    const ohc_private_stack_client_role role=ohc_private_stack_client_role_for(fd);
    if(role==OHC_PRIVATE_STACK_OBSERVER)
        return ohc_private_stack_observer_request(packet_type,channel,payload,length);
    return role==OHC_PRIVATE_STACK_OWNER && payload && request_validator &&
        request_validator(fd,packet_type,channel,payload,length,validator_context);
}

bool ohc_private_stack_client_admission_install_roles(ohc_private_stack_role_validator next,
    ohc_private_stack_request_validator owner_requests,void *context) {
    if(validator || role_validator || !next)return false;
    role_validator=next;request_validator=owner_requests;validator_context=context;return true;
}
ohc_private_stack_client_role ohc_private_stack_client_role_for(int fd) {
    if(fd<0)return OHC_PRIVATE_STACK_DENIED;
    if(role_validator) {
        const ohc_private_stack_client_role role=role_validator(fd,validator_context);
        return role==OHC_PRIVATE_STACK_OWNER || role==OHC_PRIVATE_STACK_OBSERVER?role:OHC_PRIVATE_STACK_DENIED;
    }
    return validator && validator(fd,validator_context)?OHC_PRIVATE_STACK_OWNER:OHC_PRIVATE_STACK_DENIED;
}
bool ohc_private_stack_observer_request(uint16_t type,uint16_t channel,
    const uint8_t *payload,uint16_t length) {
    return type==1 && !channel && payload && length==3 &&
        payload[0]==1 && payload[1]==0xf4 && payload[2]==0;
}
bool ohc_private_stack_observer_event(uint16_t type,uint16_t channel,
    const uint8_t *payload,uint16_t length) {
    return type==4 && !channel && payload && length==3 &&
        payload[0]==0x60 && payload[1]==1;
}
