#include "ScanPrivateStackClientAdmission.h"
static ohc_private_stack_client_validator validator;
static void *validator_context;
bool ohc_private_stack_client_admission_install(ohc_private_stack_client_validator next,void *context){
    if(validator || !next)return false;
    validator=next;validator_context=context;return true;
}
bool ohc_private_stack_client_admission_allows(int fd){
    return fd>=0 && validator && validator(fd,validator_context);
}
