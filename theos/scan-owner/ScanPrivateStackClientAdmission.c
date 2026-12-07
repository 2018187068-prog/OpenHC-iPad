#include "ScanPrivateStackClientAdmission.h"
#include <string.h>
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
#ifdef OHC_START_BTDAEMON_POLICY
static bool service_channel(uint8_t channel) {
    return channel>=16 && channel<=23;
}

/* Only the ServiceClassIDList varies between FE35 and the negotiated FE36
 * authentication UUID. Both records must have the fixed RFCOMM protocol and
 * public browse-group attributes emitted by the signed Owner. */
static bool scan_record(const uint8_t *p,uint8_t length) {
    static const uint8_t suffix[]={0x09,0,4,0x35,12,0x35,3,0x19,1,0,
        0x35,5,0x19,0,3,0x08,0,0x09,0,5,0x35,3,0x19,0x10,2};
    size_t offset;
    if(length==35) {
        static const uint8_t fe35[]={0x35,33,0x09,0,1,0x35,3,0x19,0xfe,0x35};
        if(memcmp(p,fe35,sizeof(fe35)))return false;
        offset=sizeof(fe35);
    } else if(length==49) {
        static const uint8_t fe36[]={0x35,47,0x09,0,1,0x35,17,0x1c};
        if(memcmp(p,fe36,sizeof(fe36)))return false;
        offset=sizeof(fe36)+16;
    } else return false;
    return !memcmp(p+offset,suffix,16) && service_channel(p[offset+16]) &&
        !memcmp(p+offset+17,suffix+17,sizeof(suffix)-17);
}

bool ohc_private_stack_scan_owner_request(uint16_t type,uint16_t channel,const uint8_t *p,uint16_t length) {
    if(!p)return false;
    if(type==7)return channel && length && length<=512;
    if(type!=1 || channel || length<3 || length!=3u+p[2])return false;
    if(p[1]==0x10)return p[0]==0x09 && !p[2]; /* Read BD_ADDR. */
    if(p[1]!=0xf4)return false;
    switch(p[0]) {
        case 0x01:return !p[2]; /* GET_STATE. */
        case 0x30:return scan_record(p+3,p[2]);
        case 0x31:return p[2]==4 && (p[5] || p[6]); /* Transient SDP handle. */
        case 0x41:return p[2]==3 && (p[3] || p[4]) && !p[5]; /* Disconnect. */
        case 0x42:return p[2]==3 && service_channel(p[3]) && !p[4] && p[5]==2;
        case 0x43:return p[2]==2 && service_channel(p[3]) && !p[4];
        case 0x44:return p[2]==2 && (p[3] || p[4]); /* Accept inbound CID. */
        default:return false;
    }
}
#endif

bool ohc_private_stack_client_request_allows(int fd,uint16_t packet_type,
    uint16_t channel,const uint8_t *payload,uint16_t length) {
    const ohc_private_stack_client_role role=ohc_private_stack_client_role_for(fd);
    if(role==OHC_PRIVATE_STACK_OBSERVER)
        return ohc_private_stack_observer_request(packet_type,channel,payload,length);
    return role==OHC_PRIVATE_STACK_OWNER && payload && request_validator &&
#ifdef OHC_START_BTDAEMON_POLICY
        ohc_private_stack_scan_owner_request(packet_type,channel,payload,length) &&
#endif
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
