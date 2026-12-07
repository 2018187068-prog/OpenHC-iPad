#include "ScanOwnerExecConfig.h"
#include "ScanLeaseChannel.h"
#include <unistd.h>

struct ohc_native_authority {
    ohc_owner_exec_config_header header;
    ohc_config_record record;
    bool released;
};
static struct ohc_native_authority original;
static bool attempted;

ohc_native_authority *ohc_device_owner_import(int fd) {
    if(attempted) {
        if(fd>=0)close(fd);
        return NULL;
    }
    attempted=true;
    const bool received=ohc_owner_exec_receive_config(fd,&original.header,&original.record);
    const bool closed=fd>=0 && close(fd)==0;
    if(!received || !closed || !ohc_guard_provision_pins_valid(&original.header.pins,ohc_lease_now())) {
        ohc_device_owner_custody_close();
        return NULL;
    }
    original.released=true;
    return &original;
}

bool ohc_native_authority_binding(ohc_native_authority *a,ohc_native_binding *out) {
    if(!out)return false;
    *out=(ohc_native_binding){0};
    if(a!=&original || !a->released || !ohc_guard_provision_pins_valid(&a->header.pins,ohc_lease_now()))return false;
    *out=a->header.pins.binding;
    return true;
}

bool ohc_owner_configuration_custody(ohc_native_authority *a,const ohc_native_binding *binding,
        bool owner,const fe35_bridge_input *offered,fe35_bridge_input *checked) {
    if(!checked)return false;
    fe35_bridge_input_wipe(checked,sizeof(*checked));
    if(a!=&original || !owner)return false;
    ohc_native_binding current;
    const bool ok=binding && offered && ohc_native_authority_binding(a,&current) &&
        ohc_native_bindings_equal(binding,&current) &&
        fe35_bridge_input_decode(a->record.bytes,a->record.size,checked) &&
        ohc_config_input_matches(offered,checked) && ohc_native_authority_binding(a,&current);
    fe35_bridge_input_wipe(&a->record,sizeof(a->record));
    if(!ok)fe35_bridge_input_wipe(checked,sizeof(*checked));
    return ok;
}

void ohc_device_owner_custody_close(void) {
    fe35_bridge_input_wipe(&original,sizeof(original));
}
