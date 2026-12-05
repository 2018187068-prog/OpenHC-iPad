#include "ScanFiniteHandoffAdapter.h"
#include <string.h>

/* Production has neither a trusted one-shot issuer nor an independent live
 * Guard observer. In particular, never substitute CoreBluetooth: it is a
 * peripheral/scanning API, not an issuer for the existing native owner. */
const ohc_recovery_source *ohc_recovery_production_source(void) { return NULL; }
bool ohc_handoff_production_issue(void *context,const ohc_start_handoff_request *request,
    ohc_start_handoff *result) {
    (void)context;(void)request;
    if(result)*result=(ohc_start_handoff){.control=-1,.media=-1,.lease=-1};
    return false;
}
