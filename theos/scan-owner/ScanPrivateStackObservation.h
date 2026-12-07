#ifndef OHC_PRIVATE_STACK_OBSERVATION_H
#define OHC_PRIVATE_STACK_OBSERVATION_H
#include "ScanOnDemandFacts.h"
/* Independent observer mechanism. The sealed provisioner supplies the pinned
 * directory identity and a live peer verifier for this transaction. This call
 * updates only endpoint/session fields. Job/process inventory and controller
 * OFF evidence must be collected separately, within the same query deadline. */
void ohc_private_stack_observe_endpoint(ohc_on_demand_facts *,int directory,
    const char *canonical_directory,uint64_t device,uint64_t inode,
    bool (*verify_peer)(int,void *),void *context);
/* Absence only: never opens or connects to a listener. */
bool ohc_private_stack_endpoint_absent(int directory,const char *canonical_directory,uint64_t device,uint64_t inode);
#endif
