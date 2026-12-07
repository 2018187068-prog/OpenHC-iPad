#ifndef OHC_SCAN_PRIVATE_STACK_ISSUER_H
#define OHC_SCAN_PRIVATE_STACK_ISSUER_H
#include "ScanPrivateStackPeerRoles.h"
#include "ScanPrivateStackSessionCreate.h"
#include "../mach-receipt-candidate/StartTrustPolicy.h"
#include <stddef.h>

/* Only the dedicated FD4 carries this one-shot grant, after the original
 * Launcher has verified the requesting exec and the Guard's durable intent. */
typedef struct {
    char tag[9];
    ohc_private_stack_role_pins roles;
    ohc_private_stack_session_pin session;
} ohc_stack_issuer_offer;
#define OHC_STACK_ISSUER_TAG "OHCSTK01"
#define OHC_STACK_ISSUER_REQUEST 'I'
#define OHC_STACK_ADMITTED 'A'
#define OHC_STACK_ACTIVATE 'G'
#define OHC_STACK_LISTENING 'L'
#define OHC_STACK_OWNER_CHANNEL_TURN 'W'
#define OHC_STACK_OWNER_CHANNEL_READY 'D'

/* Monotonic, bounded socket I/O. The caller owns peer authentication. */
bool ohc_stack_issuer_read(int,void *,size_t,int64_t);
bool ohc_stack_issuer_write(int,const void *,size_t,int64_t);
bool ohc_stack_issuer_marker(int,char,int64_t);
/* Poll the original issuer once. The first request spends this turn. */
bool ohc_stack_issuer_launch_turn(int,int,const ohc_stack_issuer_offer *,const ohc_start_trust_policy *,
    ohc_native_authority *,ohc_start_role_issuer *,bool *);
#endif
