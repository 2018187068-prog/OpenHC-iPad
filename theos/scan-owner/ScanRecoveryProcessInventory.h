#ifndef OHC_SCAN_RECOVERY_PROCESS_INVENTORY_H
#define OHC_SCAN_RECOVERY_PROCESS_INVENTORY_H

#include "ScanNativeRecoveryCandidate.h"
#include <stddef.h>
#include <string.h>

#define OHC_RECOVERY_PROCESS_LIMIT 4096
#define OHC_RECOVERY_PROCESS_NAME_LIMIT 255

typedef enum {
    OHC_PROCESS_INVENTORY_FAILED = 0,
    OHC_PROCESS_INVENTORY_TRUNCATED,
    OHC_PROCESS_INVENTORY_PARTIAL,
    OHC_PROCESS_INVENTORY_COMPLETE
} ohc_process_inventory_status;

typedef struct {
    uint32_t pid;
    const char *name;
    size_t name_size;
} ohc_process_inventory_row;

typedef struct {
    ohc_process_inventory_status status;
    const ohc_process_inventory_row *rows;
    size_t count;
} ohc_process_inventory;

/* Borrowed, normalized system API results for one sample, not ps text.
 * The collector must supply strictly ascending positive PIDs without deduping
 * and exact untruncated executable basenames, with no case-folding or trimming.
 * COMPLETE additionally requires successful, unfiltered coverage of the
 * relevant process domain. This adapter cannot establish that coverage. */
static inline ohc_native_presence ohc_recovery_helpers_observed(const ohc_process_inventory *inventory) {
    if(!inventory || (inventory->status!=OHC_PROCESS_INVENTORY_COMPLETE &&
       inventory->status!=OHC_PROCESS_INVENTORY_PARTIAL) ||
       !inventory->count || inventory->count>OHC_RECOVERY_PROCESS_LIMIT || !inventory->rows)return OHC_N_UNKNOWN;
    bool found=false;uint32_t previous=0;
    for(size_t i=0;i<inventory->count;i++) {
        const ohc_process_inventory_row *row=&inventory->rows[i];
        if(row->pid<=previous || !row->name || !row->name_size ||
           row->name_size>OHC_RECOVERY_PROCESS_NAME_LIMIT)return OHC_N_UNKNOWN;
        previous=row->pid;
        for(size_t n=0;n<row->name_size;n++) {
            unsigned char c=(unsigned char)row->name[n];
            if(c<' ' || c>'~' || c=='/' || (c==' ' && (!n || n+1==row->name_size)))return OHC_N_UNKNOWN;
        }
        if((row->name_size==sizeof("CarDisplaySim")-1 && !memcmp(row->name,"CarDisplaySim",row->name_size)) ||
           (row->name_size==sizeof("carplay_bt")-1 && !memcmp(row->name,"carplay_bt",row->name_size)))found=true;
    }
    if(found)return OHC_N_PRESENT;
    return inventory->status==OHC_PROCESS_INVENTORY_COMPLETE?OHC_N_ABSENT:OHC_N_UNKNOWN;
}
#endif
