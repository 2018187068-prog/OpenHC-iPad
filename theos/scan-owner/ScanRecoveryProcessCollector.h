#ifndef OHC_SCAN_RECOVERY_PROCESS_COLLECTOR_H
#define OHC_SCAN_RECOVERY_PROCESS_COLLECTOR_H

#include "ScanRecoveryProcessInventory.h"
#include <stdint.h>
#include <string.h>

#define OHC_RECOVERY_COLLECTOR_LIMIT 64

typedef enum { OHC_RECOVERY_SOURCE_OK=0, OHC_RECOVERY_SOURCE_FAILED, OHC_RECOVERY_SOURCE_TRUNCATED } ohc_recovery_source_result;
typedef ohc_recovery_source_result (*ohc_recovery_pid_source)(void *, uint32_t *, size_t, size_t *);
typedef bool (*ohc_recovery_name_source)(void *, uint32_t, char *, size_t, size_t *);
typedef struct {
    ohc_process_inventory_row rows[OHC_RECOVERY_COLLECTOR_LIMIT];
    char names[OHC_RECOVERY_COLLECTOR_LIMIT][OHC_RECOVERY_PROCESS_NAME_LIMIT + 1];
} ohc_recovery_process_storage;

static inline ohc_process_inventory_status ohc_recovery_collect_processes(
    void *context, ohc_recovery_pid_source list_pids, ohc_recovery_name_source read_name,
    ohc_recovery_process_storage *storage, ohc_process_inventory *out) {
    uint32_t pids[OHC_RECOVERY_COLLECTOR_LIMIT]={0}; size_t count=0;
    if (!out) return OHC_PROCESS_INVENTORY_FAILED;
    *out=(ohc_process_inventory){OHC_PROCESS_INVENTORY_FAILED,NULL,0};
    if (!storage || !list_pids || !read_name) return out->status;
    memset(storage,0,sizeof(*storage));
    ohc_recovery_source_result listed=list_pids(context,pids,OHC_RECOVERY_COLLECTOR_LIMIT,&count);
    if (listed==OHC_RECOVERY_SOURCE_TRUNCATED || count>OHC_RECOVERY_COLLECTOR_LIMIT) {
        out->status=OHC_PROCESS_INVENTORY_TRUNCATED; return out->status;
    }
    if (listed!=OHC_RECOVERY_SOURCE_OK) return out->status;
    for (size_t i=1;i<count;i++) {
        uint32_t value=pids[i]; size_t j=i;
        while (j && pids[j-1]>value) { pids[j]=pids[j-1]; j--; }
        pids[j]=value;
    }
    for (size_t i=0;i<count;i++)
        if (!pids[i] || (i && pids[i]==pids[i-1])) return out->status;
    for (size_t i=0;i<count;i++) {
        size_t n=0;
        if (!read_name(context,pids[i],storage->names[i],sizeof(storage->names[i]),&n) ||
            !n || n>OHC_RECOVERY_PROCESS_NAME_LIMIT || storage->names[i][n]!='\0') return out->status;
        for (size_t j=0;j<n;j++) {
            unsigned char c=(unsigned char)storage->names[i][j];
            if (c<' ' || c>'~' || c=='/' || (c==' ' && (!j || j+1==n))) return out->status;
        }
        storage->rows[i]=(ohc_process_inventory_row){pids[i],storage->names[i],n};
    }
    /* This seam has no proof that its enumeration covered a system domain. */
    *out=(ohc_process_inventory){OHC_PROCESS_INVENTORY_PARTIAL,count?storage->rows:NULL,count};
    return out->status;
}

#if defined(__APPLE__)
#include <libproc.h>
#include <unistd.h>
typedef struct { uint32_t expected_pid; } ohc_darwin_owned_child_context;
static inline ohc_recovery_source_result ohc_darwin_list_owned_child(
    void *context,uint32_t *pids,size_t capacity,size_t *count) {
    ohc_darwin_owned_child_context *owned=context;
    if (!pids || !count || !capacity || capacity>(size_t)INT32_MAX/sizeof(pid_t)) return OHC_RECOVERY_SOURCE_FAILED;
    if (!owned || !owned->expected_pid) return OHC_RECOVERY_SOURCE_FAILED;
    pid_t children[OHC_RECOVERY_COLLECTOR_LIMIT]={0};
    int found=proc_listchildpids(getpid(),children,(int)sizeof(children));
    if (found<0) return OHC_RECOVERY_SOURCE_FAILED;
    if ((size_t)found>=OHC_RECOVERY_COLLECTOR_LIMIT) return OHC_RECOVERY_SOURCE_TRUNCATED;
    bool matched=false;
    for (int i=0;i<found;i++) if ((uint32_t)children[i]==owned->expected_pid) {
        if (matched) return OHC_RECOVERY_SOURCE_FAILED;
        matched=true;
    }
    *count=0;
    if (matched) {
        if (!capacity) return OHC_RECOVERY_SOURCE_TRUNCATED;
        pids[0]=owned->expected_pid; *count=1;
    }
    return OHC_RECOVERY_SOURCE_OK;
}
static inline bool ohc_darwin_read_process_name(void *context,uint32_t pid,
    char *name,size_t capacity,size_t *name_size) {
    ohc_darwin_owned_child_context *owned=context;
    if (!owned || pid!=owned->expected_pid || !pid || !name || !capacity ||
        capacity>UINT32_MAX || !name_size) return false;
    int copied=proc_name((int)pid,name,(uint32_t)capacity);
    if (copied<=0 || (size_t)copied>=capacity) return false;
    size_t n=strnlen(name,capacity);
    if (!n || n>=capacity || n!=(size_t)copied) return false;
    *name_size=n; return true;
}
static inline ohc_process_inventory_status ohc_darwin_collect_owned_child(uint32_t expected_pid,
    ohc_recovery_process_storage *storage,ohc_process_inventory *out) {
    ohc_darwin_owned_child_context context={expected_pid};
    return ohc_recovery_collect_processes(&context,ohc_darwin_list_owned_child,
        ohc_darwin_read_process_name,storage,out);
}
#endif
#endif
