#include "ScanOwnerOriginal.h"
#ifndef OHC_OWNER_EXEC_IMPORT
/* Separate deployment link; no flags, fd metadata or caller record grants. */
bool ohc_native_authority_owner_validate(ohc_native_authority *a,const ohc_native_binding *b,
        int c,int m,int l,int64_t n,ohc_owner_peer *p) {
    (void)a;(void)b;(void)c;(void)m;(void)l;(void)n;(void)p;return false;
}
#endif
