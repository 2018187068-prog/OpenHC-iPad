#ifdef OPENHC_MACH_ISSUER_DIAGNOSTIC
#include "IssuerDiagnostic.h"
int main(void) { return ohc_issuer_child_main(OHC_ISSUER_LAUNCHER_ENTRY); }
#else
#include "ScanNativeRecoveryCandidate.h"
#include "ScanNativeFixedCandidate.h"
#include <stdio.h>
int main(int argc,char **argv) {
    (void)argv;if(argc!=1)return 78;
    ohc_native_authority *a=ohc_native_authority_acquire();
#ifdef OHC_FIXED_LAUNCHER_FOREGROUND
    if(a && ohc_native_fixed_run_launcher(a))return 0;
#else
    if(a && ohc_native_fixed_launch_guard(a))return 0;
#endif
    fputs("NATIVE_LAUNCH_CANDIDATE_AUTHORITY_UNAVAILABLE_DENIED\n",stderr);return 78;
}
#endif
