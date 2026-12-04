#define _DARWIN_C_SOURCE
#include <unistd.h>

#ifndef OHC_ENTRY_ACL
#error Set OHC_ENTRY_ACL to 0 (baseline) or 1 (ACL observation).
#endif
#if OHC_ENTRY_ACL != 0 && OHC_ENTRY_ACL != 1
#error Invalid OHC_ENTRY_ACL.
#endif

#if OHC_ENTRY_ACL
#include <dlfcn.h>
#include <fcntl.h>
#include <sys/stat.h>
#endif

/* One short unbuffered write per stage, no stdout, stdio or constructors.
 * The parent must arrange a verified stderr and enforce a runtime bound. */
#define MARK(text) do { \
    if (write(STDERR_FILENO, text "\n", sizeof(text "\n") - 1) != \
        (ssize_t)(sizeof(text "\n") - 1)) return 74; \
} while (0)

int main(int argc, char **argv) {
    MARK("OHC_ENTRY=main");
    (void)argv;
    if (argc != 1) {
        MARK("OHC_ENTRY=unexpected-arguments");
        return 64;
    }
#if OHC_ENTRY_ACL
    /* Match SDK types but resolve the exact symbols only after main's marker.
     * Inspect just the first path (/) of the original ACL helper. */
    MARK("OHC_ACL=before-symbols");
    __typeof__(&filesec_init) init = (__typeof__(&filesec_init))dlsym(RTLD_DEFAULT, "filesec_init");
    __typeof__(&filesec_free) release = (__typeof__(&filesec_free))dlsym(RTLD_DEFAULT, "filesec_free");
    __typeof__(&lstatx_np) extended = (__typeof__(&lstatx_np))dlsym(RTLD_DEFAULT, "lstatx_np");
    __typeof__(&filesec_query_property) query = (__typeof__(&filesec_query_property))
        dlsym(RTLD_DEFAULT, "filesec_query_property");
    if (!init || !release || !extended || !query) {
        MARK("OHC_ACL=missing-symbol");
        return 78;
    }
    MARK("OHC_ACL=before-filesec-init");
    filesec_t sec = init();
    if (!sec) {
        MARK("OHC_ACL=filesec-init-failed");
        return 78;
    }
    struct stat st = {0};
    /* After allocation, a failed marker must still release the snapshot. */
#define SEC_MARK(text) do { \
    if (write(STDERR_FILENO, text "\n", sizeof(text "\n") - 1) != \
        (ssize_t)(sizeof(text "\n") - 1)) { release(sec); return 74; } \
} while (0)
    SEC_MARK("OHC_ACL=before-lstatx-root");
    const int stat_status = extended("/", &st, sec);
    int present = -1;
    int status = -1;
    if (stat_status == 0) {
        SEC_MARK("OHC_ACL=before-query");
        status = query(sec, FILESEC_ACL, &present);
    } else {
        SEC_MARK("OHC_ACL=lstatx-failed");
    }
    SEC_MARK("OHC_ACL=before-filesec-free");
    release(sec);
#undef SEC_MARK
    if (stat_status != 0) {
        MARK("OHC_ACL=lstatx-failed-complete");
        return 78;
    }
    if (status != 0 || present < 0) {
        MARK("OHC_ACL=query-failed");
        return 78;
    }
    if (present != 0) {
        MARK("OHC_ACL=property-present");
        return 0;
    }
    /* No claim about volume capability, trust, or ACL absence. */
    MARK("OHC_ACL=property-not-reported");
#else
    MARK("OHC_ENTRY=baseline-complete");
#endif
    return 0;
}
