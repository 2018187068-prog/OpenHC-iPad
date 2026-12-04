#define _DARWIN_C_SOURCE
#include <dlfcn.h>
#include <errno.h>
#include <fcntl.h>
#include <inttypes.h>
#include <stdbool.h>
#include <stdio.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

#ifndef __APPLE__
#error This observer requires Darwin extended stat and file security APIs.
#endif

/* SDK declarations establish the ABI; runtime lookup distinguishes a missing
 * symbol without making the dynamic loader abort before main. */
struct acl_api {
    __typeof__(&filesec_init) init;
    __typeof__(&filesec_free) release;
    __typeof__(&lstatx_np) stat_extended;
    __typeof__(&filesec_query_property) query;
};

struct check {
    const char *path;
    mode_t type;
    mode_t mode; /* exact permission bits, or zero for ancestor policy */
};

static const char *load_api(struct acl_api *api) {
#define LOAD(member, symbol) do { \
    api->member = (__typeof__(api->member))dlsym(RTLD_DEFAULT, #symbol); \
    if (!api->member) return #symbol; \
} while (0)
    LOAD(init, filesec_init);
    LOAD(release, filesec_free);
    LOAD(stat_extended, lstatx_np);
    LOAD(query, filesec_query_property);
#undef LOAD
    return NULL;
}

static int unknown(const char *path, const char *stage, int error) {
    printf("PATH=%s ACL=unknown STAGE=%s ERRNO=%d\n", path, stage, error);
    return 78;
}

static int report(const char *path, const char *acl, const struct stat *st, bool valid) {
    printf("PATH=%s ACL=%s META=%s UID=%ju GID=%ju MODE=%06o DEV=%jd INO=%ju\n",
           path, acl, valid ? "ok" : "reject", (uintmax_t)st->st_uid,
           (uintmax_t)st->st_gid, (unsigned)st->st_mode, (intmax_t)st->st_dev,
           (uintmax_t)st->st_ino);
    return valid && strcmp(acl, "none") == 0 ? 0 : 78;
}

static int inspect(const struct acl_api *api, const struct check *check, uid_t owner) {
    const char *path = check->path;
    struct stat st = {0}, after = {0};
    int present = -1;
    errno = 0;
    filesec_t sec = api->init();
    if (!sec) return unknown(path, "filesec-init", errno);
    errno = 0;
    int result = api->stat_extended(path, &st, sec);
    int error = errno;
    if (result != 0) {
        api->release(sec);
        return unknown(path, "lstatx", error);
    }
    const mode_t bits = st.st_mode & 07777;
    const bool valid = (st.st_mode & S_IFMT) == check->type && st.st_uid == owner &&
        (check->mode ? bits == check->mode : !(bits & 07022) && (bits & 0500) == 0500);
    errno = 0;
    result = api->query(sec, FILESEC_ACL, &present);
    error = errno;
    api->release(sec);
    if (result != 0 || present < 0)
        return unknown(path, "filesec-query", error);
    /* Darwin libc can report a nonzero bitmask, not necessarily 1. */
    if (present != 0) return report(path, "present", &st, valid);
    /* lstatx reports the final component without following a symlink. Only
     * call the following pathconf after rejecting nonmatching metadata and
     * after the caller's prior ancestor checks. Check identity again after.
     * An unsupported volume is not evidence of a successful ACL read. */
    if (!valid) return report(path, "unknown", &st, false);
    errno = 0;
    if (pathconf(path, _PC_EXTENDED_SECURITY_NP) != 1)
        return unknown(path, "volume-acl-support", errno);
    if (lstat(path, &after) != 0) return unknown(path, "lstat-recheck", errno);
    if (st.st_dev != after.st_dev || st.st_ino != after.st_ino ||
        st.st_mode != after.st_mode || st.st_uid != after.st_uid || st.st_gid != after.st_gid ||
        st.st_ctimespec.tv_sec != after.st_ctimespec.tv_sec ||
        st.st_ctimespec.tv_nsec != after.st_ctimespec.tv_nsec)
        return unknown(path, "metadata-changed", 0);
    return report(path, "none", &st, true);
}

#define RUNTIME_LEAF "/private/var/openhc-no-radio-once"
static const struct check checks[] = {
    {"/", S_IFDIR, 0}, {"/private", S_IFDIR, 0}, {"/private/var", S_IFDIR, 0},
    {RUNTIME_LEAF, S_IFDIR, 0700}, {RUNTIME_LEAF "/probe.log", S_IFREG, 0600},
    {RUNTIME_LEAF "/job.sock", S_IFSOCK, 0600},
};

int main(int argc, char **argv) {
    if (argc != 2) return 64;
    size_t limit;
    if (strcmp(argv[1], "ancestors") == 0) limit = 3;
    else if (strcmp(argv[1], "prepared") == 0) limit = 5;
    else if (strcmp(argv[1], "bound") == 0) limit = sizeof(checks) / sizeof(checks[0]);
    else return 64;
    struct acl_api api = {0};
    const char *missing = load_api(&api);
    if (missing) {
        printf("ACL=unknown STAGE=missing-symbol SYMBOL=%s\n", missing);
        return 78;
    }
    for (size_t i = 0; i < limit; ++i) {
        int status = inspect(&api, &checks[i], 0);
        if (status != 0) return status;
    }
    printf("ACL_PREFLIGHT=observed-no-acl PROFILE=%s AUTHORITY=none\n", argv[1]);
    return 0;
}
