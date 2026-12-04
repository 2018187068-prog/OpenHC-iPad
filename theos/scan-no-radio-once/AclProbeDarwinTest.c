/* macOS-only fixture driver, not part of the device executable. */
#define main device_main
#include "AclProbe.c"
#undef main

int main(int argc, char **argv) {
    if (argc != 2) return 64;
    struct acl_api api = {0};
    const char *missing = load_api(&api);
    if (missing) {
        fprintf(stderr, "fixture API unavailable: %s\n", missing);
        return 1;
    }
    const struct check target = {argv[1], S_IFDIR, 0700};
    return inspect(&api, &target, getuid());
}
