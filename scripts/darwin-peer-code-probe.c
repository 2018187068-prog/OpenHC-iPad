#include <TargetConditionals.h>
#if !TARGET_OS_OSX
#error This fixture is for the macOS host only.
#endif

#include <sys/socket.h>
#include <sys/un.h>
#include <unistd.h>
#include <string.h>

#ifdef OHC_PROBE_CLIENT

int main(int argc, char **argv) {
    alarm(8);
    struct sockaddr_un address = {.sun_family = AF_UNIX};
    if (argc != 2 || strlen(argv[1]) >= sizeof(address.sun_path)) return 1;
    memcpy(address.sun_path, argv[1], strlen(argv[1]) + 1);
    address.sun_len = SUN_LEN(&address);
    int fd = socket(AF_UNIX, SOCK_STREAM, 0);
    if (fd < 0 || connect(fd, (struct sockaddr *)&address, address.sun_len)) return 1;
    // Stdin is an owned fixture pipe, not the socket under observation.
    char stop;
    return read(STDIN_FILENO, &stop, 1) == 0 && close(fd) == 0 ? 0 : OHC_PROBE_CLIENT;
}

#else

#include <CoreFoundation/CoreFoundation.h>
#include <Security/SecCode.h>
#include <Security/SecRequirement.h>
#include <mach/message.h>
#include <errno.h>
#include <stdio.h>

#define CHECK(v) do { if (!(v)) { fprintf(stderr, "peer-code fixture line=%d\n", __LINE__); return 2; } } while (0)

typedef enum { MATCH, BAD_SOCKET, TOKEN_UNSUPPORTED, TOKEN_ERROR, TOKEN_MALFORMED,
    GUEST_ERROR, REQUIREMENT_MISMATCH, VALIDITY_ERROR, PEER_CHANGED } result;

typedef int (*socket_option)(int, int, int, void *, socklen_t *);
typedef OSStatus (*guest_lookup)(SecCodeRef, CFDictionaryRef, SecCSFlags, SecCodeRef *);

static result sample(int fd, socket_option option, audit_token_t *token) {
#ifdef LOCAL_PEERTOKEN
    socklen_t len = sizeof(*token);
    memset(token, 0, sizeof(*token));
    if (option(fd, SOL_LOCAL, LOCAL_PEERTOKEN, token, &len) != 0) {
        const int error = errno;
        return error == ENOPROTOOPT || error == EOPNOTSUPP ? TOKEN_UNSUPPORTED : TOKEN_ERROR;
    }
    const audit_token_t zero = {0};
    return len == sizeof(*token) && memcmp(token, &zero, sizeof(zero)) != 0 ? MATCH : TOKEN_MALFORMED;
#else
    (void)fd; (void)option; (void)token;
    return TOKEN_UNSUPPORTED;
#endif
}

// Borrow a freshly accepted fixture FD; no client bytes enter the decision.
// MATCH is a point-in-time observation, never an admission result.
static result observe(int fd, SecRequirementRef requirement, socket_option option, guest_lookup lookup) {
    if (!requirement) return VALIDITY_ERROR;
    struct sockaddr_un address = {0};
    socklen_t addr_len = sizeof(address);
    int type = 0;
    socklen_t type_len = sizeof(type);
    if (getsockname(fd, (struct sockaddr *)&address, &addr_len) != 0 ||
        address.sun_family != AF_UNIX ||
        getsockopt(fd, SOL_SOCKET, SO_TYPE, &type, &type_len) != 0 ||
        type_len != sizeof(type) || type != SOCK_STREAM) return BAD_SOCKET;

    audit_token_t before, after;
    result saw = sample(fd, option, &before);
    if (saw != MATCH) return saw;
    CFDataRef bytes = CFDataCreate(NULL, (const UInt8 *)&before, sizeof(before));
    if (!bytes) return GUEST_ERROR;
    const void *keys[] = {kSecGuestAttributeAudit};
    const void *values[] = {bytes};
    CFDictionaryRef attrs = CFDictionaryCreate(NULL, keys, values, 1,
        &kCFTypeDictionaryKeyCallBacks, &kCFTypeDictionaryValueCallBacks);
    CFRelease(bytes);
    if (!attrs) return GUEST_ERROR;
    SecCodeRef code = NULL;
    OSStatus status = lookup(NULL, attrs, kSecCSDefaultFlags, &code);
    CFRelease(attrs);
    if (status != errSecSuccess || !code) {
        if (code) CFRelease(code);
        return GUEST_ERROR;
    }
    status = SecCodeCheckValidity(code, kSecCSDefaultFlags, requirement);
    CFRelease(code);
    if (status == errSecCSReqFailed) return REQUIREMENT_MISMATCH;
    if (status != errSecSuccess) return VALIDITY_ERROR;
    saw = sample(fd, option, &after);
    if (saw != MATCH) return saw;
    return memcmp(&before, &after, sizeof(before)) == 0 ? MATCH : PEER_CHANGED;
}

static int bad_option(int fd, int level, int name, void *out, socklen_t *len) {
    (void)fd; (void)level; (void)name; (void)out; (void)len;
    errno = ENOPROTOOPT;
    return -1;
}

static int bad_length(int fd, int level, int name, void *out, socklen_t *len) {
    int rc = getsockopt(fd, level, name, out, len);
    if (rc == 0) --*len;
    return rc;
}

static int zero_token(int fd, int level, int name, void *out, socklen_t *len) {
    (void)fd; (void)level; (void)name;
    memset(out, 0, *len);
    return 0;
}

static OSStatus guest_failure;
static OSStatus reject_guest(SecCodeRef host, CFDictionaryRef attrs, SecCSFlags flags, SecCodeRef *out) {
    (void)host; (void)attrs; (void)flags; (void)out;
    return guest_failure;
}

static int lost_peer(int fd, int level, int name, void *out, socklen_t *len) {
    static unsigned samples;
    if (++samples == 1) return getsockopt(fd, level, name, out, len);
    errno = ENOTCONN;
    return -1;
}

int main(int argc, char **argv) {
    CHECK(argc == 2);
    // Pins come only from the runner's freshly built and signed fixture files.
    // The mode is selected by the harness, not supplied by the connecting peer.
    const int use_b = !strcmp(argv[1], "b");
    const int faults = !strcmp(argv[1], "faults");
    CHECK(use_b || faults || !strcmp(argv[1], "a"));
    CFStringRef text = use_b ? CFSTR("cdhash H\"" OHC_PROBE_HASH_B "\"") :
                              CFSTR("cdhash H\"" OHC_PROBE_HASH_A "\"");
    SecRequirementRef req = NULL;
    CHECK(SecRequirementCreateWithString(text, kSecCSDefaultFlags, &req) == errSecSuccess && req);
    const int fd = STDIN_FILENO; // Accepted server endpoint inherited from the runner.
    if (faults) {
        CHECK(observe(fd, req, bad_option, SecCodeCopyGuestWithAttributes) == TOKEN_UNSUPPORTED);
        CHECK(observe(fd, req, bad_length, SecCodeCopyGuestWithAttributes) == TOKEN_MALFORMED);
        CHECK(observe(fd, req, zero_token, SecCodeCopyGuestWithAttributes) == TOKEN_MALFORMED);
        guest_failure = errSecCSNoSuchCode;
        CHECK(observe(fd, req, getsockopt, reject_guest) == GUEST_ERROR);
        guest_failure = errSecCSMultipleGuests;
        CHECK(observe(fd, req, getsockopt, reject_guest) == GUEST_ERROR);
        CHECK(observe(fd, req, lost_peer, SecCodeCopyGuestWithAttributes) == TOKEN_ERROR);
        puts("faults=6");
    } else {
        const result seen = observe(fd, req, getsockopt, SecCodeCopyGuestWithAttributes);
        switch (seen) {
            case MATCH: puts("match"); break;
            case REQUIREMENT_MISMATCH: puts("requirement-mismatch"); break;
            case BAD_SOCKET: puts("bad-socket"); break;
            case TOKEN_ERROR: puts("token-error"); break;
            case GUEST_ERROR: puts("guest-error"); break;
            default: fprintf(stderr, "unexpected peer-code stage=%d\n", (int)seen); return 2;
        }
    }
    CFRelease(req);
    return 0;
}

#endif
