#include "ReceiptIdentity.h"
#include <TargetConditionals.h>
#ifndef OHC_FIXED_LAUNCHER_FOREGROUND
#include "ReceiptIdentityKey.h" /* Generated from the independently supplied public key. */
#include <CoreFoundation/CoreFoundation.h>
#include <Security/SecItem.h>
#include <Security/SecKey.h>
#endif
#include <fcntl.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

#if !TARGET_OS_IOS || TARGET_OS_SIMULATOR || TARGET_OS_MACCATALYST || !defined(__arm64__)
#error Receipt identity is for arm64 iOS device builds only.
#endif

extern int csops_audittoken(pid_t, unsigned int, void *, size_t, audit_token_t *)
    __attribute__((weak_import));
enum { code_directory_hash = 5 };
#ifndef OHC_FIXED_LAUNCHER_FOREGROUND
#ifdef OPENHC_MACH_ISSUER_DIAGNOSTIC
static const char policy_path[] = "/var/jb/usr/share/openhc-mach-issuer-test/identity.policy";
static const unsigned char policy_tag[] = "OHCISS01";
enum { pin_count = OHC_ISSUER_ROLE_COUNT };
#else
static const char policy_path[] = "/var/jb/usr/share/openhc-mach-port-test/identity.policy";
static const unsigned char policy_tag[] = "OHCRCP01";
enum { pin_count = 2 };
#endif
enum { policy_body_size = 8 + pin_count * 20 };

/* Open only the small regular leaf. Authenticity is the detached signature,
 * not the path, UID of the reader, or filesystem metadata. No fallback. */
static bool read_policy(unsigned char *bytes, size_t capacity, size_t *size) {
    int fd = open(policy_path, O_RDONLY | O_NONBLOCK | O_NOFOLLOW | O_CLOEXEC);
    if (fd < 0) return false;
    struct stat st;
    bool ok = fstat(fd, &st) == 0 && S_ISREG(st.st_mode) && st.st_size > policy_body_size &&
        st.st_size < (off_t)capacity;
    ssize_t n = ok ? read(fd, bytes, capacity) : -1;
    close(fd);
    if (!ok || n != st.st_size) return false;
    *size = (size_t)n;
    return true;
}

static bool verify_signature(const unsigned char *policy, size_t size) {
    const void *keys[] = { kSecAttrKeyType, kSecAttrKeyClass };
    const void *values[] = { kSecAttrKeyTypeECSECPrimeRandom, kSecAttrKeyClassPublic };
    CFDictionaryRef attrs = CFDictionaryCreate(kCFAllocatorDefault, keys, values, 2,
        &kCFTypeDictionaryKeyCallBacks, &kCFTypeDictionaryValueCallBacks);
    CFDataRef pub = CFDataCreate(kCFAllocatorDefault, ohc_receipt_public_key, sizeof(ohc_receipt_public_key));
    SecKeyRef key = attrs && pub ? SecKeyCreateWithData(pub, attrs, NULL) : NULL;
    CFDataRef body = CFDataCreate(kCFAllocatorDefault, policy, policy_body_size);
    CFDataRef sig = CFDataCreate(kCFAllocatorDefault, policy + policy_body_size, (CFIndex)(size - policy_body_size));
    bool valid = key && body && sig && SecKeyVerifySignature(key,
        kSecKeyAlgorithmECDSASignatureMessageX962SHA256, body, sig, NULL);
    if (sig) CFRelease(sig);
    if (body) CFRelease(body);
    if (key) CFRelease(key);
    if (pub) CFRelease(pub);
    if (attrs) CFRelease(attrs);
    return valid;
}

static bool load_pin(ohc_receipt_identity *identity, unsigned role) {
    *identity = (ohc_receipt_identity){0};
    unsigned char bytes[policy_body_size + 72 + 1];
    size_t size;
    if (role >= pin_count || !read_policy(bytes, sizeof(bytes), &size) ||
        memcmp(bytes, policy_tag, 8) || !verify_signature(bytes, size)) return false;
    const unsigned char zero[20] = {0};
    for (unsigned i = 0; i < pin_count; ++i) {
        const unsigned char *pin = bytes + 8 + i * 20;
        if (!memcmp(pin, zero, 20)) return false;
        for (unsigned j = 0; j < i; ++j) {
            if (!memcmp(pin, bytes + 8 + j * 20, 20)) return false;
        }
    }
    memcpy(identity->hash, bytes + 8 + role * 20, sizeof(identity->hash));
    return identity->configured = true;
}

bool ohc_identity_load(ohc_receipt_identity *identity, bool expect_responder) {
    return load_pin(identity, expect_responder ? 1 : 0);
}

#ifdef OPENHC_MACH_ISSUER_DIAGNOSTIC
bool ohc_identity_load_role(ohc_receipt_identity *identity, ohc_issuer_role role) {
    return load_pin(identity, (unsigned)role);
}
#endif

#endif /* diagnostic policy loaders */

bool ohc_identity_check(const audit_token_t *sender, void *context) {
    ohc_receipt_identity *identity = context;
    if (!identity || !identity->configured) return false;
    identity->last = OHC_IDENTITY_MISMATCH;
    /* XNU 8020 audit-token PID and pidversion slots. Never query pid 0 (self).
     * The kernel checks BOTH fields against the selected process in this call.
     * Preserve the entire trailer token; do not replace it with a PID query. */
    if (!sender || !sender->val[5] || sender->val[5] > INT32_MAX || !sender->val[7]) return false;
    audit_token_t token = *sender;
    unsigned char hash[20] = {0};
    if (csops_audittoken == NULL || csops_audittoken((pid_t)token.val[5], code_directory_hash,
            hash, sizeof(hash), &token) != 0) {
        identity->last = OHC_IDENTITY_SPI_DENIED;
        return false;
    }
    if (memcmp(hash, identity->hash, sizeof(hash)) != 0) return false;
    identity->last = OHC_IDENTITY_MATCH;
    return true;
}
