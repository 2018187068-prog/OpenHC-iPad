#define _DARWIN_C_SOURCE 1
#include "StartTrustPolicy.h"
/* Packaging generates this header from the independent release public key
 * and the exact deployment epoch. Missing inputs are a build error for this
 * opt-in link; the shipping unavailable links have no fallback key. */
#include "StartTrustPolicyKey.h"
#include <CoreFoundation/CoreFoundation.h>
#include <Security/SecItem.h>
#include <Security/SecKey.h>
#include <errno.h>
#include <fcntl.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

enum { verifier_epoch_offset = 8, verifier_public_key_offset = 16, verifier_public_key_size = 65 };
_Static_assert(sizeof(ohc_start_trust_verifier_pin)==verifier_public_key_offset+verifier_public_key_size,
    "Start verifier pin size mismatch");

/* Read the same bytes audited by the offline issuer. The volatile-qualified
 * view preserves the complete tag, epoch and public key in the signed image. */
static const volatile unsigned char *const verifier_pin=ohc_start_trust_verifier_pin;

static uint64_t verifier_epoch(void) {
    static const unsigned char tag[]="OHCSTKEY";
    for(size_t i=0;i<verifier_epoch_offset;i++)if(verifier_pin[i]!=tag[i])return 0;
    uint64_t epoch=0;
    for(size_t i=verifier_epoch_offset;i<verifier_public_key_offset;i++)epoch=epoch<<8 | verifier_pin[i];
    return epoch;
}

static bool signature(const uint8_t *bytes,size_t body_size,size_t size) {
    const void *keys[]={kSecAttrKeyType,kSecAttrKeyClass};
    const void *values[]={kSecAttrKeyTypeECSECPrimeRandom,kSecAttrKeyClassPublic};
    CFDictionaryRef attrs=CFDictionaryCreate(kCFAllocatorDefault,keys,values,2,
        &kCFTypeDictionaryKeyCallBacks,&kCFTypeDictionaryValueCallBacks);
    CFDataRef pub=CFDataCreate(kCFAllocatorDefault,ohc_start_trust_verifier_pin+verifier_public_key_offset,verifier_public_key_size);
    SecKeyRef key=attrs && pub?SecKeyCreateWithData(pub,attrs,NULL):NULL;
    CFDataRef body=CFDataCreate(kCFAllocatorDefault,bytes,(CFIndex)body_size);
    CFDataRef sig=CFDataCreate(kCFAllocatorDefault,bytes+body_size,
        (CFIndex)(size-body_size));
    const bool ok=key && body && sig && SecKeyVerifySignature(key,
        kSecKeyAlgorithmECDSASignatureMessageX962SHA256,body,sig,NULL);
    if(sig)CFRelease(sig);
    if(body)CFRelease(body);
    if(key)CFRelease(key);
    if(pub)CFRelease(pub);
    if(attrs)CFRelease(attrs);
    return ok;
}

bool ohc_start_trust_policy_verify(const uint8_t *bytes,size_t size,ohc_start_trust_policy *out) {
    if(!out)return false;
    *out=(ohc_start_trust_policy){0};
    if(!bytes || size<OHC_START_POLICY_BODY_SIZE+8 || size>OHC_START_POLICY_MAX_SIZE)return false;
    const bool direct_start=!memcmp(bytes,"OHCST004",8);
    const bool presentation=direct_start || !memcmp(bytes,"OHCST003",8);
    const bool with_config=presentation || !memcmp(bytes,"OHCST002",8);
    if(!with_config && memcmp(bytes,"OHCST001",8))return false;
    const size_t body_size=presentation?OHC_START_POLICY_PRESENTATION_BODY_SIZE:
        with_config?OHC_START_POLICY_CONFIG_BODY_SIZE:OHC_START_POLICY_BODY_SIZE;
    if(size<body_size+8 || size>body_size+72 || bytes[body_size]!=0x30 ||
       bytes[body_size+1]!=size-body_size-2)return false;
    ohc_start_trust_policy candidate={0};
    for(size_t i=8;i<16;i++)candidate.epoch=candidate.epoch<<8 | bytes[i];
    if(!candidate.epoch || candidate.epoch!=verifier_epoch())return false;
    const uint8_t zero[OHC_START_CDHASH_SIZE]={0};
    for(size_t i=0;i<OHC_START_ROLE_COUNT;i++) {
        memcpy(candidate.hash[i],bytes+16+i*OHC_START_CDHASH_SIZE,OHC_START_CDHASH_SIZE);
        const bool absent=memcmp(candidate.hash[i],zero,sizeof(zero))==0;
        if(absent!=(direct_start && i==OHC_START_ISSUER))return false;
        for(size_t j=0;j<i;j++)if(!memcmp(candidate.hash[i],candidate.hash[j],sizeof(zero)))return false;
    }
    if(with_config) {
        memcpy(candidate.receiver_config_digest,bytes+OHC_START_POLICY_BODY_SIZE,
            sizeof(candidate.receiver_config_digest));
        if(!ohc_start_trust_policy_has_receiver_config(&candidate))return false;
    }
    if(presentation) {
        const uint8_t *fields=bytes+OHC_START_POLICY_CONFIG_BODY_SIZE;
        const uint8_t empty[32]={0};
        memcpy(candidate.media_peer,fields,32);
        memcpy(candidate.media_profile,fields+32,32);
        candidate.video_width=(uint16_t)((fields[64]<<8)|fields[65]);
        candidate.video_height=(uint16_t)((fields[66]<<8)|fields[67]);
        if(!memcmp(candidate.media_peer,empty,32) || !memcmp(candidate.media_profile,empty,32) ||
           !candidate.video_width || candidate.video_width>4096 ||
           !candidate.video_height || candidate.video_height>4096)return false;
    }
    if(!signature(bytes,body_size,size))return false;
    *out=candidate;
    return true;
}

bool ohc_start_trust_policy_has_receiver_config(const ohc_start_trust_policy *policy) {
    const uint8_t zero[OHC_START_CONFIG_DIGEST_SIZE]={0};
    return policy && memcmp(policy->receiver_config_digest,zero,sizeof(zero))!=0;
}

bool ohc_start_trust_policy_load(ohc_start_trust_policy *out) {
    if(!out)return false;
    *out=(ohc_start_trust_policy){0};
    const int fd=open("/var/jb/usr/share/openhc/start-identity.policy",O_RDONLY|O_NONBLOCK|O_NOFOLLOW|O_CLOEXEC);
    if(fd<0)return false;
    uint8_t bytes[OHC_START_POLICY_MAX_SIZE+1];size_t used=0;
    struct stat s;
    if(fstat(fd,&s) || !S_ISREG(s.st_mode) || s.st_size<OHC_START_POLICY_BODY_SIZE+8 ||
       s.st_size>OHC_START_POLICY_MAX_SIZE) {close(fd);return false;}
    while(used<sizeof(bytes)) {
        const ssize_t n=read(fd,bytes+used,sizeof(bytes)-used);
        if(n<0 && errno==EINTR)continue;
        if(n<0) {close(fd);return false;}
        if(!n)break;
        used+=(size_t)n;
    }
    close(fd);
    return used==(size_t)s.st_size && ohc_start_trust_policy_verify(bytes,used,out);
}
