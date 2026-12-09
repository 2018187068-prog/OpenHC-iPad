#define _DARWIN_C_SOURCE 1
#include "StartTrustPolicy.h"
#include "../scan-owner/ScanStartDiagnostic.h"
/* Packaging generates this header from the independent release public key
 * and the exact deployment epoch. Missing inputs are a build error for this
 * opt-in link; the shipping unavailable links have no fallback key. */
#include "StartTrustPolicyKey.h"
#include <CommonCrypto/CommonDigest.h>
#include <CoreFoundation/CoreFoundation.h>
#include <Security/SecItem.h>
#include <Security/SecKey.h>
#include <errno.h>
#include <fcntl.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/sysctl.h>
#include <time.h>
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

bool ohc_start_trust_preservation_verify(const uint8_t *envelope,size_t size,const uint8_t *ticket,size_t length) {
    uint8_t digest[32];
    return envelope && ticket && length && length<=196 && size>=OHC_PRESERVE_BODY_SIZE+8 &&
        size<=OHC_PRESERVE_MAX_SIZE && !memcmp(envelope,"OHCMPS01",8) &&
        envelope[OHC_PRESERVE_BODY_SIZE]==0x30 && envelope[OHC_PRESERVE_BODY_SIZE+1]==size-OHC_PRESERVE_BODY_SIZE-2 &&
        CC_SHA256(ticket,(CC_LONG)length,digest) && !memcmp(envelope+8,digest,sizeof(digest)) &&
        signature(envelope,OHC_PRESERVE_BODY_SIZE,size);
}

/* Same preimage as OwnerMediaProfile.commitment, including the input flags. */
static bool decode_media(const uint8_t *record,ohc_start_trust_policy *policy) {
    const char tag[]="OPENHC-HISIGHT-V1";
    const size_t tag_size=sizeof(tag)-1;
    uint8_t hash[CC_SHA256_DIGEST_LENGTH];
    if(memcmp(record,tag,tag_size) || record[OHC_START_MEDIA_RECORD_SIZE-1]!=1 ||
       !CC_SHA256(record,OHC_START_MEDIA_RECORD_SIZE,hash) ||
       memcmp(hash,policy->media_profile,sizeof(hash)))return false;
    int32_t values[9];
    for(size_t i=0;i<9;i++) {
        const uint8_t *field=record+tag_size+i*4;
        const uint32_t number=(uint32_t)field[0]<<24 | (uint32_t)field[1]<<16 |
            (uint32_t)field[2]<<8 | field[3];
        if(number>INT32_MAX || (i<6 && !number))return false;
        values[i]=(int32_t)number;
    }
    if(values[2]!=policy->video_width || values[3]!=policy->video_height ||
       (values[8]!=4 && values[8]!=5))return false;
    policy->media=(ohc_start_media_parameters){
        .screen_width=values[0],.screen_height=values[1],.video_width=values[2],.video_height=values[3],
        .fps=values[4],.dpi=values[5],.gop=values[6],.bitrate=values[7],.device_type=values[8]
    };
    policy->has_media_parameters=true;
    return true;
}

bool ohc_start_trust_policy_verify(const uint8_t *bytes,size_t size,ohc_start_trust_policy *out) {
    if(!out)return false;
    *out=(ohc_start_trust_policy){0};
    if(!bytes || size<OHC_START_POLICY_BODY_SIZE+8 || size>OHC_START_POLICY_MAX_SIZE)return false;
    const bool with_controller=!memcmp(bytes,"OHCST006",8);
    const bool media_parameters=with_controller || !memcmp(bytes,"OHCST005",8);
    const bool direct_start=media_parameters || !memcmp(bytes,"OHCST004",8);
    const bool presentation=direct_start || !memcmp(bytes,"OHCST003",8);
    const bool with_config=presentation || !memcmp(bytes,"OHCST002",8);
    if(!with_config && memcmp(bytes,"OHCST001",8))return false;
    const size_t body_size=with_controller?OHC_START_POLICY_CONTROLLER_BODY_SIZE:
        media_parameters?OHC_START_POLICY_MEDIA_BODY_SIZE:
        presentation?OHC_START_POLICY_PRESENTATION_BODY_SIZE:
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
    if(media_parameters && !decode_media(bytes+OHC_START_POLICY_PRESENTATION_BODY_SIZE,&candidate))return false;
    if(with_controller) {
        const uint8_t empty[OHC_START_CONTROLLER_DIGEST_SIZE]={0};
        memcpy(candidate.receiver_controller_digest,bytes+OHC_START_POLICY_MEDIA_BODY_SIZE,
            sizeof(candidate.receiver_controller_digest));
        if(!memcmp(candidate.receiver_controller_digest,empty,sizeof(empty)))return false;
        candidate.has_receiver_controller=true;
    }
    if(!signature(bytes,body_size,size) ||
       !CC_SHA256(bytes,(CC_LONG)body_size,candidate.signed_body_digest))return false;
    *out=candidate;
    return true;
}

bool ohc_start_trust_policy_has_receiver_config(const ohc_start_trust_policy *policy) {
    const uint8_t zero[OHC_START_CONFIG_DIGEST_SIZE]={0};
    return policy && memcmp(policy->receiver_config_digest,zero,sizeof(zero))!=0;
}

bool ohc_start_trust_policy_matches_controller(const ohc_start_trust_policy *policy,
    const uint8_t address[6],const char *fixed_pin) {
    if(!ohc_start_trust_policy_has_receiver_config(policy) || !policy->epoch ||
       !address || !fixed_pin || (!policy->has_receiver_controller && !*fixed_pin))return false;
    uint8_t digest[OHC_START_CONTROLLER_DIGEST_SIZE];
    if(!CC_SHA256(address,6,digest))return false;
    if(policy->has_receiver_controller && memcmp(digest,policy->receiver_controller_digest,sizeof(digest)))
        return false;
    if(!*fixed_pin)return true;
    if(strlen(fixed_pin)!=2*sizeof(digest))return false;
    const char hex[]="0123456789abcdef";
    for(size_t i=0;i<sizeof(digest);i++)
        if(fixed_pin[2*i]!=hex[digest[i]>>4] || fixed_pin[2*i+1]!=hex[digest[i]&15])return false;
    return true;
}

ohc_start_policy_load_result ohc_start_trust_policy_load_checked(ohc_start_trust_policy *out) {
    if(!out)return OHC_START_POLICY_INVALID;
    *out=(ohc_start_trust_policy){0};
    const int fd=open("/var/jb/usr/share/openhc/start-identity.policy",O_RDONLY|O_NONBLOCK|O_NOFOLLOW|O_CLOEXEC);
    if(fd<0)return errno==ENOENT?OHC_START_POLICY_MISSING:OHC_START_POLICY_UNREADABLE;
    uint8_t bytes[OHC_START_POLICY_MAX_SIZE+1];size_t used=0;
    struct stat s;
    if(fstat(fd,&s)) {close(fd);return OHC_START_POLICY_UNREADABLE;}
    if(!S_ISREG(s.st_mode) || s.st_size<OHC_START_POLICY_BODY_SIZE+8 ||
       s.st_size>OHC_START_POLICY_MAX_SIZE) {close(fd);return OHC_START_POLICY_INVALID;}
    while(used<sizeof(bytes)) {
        const ssize_t n=read(fd,bytes+used,sizeof(bytes)-used);
        if(n<0 && errno==EINTR)continue;
        if(n<0) {close(fd);return OHC_START_POLICY_UNREADABLE;}
        if(!n)break;
        used+=(size_t)n;
    }
    close(fd);
    return used==(size_t)s.st_size && ohc_start_trust_policy_verify(bytes,used,out)?
        OHC_START_POLICY_LOADED:OHC_START_POLICY_INVALID;
}

bool ohc_start_trust_policy_load(ohc_start_trust_policy *out) {
    return ohc_start_trust_policy_load_checked(out)==OHC_START_POLICY_LOADED;
}

static ohc_start_maintenance_status maintenance_denied(const char *reason) {
    ohc_start_diagnostic("maintenance_ticket",reason,0);
    return OHC_MAINTENANCE_DENIED;
}
static uint64_t maintenance_be64(const uint8_t *bytes) {
    uint64_t number=0;
    for(size_t i=0;i<8;i++)number=number<<8 | bytes[i];
    return number;
}

bool ohc_start_maintenance_clock(char boot[37],uint64_t *monotonic_ms) {
    size_t boot_length=37;
    struct timespec now;
    if(!boot || !monotonic_ms || sysctlbyname("kern.bootsessionuuid",boot,&boot_length,NULL,0) ||
       boot_length!=37 || boot[36]!='\0' || clock_gettime(CLOCK_MONOTONIC,&now) ||
       now.tv_sec<0 || (uint64_t)now.tv_sec>=UINT64_MAX/1000)return false;
    *monotonic_ms=(uint64_t)now.tv_sec*1000+(uint64_t)now.tv_nsec/1000000;
    return true;
}

enum { policy_at=8,journal_at=40,boot_at=72,boot_size=36,begin_at=108,end_at=116,body_size=124 };

ohc_start_maintenance_status ohc_start_trust_maintenance_verify(const void *verified_policy,const uint8_t *ticket,size_t length,
    const uint8_t *journal,size_t journal_length) {
    const ohc_start_trust_policy *policy=verified_policy;
    const uint8_t zero[32]={0};
    if(!policy || !policy->has_receiver_controller || policy->epoch!=verifier_epoch() ||
       !memcmp(policy->signed_body_digest,zero,sizeof(zero)) || !ticket || !journal ||
       !journal_length || journal_length>UINT32_MAX || length<body_size+8 || length>body_size+72 ||
       memcmp(ticket,"OHCMT001",8) || ticket[body_size]!=0x30 || ticket[body_size+1]!=length-body_size-2)
        return maintenance_denied("policy_or_envelope");
    if(memcmp(ticket+policy_at,policy->signed_body_digest,32))return maintenance_denied("policy_binding");
    uint8_t digest[32];
    char boot[boot_size+1];uint64_t elapsed;
    if(!CC_SHA256(journal,(CC_LONG)journal_length,digest) || memcmp(ticket+journal_at,digest,sizeof(digest)))
        return maintenance_denied("journal_binding");
    if(!signature(ticket,body_size,length))return maintenance_denied("signature");
    if(!ohc_start_maintenance_clock(boot,&elapsed))return maintenance_denied("clock");
    if(memcmp(ticket+boot_at,boot,boot_size))return maintenance_denied("boot_binding");
    const uint64_t begin=maintenance_be64(ticket+begin_at),end=maintenance_be64(ticket+end_at);
    if(begin>=end || end-begin>120000)return maintenance_denied("window_shape");
    if(elapsed<begin)return maintenance_denied("not_yet_valid");
    if(elapsed>=end) {
        ohc_start_diagnostic("maintenance_ticket","expired",0);
        return OHC_MAINTENANCE_EXPIRED;
    }
    return OHC_MAINTENANCE_VALID;
}

static bool consumed_ticket(const uint8_t *old,size_t old_length,const uint8_t *evidence,size_t size,
    const uint8_t *same_boot) {
    uint8_t digest[32];
    return old_length>=body_size+8 && old_length<=body_size+72 &&
        !memcmp(old,"OHCMT001",8) && old[body_size]==0x30 && old[body_size+1]==old_length-body_size-2 &&
        !memcmp(old+boot_at,same_boot,boot_size) && CC_SHA256(evidence,(CC_LONG)size,digest) &&
        !memcmp(old+journal_at,digest,sizeof(digest)) && signature(old,body_size,old_length);
}

ohc_start_maintenance_status ohc_start_trust_arm_retry_verify(const void *policy,const uint8_t *ticket,size_t length,
    const uint8_t *evidence,size_t size) {
    enum { header=12,failed_size=4*256 };
    if(!evidence || size<header || memcmp(evidence,"OHCARM01",8))return maintenance_denied("arm_evidence");
    const size_t old_length=(size_t)evidence[8]*256+evidence[9];
    const size_t original_length=(size_t)evidence[10]*256+evidence[11];
    if(!original_length || size!=header+old_length+original_length+failed_size || !ticket || length<body_size+8)
        return maintenance_denied("arm_evidence_size");
    const uint8_t *old=evidence+header;
    if(!consumed_ticket(old,old_length,old+old_length,original_length,ticket+boot_at))
        return maintenance_denied("arm_consumed_ticket");
    return ohc_start_trust_maintenance_verify(policy,ticket,length,evidence,size);
}

ohc_start_maintenance_status ohc_start_trust_post_release_verify(const void *policy,const uint8_t *ticket,size_t length,
    const uint8_t *evidence,size_t size) {
    enum { header=16,arm_header=12,original_max=64*256,arm_size=4*256,post_size=20*256 };
    if(!evidence || size<header || memcmp(evidence,"OHCPOST1",8) || !ticket || length<body_size+8)
        return maintenance_denied("post_release_evidence");
    const size_t old_length=(size_t)evidence[8]*256+evidence[9];
    const size_t arm_length=(size_t)evidence[10]*256+evidence[11];
    const size_t original_length=(size_t)evidence[12]*256+evidence[13];
    const size_t failed_arm_length=(size_t)evidence[14]*256+evidence[15];
    if(old_length>(body_size+72) || arm_length>(body_size+72) ||
       !original_length || original_length>original_max || original_length%256 || failed_arm_length!=arm_size ||
       size!=header+old_length+arm_length+original_length+arm_size+post_size)
        return maintenance_denied("post_release_evidence_size");
    const uint8_t *old=evidence+header,*arm=old+old_length,*original=arm+arm_length;
    if(!consumed_ticket(old,old_length,original,original_length,ticket+boot_at))
        return maintenance_denied("post_release_original_ticket");
    uint8_t arm_evidence[arm_header+(body_size+72)+original_max+arm_size]="OHCARM01";
    memcpy(arm_evidence+8,evidence+8,2);
    memcpy(arm_evidence+10,evidence+12,2);
    memcpy(arm_evidence+arm_header,old,old_length);
    memcpy(arm_evidence+arm_header+old_length,original,original_length+arm_size);
    if(!consumed_ticket(arm,arm_length,arm_evidence,arm_header+old_length+original_length+arm_size,ticket+boot_at))
        return maintenance_denied("post_release_arm_ticket");
    return ohc_start_trust_maintenance_verify(policy,ticket,length,evidence,size);
}
