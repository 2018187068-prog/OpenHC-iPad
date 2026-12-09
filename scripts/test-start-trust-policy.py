"""Exercise the fixed Start identity envelope with macOS Security.framework."""
import hashlib
import os
from pathlib import Path
import subprocess as sp
import sys
import tempfile

ROOT = Path(__file__).resolve().parents[1]
MODULES = ROOT / 'theos/mach-receipt-candidate'
sys.path.insert(0, str(MODULES))
from start_trust_policy import audit_verifier_pin, header, media_record, policy_body  # noqa: E402

# Inject only the policy open in the macOS fixture; the iPad build keeps
# the fixed path and original protection flags without a test override.
OPEN_SHIM = r'''
#define _DARWIN_C_SOURCE 1
#include <fcntl.h>
int ohc_fixture_policy_open(const char *, int);
#define open ohc_fixture_policy_open
'''

PROBE = r'''
#include "StartTrustPolicy.h"
#include <assert.h>
#include <errno.h>
#include <stdio.h>
#include <string.h>
static const char *fixture_policy;
static int fixture_error;
int ohc_fixture_policy_open(const char *path,int flags) {
    assert(!strcmp(path,"/var/jb/usr/share/openhc/start-identity.policy"));
    assert(flags==(O_RDONLY|O_NONBLOCK|O_NOFOLLOW|O_CLOEXEC));
    if(fixture_policy)return openat(AT_FDCWD,fixture_policy,flags);
    errno=fixture_error;
    return -1;
}
int main(int argc,char **argv) {
    assert(argc>=8);
    const uint8_t controller[6]={1,2,3,4,5,6}, other[6]={6,5,4,3,2,1};
    const char fixed_pin[]="7192385c3c0605de55bb9476ce1d90748190ecb32a8eed7f5207b30cf6a1fe89";
    ohc_start_trust_policy loaded;
    memset(&loaded,255,sizeof(loaded));
    fixture_error=ENOENT;
    assert(ohc_start_trust_policy_load_checked(&loaded)==OHC_START_POLICY_MISSING && !loaded.epoch);
    assert(!ohc_start_trust_policy_matches_controller(&loaded,controller,""));
    assert(!ohc_start_trust_policy_matches_controller(&loaded,controller,fixed_pin));
    fixture_error=EACCES;
    assert(ohc_start_trust_policy_load_checked(&loaded)==OHC_START_POLICY_UNREADABLE && !loaded.epoch);
    fixture_policy=argv[5];
    assert(ohc_start_trust_policy_load_checked(&loaded)==OHC_START_POLICY_LOADED && loaded.epoch==42);
    assert(ohc_start_trust_policy_matches_controller(&loaded,controller,fixed_pin));
    assert(!ohc_start_trust_policy_matches_controller(&loaded,other,fixed_pin));
    assert(!ohc_start_trust_policy_matches_controller(&loaded,controller,""));
    fixture_policy=argv[6];
    assert(ohc_start_trust_policy_load(&loaded) && loaded.has_receiver_controller);
    assert(ohc_start_trust_policy_matches_controller(&loaded,controller,""));
    assert(!ohc_start_trust_policy_matches_controller(&loaded,other,""));
    assert(ohc_start_trust_policy_matches_controller(&loaded,controller,fixed_pin));
    assert(!ohc_start_trust_policy_matches_controller(&loaded,controller,"wrong"));
    assert(!ohc_start_trust_policy_matches_controller(&loaded,controller,
        "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"));
    fixture_policy=argv[7]; /* well-formed signature for the wrong epoch */
    assert(ohc_start_trust_policy_load_checked(&loaded)==OHC_START_POLICY_INVALID && !loaded.epoch);
    assert(!ohc_start_trust_policy_load(&loaded));
    for(int i=1;i<argc;i++) {
        uint8_t bytes[OHC_START_POLICY_MAX_SIZE+1];
        FILE *fp=fopen(argv[i],"rb");assert(fp);
        size_t used=fread(bytes,1,sizeof(bytes),fp);
        assert(!ferror(fp) && !fclose(fp));
        ohc_start_trust_policy out;
        memset(&out,255,sizeof(out));
        assert(ohc_start_trust_policy_verify(bytes,used,&out)==(i<=6));
        if(i<=6) {
            assert(out.has_receiver_controller==(i==6));
            assert(ohc_start_trust_policy_has_receiver_config(&out)==(i>=2));
            for(size_t b=0;b<OHC_START_CONFIG_DIGEST_SIZE;b++)
                assert(out.receiver_config_digest[b]==(i>=2?0xA5:0));
            assert(out.video_width==(i>=3?1280:0) && out.video_height==(i>=3?720:0));
            for(size_t b=0;b<32;b++) {
                assert(out.media_peer[b]==(i>=3?0x33:0));
                if(i<5)assert(out.media_profile[b]==(i>=3?0x44:0));
            }
            assert(out.epoch==42 && out.has_media_parameters==(i>=5));
            if(i>=5) {
                assert(out.media.screen_width==1920 && out.media.screen_height==1080);
                assert(out.media.video_width==1280 && out.media.video_height==720);
                assert(out.media.fps==30 && out.media.dpi==160 && out.media.gop==60);
                assert(!out.media.bitrate && out.media.device_type==4);
            }
            for(size_t role=0;role<OHC_START_ROLE_COUNT;role++)
                for(size_t b=0;b<OHC_START_CDHASH_SIZE;b++)assert(out.hash[role][b]==(uint8_t)((i>=4 && role==OHC_START_ISSUER)?0:role+1));
        } else {
            assert(!out.epoch && !out.has_media_parameters && !out.has_receiver_controller &&
                !ohc_start_trust_policy_has_receiver_config(&out));
            for(size_t role=0;role<OHC_START_ROLE_COUNT;role++)
                for(size_t b=0;b<OHC_START_CDHASH_SIZE;b++)assert(!out.hash[role][b]);
        }
    }
    return 0;
}
'''


def main():
    with tempfile.TemporaryDirectory(prefix='openhc-start-trust-') as name:
        d = Path(name)
        pin = [bytes([role]) * 20 for role in range(1, 8)]
        body = policy_body(42, pin)
        assert body == b'OHCST001' + (42).to_bytes(8, 'big') + b''.join(pin)
        for epoch, hashes in [(0, pin), (2**64, pin), (42, pin[1:]), (42, pin[:-1]+pin[:1]),
                              (42, [bytes(20)]+pin[1:])]:
            try:
                policy_body(epoch, hashes)
            except ValueError:
                pass
            else:
                raise AssertionError('Malformed Start policy encoded')
        config_digest = bytes([0xA5]) * 32
        configured = policy_body(42, pin, config_digest)
        assert configured == b'OHCST002' + body[8:] + config_digest
        for bad_digest in (bytes(32), bytes([1])*31):
            try:
                policy_body(42, pin, bad_digest)
            except ValueError:
                pass
            else:
                raise AssertionError('Malformed receiver digest encoded')
        media = (bytes([0x33])*32, bytes([0x44])*32, 1280, 720)
        presentation = policy_body(42, pin, config_digest, media)
        assert presentation == b'OHCST003' + configured[8:] + media[0] + media[1] + bytes.fromhex('050002d0')
        for bad in [(bytes(32), *media[1:]), (*media[:2], 0, 720), (*media[:3], 4097)]:
            try:
                policy_body(42, pin, config_digest, bad)
            except ValueError:
                pass
            else:
                raise AssertionError('Malformed presentation encoded')
        direct_pins = pin[:1] + [bytes(20)] + pin[2:]
        direct = policy_body(42, direct_pins, config_digest, media, direct_start=True)
        assert direct == b'OHCST004' + presentation[8:36] + bytes(20) + presentation[56:]
        for wrong in (pin, direct_pins[:-1] + [bytes(20)], direct_pins[:-1] + [direct_pins[0]]):
            try:
                policy_body(42, wrong, config_digest, media, direct_start=True)
            except ValueError:
                pass
            else:
                raise AssertionError('Malformed direct Start pins encoded')
        assert hashlib.sha256(media_record((32, 32, 32, 32, 30, 160, 0, 0, 4))).hexdigest() == (
            '3c3ce318a068db5939ae16489f7963469bcc615fc01bb62b46dd0dfd04e4afa0')
        media_values = (1920, 1080, 1280, 720, 30, 160, 60, 0, 4)
        record = media_record(media_values)
        signed_media = (media[0], hashlib.sha256(record).digest(), *media[2:])
        runtime_media = policy_body(42, direct_pins, config_digest, signed_media, direct_start=True,
                                    media_values=media_values)
        assert runtime_media == b'OHCST005' + direct[8:-36] + signed_media[1] + direct[-4:] + record
        for wrong in (media_values[:4] + (0,) + media_values[5:], media_values[:-1] + (7,),
                      media_values[:2] + (1279,) + media_values[3:], media_values[:4] + (31,) + media_values[5:]):
            try:
                policy_body(42, direct_pins, config_digest, signed_media, direct_start=True, media_values=wrong)
            except ValueError:
                pass
            else:
                raise AssertionError('Malformed runtime media parameters encoded')
        controller = hashlib.sha256(bytes(range(1, 7))).digest()
        bound = policy_body(42, direct_pins, config_digest, signed_media, direct_start=True,
                            media_values=media_values, controller_digest=controller)
        assert bound == b'OHCST006' + runtime_media[8:] + controller
        for invalid_controller in (bytes(32), bytes([1]) * 31):
            try:
                policy_body(42, direct_pins, config_digest, signed_media, direct_start=True,
                            media_values=media_values, controller_digest=invalid_controller)
            except ValueError:
                pass
            else:
                raise AssertionError('Malformed controller digest encoded')
        if sys.platform != 'darwin':
            print('START_TRUST_POLICY_SHAPE_OK;SECURITY_FRAMEWORK_NOT_RUN')
            return
        def run(*cmd, **kwargs):
            return sp.run(cmd, check=True, timeout=60, **kwargs)

        def key(name):
            secret = d / (name + '.key')
            fd = os.open(secret, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
            with os.fdopen(fd, 'wb') as out:
                run('openssl', 'ecparam', '-name', 'prime256v1', '-genkey', '-noout', stdout=out)
            public = d / (name + '.pem')
            run('openssl', 'ec', '-in', str(secret), '-pubout', '-out', str(public), capture_output=True)
            return secret, public

        primary, public = key('test'); foreign, _ = key('foreign')
        (d / 'StartTrustPolicyKey.h').write_bytes(header(public, 42))
        (d / 'probe.c').write_text(PROBE)
        (d / 'open-shim.h').write_text(OPEN_SHIM)
        flags = ('-std=c11', '-Wall', '-Wextra', '-Werror', '-pedantic', '-I', str(d), '-I', str(MODULES))
        source = str(MODULES / 'StartTrustPolicy.c')
        run('xcrun', '--sdk', 'macosx', 'clang', *flags, '-include', str(d / 'open-shim.h'),
            source, str(d / 'probe.c'), '-framework',
            'CoreFoundation', '-framework', 'Security', '-o', str(d / 'probe'))
        run('xcrun', '--sdk', 'iphoneos', 'clang', '-arch', 'arm64', '-miphoneos-version-min=15.0',
            *flags, '-c', source, '-o', str(d / 'target.o'))
        audit_verifier_pin(public, 42, d / 'probe')
        audit_verifier_pin(public, 42, d / 'target.o')
        try:
            audit_verifier_pin(public, 41, d / 'probe')
        except ValueError:
            pass
        else:
            raise AssertionError('Offline audit accepted an image built for another epoch')

        def signed(data, signer=primary):
            return data + run('openssl', 'dgst', '-sha256', '-sign', str(signer), input=data,
                              capture_output=True).stdout

        valid = signed(body)
        invalid = [signed(policy_body(41, pin)), signed(body, foreign), signed(b'OHCRCP01' + body[8:]),
                   signed(body[:16]+bytes(20)+body[36:]), signed(body[:36]+body[16:36]+body[56:]),
                   valid[:16] + bytes([0xA1]) + valid[17:], body, valid+b'\0', valid+b'\0'*73]
        configured_signed = signed(configured)
        invalid += [signed(configured[:-32]+bytes(32)), configured_signed[:len(body)]+b'\xA4'+configured_signed[len(body)+1:],
                    signed(b'OHCST001'+configured[8:]), signed(configured, foreign)]
        sealed = signed(presentation)
        invalid += [signed(presentation[:-4] + bytes(4)), signed(presentation[:-2] + bytes.fromhex('1001')),
                    signed(presentation[:-68] + bytes(32) + presentation[-36:]),
                    signed(presentation, foreign), sealed[:len(presentation)-1] + b'X' + sealed[len(presentation):]]
        invalid += [signed(b'OHCST004' + presentation[8:]), signed(b'OHCST003' + direct[8:]),
                    signed(direct[:16] + bytes(20) + direct[36:]), signed(direct, foreign)]
        invalid += [signed(runtime_media[:-1] + b'\x00'), signed(runtime_media[:-1] + b'\x03'),
                    signed(runtime_media[:-54]), signed(runtime_media, foreign),
                    signed(runtime_media[:-56] + bytes.fromhex('02cf') + record)]
        altered = record[:-1] + b'\x03'
        invalid += [signed(runtime_media[:-90] + hashlib.sha256(altered).digest() + runtime_media[-58:-54] + altered)]
        bound_signed = signed(bound)
        invalid += [signed(bound[:-32] + bytes(32)), signed(bound[:-32]), signed(bound, foreign),
                    bound_signed[:len(runtime_media)] + bytes([controller[0] ^ 1]) +
                    bound_signed[len(runtime_media)+1:]]
        inputs = []
        for pos, payload in enumerate([valid, configured_signed, sealed, signed(direct), signed(runtime_media), bound_signed] + invalid):
            path = d / str(pos)
            path.write_bytes(payload)
            inputs.append(str(path))
        run(str(d / 'probe'), *inputs)
        # Use ephemeral fixture keys and a deterministic boot clock. The actual
        # verifier and Security.framework perform every signature check.
        migration_probe = r'''
#include "StartTrustPolicy.h"
#include <assert.h>
#include <errno.h>
#include <stdio.h>
#include <string.h>
#include <sys/types.h>
#include <time.h>
static uint64_t now_ms=220;
int fixture_sysctl(const char *name,void *out,size_t *length,void *newp,size_t newlen) {
    const char boot[]="00000000-0000-0000-0000-000000000001";
    (void)newp;(void)newlen;
    if(strcmp(name,"kern.bootsessionuuid") || *length<sizeof(boot))return -1;
    memcpy(out,boot,sizeof(boot));*length=sizeof(boot);return 0;
}
int fixture_clock(clockid_t id,struct timespec *ts) {
    (void)id;ts->tv_sec=now_ms/1000;ts->tv_nsec=(now_ms%1000)*1000000;return 0;
}
static size_t read_file(const char *path,uint8_t *bytes,size_t cap) {
    FILE *f=fopen(path,"rb");assert(f);size_t n=fread(bytes,1,cap,f);assert(!ferror(f));fclose(f);return n;
}
int main(int argc,char **argv) {
    assert(argc==20);
    uint8_t bytes[512],oldticket[256],newticket[256],arm_ticket[256],evidence[8192];
    ohc_start_trust_policy old,current,wrong;
    size_t n=read_file(argv[1],bytes,sizeof(bytes));assert(ohc_start_trust_policy_verify(bytes,n,&old));
    n=read_file(argv[2],bytes,sizeof(bytes));assert(ohc_start_trust_policy_verify(bytes,n,&current));
    n=read_file(argv[3],bytes,sizeof(bytes));assert(!ohc_start_trust_policy_verify(bytes,n,&wrong));
    size_t a=read_file(argv[4],oldticket,sizeof(oldticket));
    size_t b=read_file(argv[5],newticket,sizeof(newticket));
    const uint8_t journal[]="synthetic journal";
    assert(ohc_start_trust_maintenance_verify(&old,oldticket,a,journal,sizeof(journal)-1)==OHC_MAINTENANCE_EXPIRED);
    assert(ohc_start_trust_maintenance_verify(&current,newticket,b,journal,sizeof(journal)-1)==OHC_MAINTENANCE_VALID);
    assert(ohc_start_trust_maintenance_verify(&current,oldticket,a,journal,sizeof(journal)-1)==OHC_MAINTENANCE_DENIED);
    assert(ohc_start_trust_maintenance_verify(&old,oldticket,a,(const uint8_t *)"wrong",5)==OHC_MAINTENANCE_DENIED);
    n=read_file(argv[7],bytes,sizeof(bytes));
    assert(ohc_start_trust_preservation_verify(bytes,n,oldticket,a));
    assert(!ohc_start_trust_preservation_verify(bytes,n,newticket,b));
    bytes[48]^=1;
    assert(!ohc_start_trust_preservation_verify(bytes,n,oldticket,a));
    n=read_file(argv[8],bytes,sizeof(bytes));
    assert(!ohc_start_trust_preservation_verify(bytes,n,oldticket,a));
    puts("MAINTENANCE_PRESERVATION_REAL_SIGNATURE_OK");
    oldticket[a-1]^=1;
    assert(ohc_start_trust_maintenance_verify(&old,oldticket,a,journal,sizeof(journal)-1)==OHC_MAINTENANCE_DENIED);
    a=read_file(argv[6],oldticket,sizeof(oldticket));
    assert(ohc_start_trust_maintenance_verify(&old,oldticket,a,journal,sizeof(journal)-1)==OHC_MAINTENANCE_DENIED);
    size_t arm_n=read_file(argv[9],arm_ticket,sizeof(arm_ticket));
    size_t evidence_n=read_file(argv[10],evidence,sizeof(evidence));
    now_ms=220;
    assert(ohc_start_trust_arm_retry_verify(&current,arm_ticket,arm_n,evidence,evidence_n)==OHC_MAINTENANCE_VALID);
    assert(ohc_start_trust_arm_retry_verify(&old,arm_ticket,arm_n,evidence,evidence_n)==OHC_MAINTENANCE_DENIED);
    assert(ohc_start_trust_arm_retry_verify(&current,newticket,b,evidence,evidence_n)==OHC_MAINTENANCE_DENIED);
    assert(ohc_start_trust_arm_retry_verify(&current,arm_ticket,arm_n,evidence,evidence_n-1)==OHC_MAINTENANCE_DENIED);
    evidence[evidence_n-1]^=1;
    assert(ohc_start_trust_arm_retry_verify(&current,arm_ticket,arm_n,evidence,evidence_n)==OHC_MAINTENANCE_DENIED);
    evidence[evidence_n-1]^=1;
    now_ms=340;
    assert(ohc_start_trust_arm_retry_verify(&current,arm_ticket,arm_n,evidence,evidence_n)==OHC_MAINTENANCE_EXPIRED);
    now_ms=220;
    arm_n=read_file(argv[11],arm_ticket,sizeof(arm_ticket));
    evidence_n=read_file(argv[12],evidence,sizeof(evidence));
    assert(ohc_start_trust_arm_retry_verify(&current,arm_ticket,arm_n,evidence,evidence_n)==OHC_MAINTENANCE_DENIED);
    arm_n=read_file(argv[13],arm_ticket,sizeof(arm_ticket));
    evidence_n=read_file(argv[10],evidence,sizeof(evidence));
    assert(ohc_start_trust_arm_retry_verify(&current,arm_ticket,arm_n,evidence,evidence_n)==OHC_MAINTENANCE_DENIED);
    b=read_file(argv[14],newticket,sizeof(newticket));
    evidence_n=read_file(argv[15],evidence,sizeof(evidence));
    now_ms=340;
    assert(ohc_start_trust_post_release_verify(&current,newticket,b,evidence,evidence_n)==OHC_MAINTENANCE_VALID);
    assert(ohc_start_trust_post_release_verify(&old,newticket,b,evidence,evidence_n)==OHC_MAINTENANCE_DENIED);
    assert(ohc_start_trust_post_release_verify(&current,newticket,b,evidence,evidence_n-1)==OHC_MAINTENANCE_DENIED);
    evidence[evidence_n-1]^=1;
    assert(ohc_start_trust_post_release_verify(&current,newticket,b,evidence,evidence_n)==OHC_MAINTENANCE_DENIED);
    evidence[evidence_n-1]^=1;
    now_ms=460;
    assert(ohc_start_trust_post_release_verify(&current,newticket,b,evidence,evidence_n)==OHC_MAINTENANCE_EXPIRED);
    now_ms=340;
    for(int i=16;i<20;i+=2) {
        b=read_file(argv[i],newticket,sizeof(newticket));
        evidence_n=read_file(argv[i+1],evidence,sizeof(evidence));
        assert(ohc_start_trust_post_release_verify(&current,newticket,b,evidence,evidence_n)==OHC_MAINTENANCE_DENIED);
    }
    puts("MAINTENANCE_REAL_SIGNATURES_OK;ARM_RETRY_POLICY_BOOT_HISTORY_AND_BOTH_SIGNATURES");
    puts("POST_RELEASE_REAL_SIGNATURE_CHAIN_OK;POLICY;EXPIRY;BOTH_CONSUMED_TICKETS;FULL_EVIDENCE");
    return 0;
}
'''
        (d / 'migration-probe.c').write_text(migration_probe)
        (d / 'clock-shim.h').write_text('#include <sys/types.h>\n#include <sys/sysctl.h>\n#include <time.h>\n'
            'int fixture_sysctl(const char *,void *,size_t *,void *,size_t);\n'
            'int fixture_clock(clockid_t,struct timespec *);\n'
            '#define sysctlbyname fixture_sysctl\n#define clock_gettime fixture_clock\n')
        run('xcrun', '--sdk', 'macosx', 'clang', *flags, '-include', str(d / 'open-shim.h'),
            '-include', str(d / 'clock-shim.h'), '-c', source, '-o', str(d / 'migration-policy.o'))
        # Keep the normal fixed-path shim linked, although this probe uses verify directly.
        (d / 'migration-open.c').write_text('#include <errno.h>\nint ohc_fixture_policy_open(const char *p,int f)'
            '{(void)p;(void)f;errno=ENOENT;return -1;}\n')
        run('xcrun', '--sdk', 'macosx', 'clang', *flags, str(d / 'migration-probe.c'),
            str(d / 'migration-open.c'), str(d / 'migration-policy.o'), '-framework', 'CoreFoundation',
            '-framework', 'Security', '-o', str(d / 'migration-probe'))
        old_body = bound
        changed_pins = [bytes([role + 10]) * 20 for role in range(1, 8)]
        changed_pins[1] = bytes(20)
        new_body = policy_body(42, changed_pins, config_digest, signed_media, direct_start=True,
                               media_values=media_values, controller_digest=controller)
        journal_hash = hashlib.sha256(b'synthetic journal').digest()
        boot = b'00000000-0000-0000-0000-000000000001'
        def ticket(policy, begin, end, signer=primary, evidence_hash=None, boot_id=boot):
            digest = journal_hash if evidence_hash is None else evidence_hash
            return signed(b'OHCMT001' + hashlib.sha256(policy).digest() + digest + boot_id +
                          begin.to_bytes(8, 'big') + end.to_bytes(8, 'big'), signer)
        payloads = [signed(old_body), signed(new_body), signed(old_body, foreign),
                    ticket(old_body,100,220), ticket(new_body,220,340), ticket(old_body,100,220,foreign)]
        preserve_body = (b'OHCMPS01' + hashlib.sha256(payloads[3]).digest() +
                         bytes(range(32)) + b'ohc-000000000000000000000001\0')
        payloads += [signed(preserve_body), signed(preserve_body, foreign)]
        def arm_evidence(consumed):
            original = b'synthetic journal'
            failed = bytes(4 * 256)  # The storage fixture separately exercises decoding and lineage.
            return (b'OHCARM01' + len(consumed).to_bytes(2, 'big') + len(original).to_bytes(2, 'big') +
                    consumed + original + failed)
        arm = arm_evidence(payloads[3])
        bad_consumed = arm_evidence(payloads[5])
        payloads += [ticket(new_body, 220, 340, evidence_hash=hashlib.sha256(arm).digest()), arm,
                     ticket(new_body, 220, 340, evidence_hash=hashlib.sha256(bad_consumed).digest()), bad_consumed,
                     ticket(new_body, 220, 340, evidence_hash=hashlib.sha256(arm).digest(), boot_id=boot[:-1] + b'2')]
        original = bytes(2 * 256)
        failed_arm = bytes(4 * 256)
        failed_post = bytes(20 * 256)
        def post_evidence(old_signer, arm_signer, arm_boot):
            old = ticket(old_body, 100, 220, signer=old_signer, evidence_hash=hashlib.sha256(original).digest())
            arm_data = (b'OHCARM01' + len(old).to_bytes(2, 'big') + len(original).to_bytes(2, 'big') +
                        old + original + failed_arm)
            used_arm = ticket(new_body, 220, 340, signer=arm_signer, boot_id=arm_boot,
                              evidence_hash=hashlib.sha256(arm_data).digest())
            prefix = b''.join(len(part).to_bytes(2, 'big') for part in (old, used_arm, original, failed_arm))
            return b'OHCPOST1' + prefix + old + used_arm + original + failed_arm + failed_post
        for evidence in (post_evidence(primary, primary, boot),
                         post_evidence(foreign, primary, boot),
                         post_evidence(primary, foreign, boot)):
            payloads.extend((ticket(new_body, 340, 460, evidence_hash=hashlib.sha256(evidence).digest()), evidence))
        paths = []
        for index, payload in enumerate(payloads):
            path = d / ('migration-' + str(index))
            path.write_bytes(payload)
            paths.append(str(path))
        run(str(d / 'migration-probe'), *paths)
        # Exercise the actual journal migration with the same ephemeral signing key.
        owner = ROOT / 'theos/scan-owner'
        fixture = d / 'signed-migration'
        run('xcrun', '--sdk', 'macosx', 'clang', *flags, '-Drenameat=ohc_test_renameat',
            '-Dfsync=ohc_test_fsync', '-Dwrite=ohc_test_write', '-c', str(owner / 'ScanRecoveryJournal.c'), '-o', str(d / 'migration-journal.o'))
        run('xcrun', '--sdk', 'macosx', 'clang', *flags, '-I', str(ROOT / 'scripts'),
            str(ROOT / 'scripts/scan-start-maintenance-security-tests.c'),
            str(d / 'migration-open.c'), str(d / 'migration-policy.o'),
            str(d / 'migration-journal.o'), str(owner / 'ScanRecoveryRecord.c'),
            str(owner / 'ScanNativeRecoveryCandidate.c'), '-framework', 'CoreFoundation',
            '-framework', 'Security', '-o', str(fixture))
        for phase in range(5,15):
            recovery = d / ('recovery-' + str(phase))
            recovery.mkdir(mode=0o700)
            run(str(fixture), 'init', str(recovery))
            original_journal = (recovery / 'active' / 'recovery.journal').read_bytes()
            journal_hash = hashlib.sha256(original_journal).digest()
            paths[3] = str(d / 'journal-old-ticket')
            paths[4] = str(d / 'journal-new-ticket')
            Path(paths[3]).write_bytes(ticket(old_body,100,220))
            Path(paths[4]).write_bytes(ticket(new_body,220,340))
            run(str(fixture), 'migrate', str(recovery), paths[0], paths[1], paths[3], paths[4], str(phase))
            assert (recovery / 'active' / 'recovery.journal').read_bytes() == original_journal
        print('START_TRUST_POLICY_SECURITY_OK;SIGNED_PRESENTATION;SIGNED_RECEIVER_DIGEST;SIGNED_CONTROLLER_MATCH;EXACT_EPOCH;DISTINCT_ROLE_PINS;IPADOS_ARM64_OBJECT;NOT_DEPLOYED')


if __name__ == '__main__':
    main()
