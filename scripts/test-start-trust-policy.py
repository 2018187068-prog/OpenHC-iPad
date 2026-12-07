"""Exercise the fixed Start identity envelope with macOS Security.framework."""
import os
from pathlib import Path
import subprocess as sp
import sys
import tempfile

ROOT = Path(__file__).resolve().parents[1]
MODULES = ROOT / 'theos/mach-receipt-candidate'
sys.path.insert(0, str(MODULES))
from start_trust_policy import audit_verifier_pin, header, policy_body  # noqa: E402

PROBE = r'''
#include "StartTrustPolicy.h"
#include <assert.h>
#include <stdio.h>
#include <string.h>
int main(int argc,char **argv) {
    assert(argc>=3);
    for(int i=1;i<argc;i++) {
        uint8_t bytes[OHC_START_POLICY_MAX_SIZE+1];
        FILE *fp=fopen(argv[i],"rb");assert(fp);
        size_t used=fread(bytes,1,sizeof(bytes),fp);
        assert(!ferror(fp) && !fclose(fp));
        ohc_start_trust_policy out;
        memset(&out,255,sizeof(out));
        assert(ohc_start_trust_policy_verify(bytes,used,&out)==(i<=4));
        if(i<=4) {
            assert(ohc_start_trust_policy_has_receiver_config(&out)==(i>=2));
            for(size_t b=0;b<OHC_START_CONFIG_DIGEST_SIZE;b++)
                assert(out.receiver_config_digest[b]==(i>=2?0xA5:0));
            assert(out.video_width==(i>=3?1280:0) && out.video_height==(i>=3?720:0));
            for(size_t b=0;b<32;b++) {
                assert(out.media_peer[b]==(i>=3?0x33:0));
                assert(out.media_profile[b]==(i>=3?0x44:0));
            }
            assert(out.epoch==42);
            for(size_t role=0;role<OHC_START_ROLE_COUNT;role++)
                for(size_t b=0;b<OHC_START_CDHASH_SIZE;b++)assert(out.hash[role][b]==(uint8_t)((i==4 && role==OHC_START_ISSUER)?0:role+1));
        } else {
            assert(!out.epoch && !ohc_start_trust_policy_has_receiver_config(&out));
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
        flags = ('-std=c11', '-Wall', '-Wextra', '-Werror', '-pedantic', '-I', str(d), '-I', str(MODULES))
        source = str(MODULES / 'StartTrustPolicy.c')
        run('xcrun', '--sdk', 'macosx', 'clang', *flags, source, str(d / 'probe.c'), '-framework',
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
        inputs = []
        for pos, payload in enumerate([valid, configured_signed, sealed, signed(direct)] + invalid):
            path = d / str(pos)
            path.write_bytes(payload)
            inputs.append(str(path))
        run(str(d / 'probe'), *inputs)
        print('START_TRUST_POLICY_SECURITY_OK;SIGNED_PRESENTATION;SIGNED_RECEIVER_DIGEST;EXACT_EPOCH;DISTINCT_ROLE_PINS;IPADOS_ARM64_OBJECT;NOT_DEPLOYED')


if __name__ == '__main__':
    main()
