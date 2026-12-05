#!/usr/bin/env python3
"""Offline receipt policy format and exact signed-binary pin audit."""
import argparse
import base64
import os
from pathlib import Path
import plistlib
import re
import subprocess
import tempfile

HERE = Path(__file__).resolve().parent
APP = 'var/jb/Applications/OpenHCMachPortTest.app/OpenHCMachPortTest'
RESPONDER = 'var/jb/usr/libexec/openhc-mach-port-test/responder'
POLICY = 'var/jb/usr/share/openhc-mach-port-test/identity.policy'
DEB = 'com.gcbond.openhc-mach-port-test_0.2.0_iphoneos-arm64.deb'
CANCEL_DEB = DEB.replace('0.2.0', '0.2.1')
TAG = b'OHCRCP01'
P256_SPKI = bytes.fromhex('3059301306072a8648ce3d020106082a8648ce3d030107034200')


def require(condition, reason):
    if not condition:
        raise ValueError(reason)


def new_file(path, data):
    with path.open('xb') as out:
        out.write(data)


def public_point(key):
    match = re.fullmatch(rb'-----BEGIN PUBLIC KEY-----\s+([A-Za-z0-9+/=\s]+)-----END PUBLIC KEY-----\s*',
                         key.read_bytes())
    require(match, 'Expected PEM SubjectPublicKeyInfo')
    der = base64.b64decode(b''.join(match[1].split()), validate=True)
    require(len(der) == len(P256_SPKI) + 65 and der.startswith(P256_SPKI + b'\x04'),
            'Expected uncompressed P-256 public key')
    return der[len(P256_SPKI):]


def digest(key, binary):
    require(public_point(key) in binary.read_bytes(), f'Missing embedded policy key in {binary.name}')
    ldid = os.environ['CANDIDATE_LDID']
    result = subprocess.run([ldid, '-h', str(binary)], check=True, capture_output=True, text=True)
    hashes = re.findall(r'^CDHash=([a-f0-9]{40})$', result.stdout + '\n' + result.stderr, re.M)
    require(len(hashes) == 1, f'Expected exact signed arm64 CDHash in {binary.name}')
    return bytes.fromhex(hashes[0])


def pins(app, responder):
    require(len(app) == len(responder) == 20 and app != responder and any(app) and any(responder),
            'Expected distinct, nonzero role CDHashes')
    return TAG + app + responder


def verify(key, body, sig, expected):
    public_point(key)
    require(len(body) == 48 and body == expected and 8 <= len(sig) <= 72, 'Pin body or signature length mismatch')
    with tempfile.TemporaryDirectory() as tmp:
        signature = Path(tmp) / 'signature.der'
        signature.write_bytes(sig)
        subprocess.run(['openssl', 'dgst', '-sha256', '-verify', str(key.resolve()),
                        '-signature', str(signature)], input=body, check=True, capture_output=True)


def metadata(cancel=False):
    info = plistlib.loads((HERE / 'RendezvousApp.plist').read_bytes())
    info.update(CFBundleDisplayName='OpenHC Receipt TEST', CFBundleName='OpenHC Mach Receipt Test',
                CFBundleShortVersionString='0.2.0', CFBundleVersion='3')
    if cancel:
        info.update(CFBundleDisplayName='OpenHC Cancel TEST', CFBundleShortVersionString='0.2.1', CFBundleVersion='4')
    control = (HERE / 'RendezvousControl').read_text().replace('Version: 0.1.0',
                                                              'Version: ' + info['CFBundleShortVersionString'])
    return plistlib.dumps(info), control.encode()


def stage_pins(key, stage):
    return pins(digest(key, stage / APP), digest(key, stage / RESPONDER))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    entries = parser.add_subparsers(dest='command', required=True)
    for command, args in {
        'header': ('key', 'output'), 'metadata': ('stage',), 'prepare': ('key', 'stage', 'output'),
        'seal': ('key', 'stage', 'body', 'signature', 'archive'), 'audit': ('key', 'binary_dir'),
    }.items():
        sub = entries.add_parser(command)
        for arg in args:
            sub.add_argument(arg, type=Path)
        if command == 'metadata':
            group = sub.add_mutually_exclusive_group()
            group.add_argument('--identity', action='store_true')
            group.add_argument('--cancel', action='store_true')
    a = parser.parse_args()
    if a.command == 'header':
        point = ', '.join(hex(b) for b in public_point(a.key))
        new_file(a.output, f'static const unsigned char ohc_receipt_public_key[65] = {{ {point} }};\n'.encode())
    elif a.command == 'metadata':
        appinfo, control = metadata(a.cancel)
        new_file((a.stage / APP).with_name('Info.plist'), appinfo)
        new_file(a.stage / 'DEBIAN/control', control)
    elif a.command == 'prepare':
        new_file(a.output, stage_pins(a.key, a.stage))
    elif a.command == 'seal':
        require(a.archive.name in (DEB, CANCEL_DEB) and not os.path.lexists(a.archive), 'Expected new identity DEB path')
        expected_info, expected_control = metadata(a.archive.name == CANCEL_DEB)
        require((a.stage / APP).with_name('Info.plist').read_bytes() == expected_info and
                (a.stage / 'DEBIAN/control').read_bytes() == expected_control, 'Stage mode does not match archive')
        body = a.body.read_bytes()
        sig = a.signature.read_bytes()
        verify(a.key, body, sig, stage_pins(a.key, a.stage))
        new_file(a.stage / POLICY, body + sig)
        (a.stage / POLICY).chmod(0o644)
        subprocess.run(['dpkg-deb', '--root-owner-group', '-Zxz', '--build', str(a.stage), str(a.archive)], check=True)
    else:
        policy = (a.binary_dir / 'identity.policy').read_bytes()
        hashes = [digest(a.key, a.binary_dir / Path(binary).name) for binary in (APP, RESPONDER)]
        verify(a.key, policy[:48], policy[48:], pins(*hashes))
        print('IDENTITY_SIGNED_POLICY_AND_EXACT_ROLE_PINS_OK')


if __name__ == '__main__':
    main()
