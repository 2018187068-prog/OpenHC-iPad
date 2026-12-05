#!/usr/bin/env python3
"""Prepare the separate issuer stage and verify its offline-signed role policy."""
import argparse
import plistlib
import subprocess
import tempfile
from pathlib import Path

from receipt_identity_policy import HERE, digest, new_file, public_point, require

PACKAGE = 'com.gcbond.openhc-mach-issuer-test'
LABEL = 'com.gcbond.openhc.mach-issuer-test'
APP = 'var/jb/Applications/OpenHCMachIssuerTest.app'
BIN = 'var/jb/usr/libexec/openhc-mach-issuer-test'
SHARE = 'var/jb/usr/share/openhc-mach-issuer-test'
IMAGES = (f'{APP}/OpenHCMachIssuerTest', *(f'{BIN}/{role}' for role in ('issuer', 'launcher', 'guard')))
ARCHIVE = f'{PACKAGE}_0.3.0_iphoneos-arm64.deb'


def metadata():
    info = plistlib.loads((HERE / 'RendezvousApp.plist').read_bytes())
    info.update(CFBundleDisplayName='OpenHC Issuer TEST', CFBundleName='OpenHC Issuer TEST',
                CFBundleExecutable='OpenHCMachIssuerTest', CFBundleIdentifier=PACKAGE,
                CFBundleShortVersionString='0.3.0', CFBundleVersion='1')
    job = dict(Label=LABEL, UserName='mobile', ProgramArguments=['/' + IMAGES[1]],
               RunAtLoad=False, KeepAlive=False, MachServices={LABEL: True})
    control = (HERE / 'RendezvousControl').read_text().replace('0.1.0', '0.3.0')
    control = control.replace('com.gcbond.openhc-mach-port-test', PACKAGE)
    control = control.replace('OpenHC Mach Port Test', 'OpenHC Mach Issuer Test')
    return {f'{APP}/Info.plist': plistlib.dumps(info), f'{SHARE}/{LABEL}.plist': plistlib.dumps(job),
            'DEBIAN/control': control.encode()}


def pins(stage, key):
    hashes = tuple(digest(key, stage / rel) for rel in IMAGES)
    require(len(set(hashes)) == len(IMAGES) and all(any(item) for item in hashes), 'Role pins must be distinct')
    return b'OHCISS01' + b''.join(hashes)


def verify(stage, key, body, signature):
    public_point(key)
    require(body == pins(stage, key) and 8 <= len(signature) <= 72, 'Issuer pin policy mismatch')
    with tempfile.TemporaryDirectory() as tmp:
        sig = Path(tmp) / 'policy.der'
        new_file(sig, signature)
        subprocess.run(['openssl', 'dgst', '-sha256', '-verify', str(key.resolve()), '-signature', str(sig)],
                       input=body, check=True, capture_output=True)


def check_stage(stage, sealed):
    leaves = metadata()
    expected = set(leaves) | set(IMAGES)
    if sealed:
        expected.add(f'{SHARE}/identity.policy')
    paths = tuple(stage.rglob('*'))
    require(all(not path.is_symlink() and (path.is_file() or path.is_dir()) for path in paths),
            'Unexpected stage objects')
    require({path.relative_to(stage).as_posix() for path in paths if path.is_file()} == expected,
            'Unexpected stage leaves')
    for name, data in leaves.items():
        require((stage / name).read_bytes() == data, f'Metadata changed: {name}')


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest='command', required=True)
    for command, extra in (('prepare', ('body',)), ('seal', ('body', 'signature', 'archive')),
                           ('audit-stage', ())):
        sub = commands.add_parser(command)
        for arg in ('stage', 'key', *extra):
            sub.add_argument(arg, type=Path)
    a = parser.parse_args()
    if a.command == 'prepare':
        for name, contents in metadata().items():
            new_file(a.stage / name, contents)
        check_stage(a.stage, False)
        new_file(a.body, pins(a.stage, a.key))
    elif a.command == 'seal':
        require(a.archive.name == ARCHIVE and not a.archive.exists() and not a.archive.is_symlink(),
                'Expected new issuer archive path')
        check_stage(a.stage, False)
        body, sig = a.body.read_bytes(), a.signature.read_bytes()
        verify(a.stage, a.key, body, sig)
        new_file(a.stage / SHARE / 'identity.policy', body + sig)
        for path in (a.stage, *a.stage.rglob('*')):
            path.chmod(0o755 if path.is_dir() or path.relative_to(a.stage).as_posix() in IMAGES else 0o644)
        subprocess.run(['dpkg-deb', '--root-owner-group', '-Zxz', '--build', str(a.stage), str(a.archive)], check=True)
    else:
        check_stage(a.stage, True)
        policy = (a.stage / SHARE / 'identity.policy').read_bytes()
        verify(a.stage, a.key, policy[:88], policy[88:])
        print('ISSUER_ROLE_POLICY_OK')


if __name__ == '__main__':
    main()
