"""Verify post-exec final binding with three distinctly signed no-radio roles."""
from pathlib import Path
import re
import subprocess as sp
import sys
import tempfile

ROOT = Path(__file__).resolve().parents[1]
OWNER = ROOT / 'theos/scan-owner'
TEST = ROOT / 'scripts/scan-guard-exec-bootstrap-tests.c'


def main():
    if sys.platform != 'darwin':
        print('SKIP: post-exec PEERTOKEN test requires Darwin')
        return
    with tempfile.TemporaryDirectory(prefix='openhc-guard-exec-') as name:
        d = Path(name)
        roles = [d / role for role in ('ui', 'launcher', 'guard')]
        cc = ('xcrun', '--sdk', 'macosx', 'clang', '-std=c11', '-Wall', '-Wextra', '-Werror', '-pedantic')
        common = [str(OWNER / (unit + '.c')) for unit in (
            'ScanGuardExecBootstrap', 'ScanPrivateStackPeerIdentityDarwin', 'ScanPrivateStackPeerIdentity',
            'ScanStartRoleIssuer', 'ScanPrivateDescriptors', 'ScanNativeRecoveryCandidate',
            'ScanNativeAuthorityUnavailable', 'ScanNativeFixedCandidate', 'ScanRecoveryJournal', 'ScanRecoveryRecord', 'ScanLeaseChannel', 'ScanLeaseProtocol')]
        for exe, extra in zip(roles, (['-DOHC_EXEC_BOOTSTRAP_UI_PROBE'], [], ['-DOHC_EXEC_BOOTSTRAP_GUARD_PROBE'])):
            sp.run([*cc, *extra, str(TEST), *common, '-o', str(exe)], check=True, timeout=60)
            sp.run(['codesign', '--force', '--sign', '-', str(exe)], check=True, timeout=30, capture_output=True)
        hashes = []
        for exe in roles:
            p = sp.run(['codesign', '-d', '--verbose=4', str(exe)], check=True, timeout=30, capture_output=True)
            match = re.findall(rb'^CDHash=([0-9a-f]{40})$', p.stderr, re.M)
            assert len(match) == 1
            hashes.append(bytes.fromhex(match[0].decode()))
        assert len(set(hashes)) == 3
        pins = d / 'pins'
        pins.write_bytes(hashes[0]+bytes(20)+hashes[1]+hashes[2])
        sp.run([roles[1], roles[0], roles[2], pins], check=True, timeout=25)
        sp.run(['xcrun', '--sdk', 'iphoneos', 'clang', '-arch', 'arm64', '-miphoneos-version-min=15.0',
                *cc[4:], '-c', common[0], '-o', str(d / 'ipad.o')], check=True, timeout=60)
        print('GUARD_EXEC_BOOTSTRAP_IPADOS_ARM64_OBJECT_OK;NOT_DEPLOYED')


if __name__ == '__main__':
    main()
