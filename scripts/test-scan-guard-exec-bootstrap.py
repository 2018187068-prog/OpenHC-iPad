"""Verify post-exec final binding with four distinctly signed no-radio roles."""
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
        roles = [d / role for role in ('ui', 'launcher', 'guard', 'observer')]
        cc = ('xcrun', '--sdk', 'macosx', 'clang', '-std=c11', '-Wall', '-Wextra', '-Werror', '-pedantic')
        common = [str(OWNER / (unit + '.c')) for unit in (
            'ScanGuardExecBootstrap', 'ScanGuardExecCustody', 'ScanPrivateStackPeerIdentityDarwin', 'ScanPrivateStackPeerIdentity',
            'ScanStartRoleIssuer', 'ScanPrivateDescriptors', 'ScanNativeRecoveryCandidate', 'ScanGuardForegroundHandoff',
            'ScanNativeAuthorityUnavailable', 'ScanNativeFixedCandidate', 'ScanRecoveryJournal', 'ScanRecoveryRecord', 'ScanLeaseChannel', 'ScanLeaseProtocol')]
        for exe, extra in zip(roles, (['-DOHC_EXEC_BOOTSTRAP_UI_PROBE'], [], ['-DOHC_EXEC_BOOTSTRAP_GUARD_PROBE'], ['-DOHC_EXEC_BOOTSTRAP_OBSERVER_PROBE'])):
            sp.run([*cc, *extra, '-DOHC_EXEC_CUSTODY_TEST_TRACE', str(TEST), *common, '-o', str(exe)], check=True, timeout=60)
            sp.run(['codesign', '--force', '--sign', '-', str(exe)], check=True, timeout=30, capture_output=True)
        hashes = []
        for exe in roles:
            p = sp.run(['codesign', '-d', '--verbose=4', str(exe)], check=True, timeout=30, capture_output=True)
            match = re.findall(rb'^CDHash=([0-9a-f]{40})$', p.stderr, re.M)
            assert len(match) == 1
            hashes.append(bytes.fromhex(match[0].decode()))
        assert len(set(hashes)) == 4
        pins = d / 'pins'
        pins.write_bytes(hashes[0]+bytes(20)+hashes[1]+hashes[2]+bytes(20)+hashes[3])
        sp.run([roles[1], roles[0], roles[2], roles[3], pins], check=True, timeout=25)
        ipad = ('xcrun', '--sdk', 'iphoneos', 'clang', '-arch', 'arm64', '-miphoneos-version-min=15.0', *cc[4:])
        for source in common[:2]:
            sp.run([*ipad, '-c', source, '-o', str(d / (Path(source).stem + '.o'))], check=True, timeout=60)
        definitions = ['-D' + name for name in ('OHC_GUARD_ON_DEMAND_CANDIDATE', 'OHC_GUARD_DIRECT_OWNER',
                       'OHC_GUARD_FOREGROUND_HANDOFF', 'OHC_GUARD_PRIVATE_OWNER_RELEASE', 'OHC_GUARD_EXEC_CUSTODY',
                       'OHC_GUARD_PRIVATE_STACK_EXEC')]
        sp.run([*ipad, *definitions, '-c', str(OWNER / 'ScanNativeGuardCandidateMain.c'),
                '-o', str(d / 'ipad-guard.o')], check=True, timeout=60)
        # Compile both sides of the production-selected exec configuration ABI
        # here so an iPad SDK failure appears before the framework rebuild.
        for role, flags, sources in (
            ('guard', [*definitions, '-DOHC_START_GUARD_ROLES'], ['ScanOwnerExecRelease', 'ScanDeviceGuardCustody']),
            ('guard-backend', definitions, ['ScanOnDemandGuardUnavailable']),
            ('daemon-policy', ['-DOHC_START_BTDAEMON_POLICY'], ['ScanPrivateStackDaemonProvisionUnavailable', 'ScanPrivateStackIssuer']),
            ('launcher', ['-D' + flag for flag in ('OHC_FIXED_LAUNCHER_EXEC_CUSTODY', 'OHC_FIXED_LAUNCHER_FOREGROUND',
                 'OHC_FIXED_OWNER_GRANT', 'OHC_OWNER_GRANT_GUARD_HANDOFF', 'OPENHC_MACH_OWNER_SESSION',
                 'OPENHC_MACH_RENDEZVOUS_IDENTITY', 'OPENHC_MACH_RENDEZVOUS_RESPONDER')],
                 ['ScanFixedLauncherCustody', 'ScanPrivateStackIssuerLaunch']),
            ('observer', [], ['ScanStartObserverMain', 'ScanDevicePrivateStackRoot', 'ScanStartObserver']),
            ('owner', ['-DOHC_OWNER_EXEC_IMPORT'], ['ScanOwnerExecRelease', 'ScanDeviceOwnerCustody']),
        ):
            for source in sources:
                sp.run([*ipad, '-DOHC_OWNER_EXEC_CONFIG_CUSTODY', *flags, '-c', str(OWNER / (source + '.c')),
                        '-o', str(d / f'ipad-{role}-{source}.o')], check=True, timeout=60)
        print('GUARD_EXEC_BOOTSTRAP_IPADOS_ARM64_OBJECT_OK;NOT_DEPLOYED')


if __name__ == '__main__':
    main()
