"""Compile and run the on-demand observation policy with no native effects."""
import argparse
import json
import os
from pathlib import Path
import shutil
import shlex
import subprocess
import tempfile


COMMON = ('ScanOnDemandFacts', 'ScanOnDemandJournal', 'ScanRecoveryJournal',
          'ScanRecoveryRecord', 'ScanNativeRecoveryCandidate', 'ScanPrivateStackSessionCreate',
          'ScanRecoveryObserverChannel', 'ScanLeaseChannel', 'ScanLeaseProtocol')


def fixed_owner_fixture(root, owner, compiler, temp, compile_only=False):
    cflags = ['-std=c11', '-Wall', '-Wextra', '-Werror', '-pedantic']
    flags = ['-DOHC_GUARD_SPAWN_TEST', '-DOHC_GUARD_ON_DEMAND_CANDIDATE', '-DOHC_GUARD_DIRECT_OWNER',
             '-DOHC_GUARD_FOREGROUND_HANDOFF', '-DOHC_ON_DEMAND_FOREGROUND_EXEC_FIXTURE',
             '-DOHC_ON_DEMAND_FIXED_OWNER_EXEC_FIXTURE', '-DOHC_GUARD_PRIVATE_OWNER_RELEASE']
    guard, probe, fixture = (Path(temp) / name for name in ('fixed-guard.o', 'fixed-owner-probe', 'fixed-owner-exec'))

    def compile_to(target, files, extra=()):
        subprocess.run([*compiler, *cflags, *extra, *(str(f) for f in files), '-o', str(target)],
                       cwd=root, check=True, timeout=120)

    compile_to(probe, ['scripts/scan-on-demand-fixed-owner-probe.c',
                       owner / 'ScanLeaseChannel.c', owner / 'ScanLeaseProtocol.c'])
    compile_to(guard, [owner / 'ScanNativeGuardCandidateMain.c'],
               [*flags, '-Dmain=ohc_on_demand_guard_entry', '-c'])
    compile_to(fixture, ['scripts/scan-on-demand-exec-tests.c', guard,
                         *(owner / (name + '.c') for name in (*COMMON, 'ScanOnDemandGuard',
                           'ScanPrivateStackEndpoint', 'ScanPrivateStackChild', 'ScanPrivateStackGuardChannel',
                           'ScanPrivateStackObservation', 'ScanNativeLease', 'ScanPrivateDescriptors',
                           'ScanStartRoleIssuer', 'ScanGuardForegroundHandoff', 'ScanNativeFixedCandidate'))],
               [*flags, '-DOHC_FIXED_POSIX_FIXTURE',
                '-DOHC_FIXED_FIXTURE_OWNER=' + json.dumps(probe.as_posix()),
                '-DOHC_FIXED_FIXTURE_GUARD="/not-installed/openhc-fixture-guard"'])
    if not compile_only:
        subprocess.run([str(fixture)], check=True, timeout=25)
    else:
        print('Direct Guard to fixed Owner fixture built; POSIX runtime not executed')


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--cc')
    parser.add_argument('--compile-fixed-owner-only', action='store_true')
    parser.add_argument('--independent-wiring-only', action='store_true',
                        help='Run independent custody/recovery fixtures; explicitly leave vendor daemon integration unverified')
    args = parser.parse_args()
    root = Path(__file__).resolve().parents[1]
    owner = Path('theos/scan-owner')
    compiler = ['zig', 'cc'] if os.name == 'nt' and shutil.which('zig') else ['cc']
    if args.cc:
        compiler = shlex.split(args.cc)
    with tempfile.TemporaryDirectory(prefix='scan-on-demand-facts-') as temp:
        if args.compile_fixed_owner_only:
            fixed_owner_fixture(root, owner, compiler, temp, compile_only=True)
            return
        fixture = Path(temp) / ('fixture.exe' if os.name == 'nt' else 'fixture')
        subprocess.run([
            *compiler, '-std=c11', '-Wall', '-Wextra', '-Werror', '-pedantic',
            'scripts/scan-on-demand-facts-tests.c',
            str(owner / 'ScanOnDemandFacts.c'),
            str(owner / 'ScanRecoveryRecord.c'),
            str(owner / 'ScanNativeRecoveryCandidate.c'),
            str(owner / 'ScanNativeAuthorityUnavailable.c'),
            '-o', str(fixture),
        ], cwd=root, check=True, timeout=120)
        subprocess.run([str(fixture)], check=True, timeout=10)
        if os.name == 'posix':
            common = COMMON
            for kind, extra in [('journal', ()), ('guard', ('ScanOnDemandGuard', 'ScanPrivateStackEndpoint', 'ScanPrivateStackChild', 'ScanPrivateStackGuardChannel', 'ScanPrivateStackObservation', 'ScanPrivateDescriptors'))]:
                output = Path(temp) / kind
                subprocess.run([
                    *compiler, '-std=c11', '-Wall', '-Wextra', '-Werror', '-pedantic',
                    f'scripts/scan-on-demand-{kind}-tests.c',
                    *(str(owner / (name + '.c')) for name in (*common, *extra)),
                    '-o', str(output),
                ], cwd=root, check=True, timeout=120)
                subprocess.run([str(output)], check=True, timeout=20)
            endpoint = Path(temp) / 'endpoint'
            subprocess.run([
                *compiler, '-std=c11', '-Wall', '-Wextra', '-Werror', '-pedantic',
                'scripts/scan-private-stack-endpoint-tests.c',
                str(owner / 'ScanPrivateStackEndpoint.c'),
                str(owner / 'ScanPrivateStackObservation.c'), '-o', str(endpoint),
            ], cwd=root, check=True, timeout=120)
            subprocess.run([str(endpoint)], check=True, timeout=20)
            guard_entry = Path(temp) / 'guard-entry.o'
            subprocess.run([
                *compiler, '-std=c11', '-Wall', '-Wextra', '-Werror', '-pedantic',
                '-DOHC_GUARD_SPAWN_TEST', '-DOHC_GUARD_ON_DEMAND_CANDIDATE',
                '-Dmain=ohc_on_demand_guard_entry', '-c',
                str(owner / 'ScanNativeGuardCandidateMain.c'), '-o', str(guard_entry),
            ], cwd=root, check=True, timeout=120)
            executable = Path(temp) / 'exec-fixture'
            subprocess.run([
                *compiler, '-std=c11', '-Wall', '-Wextra', '-Werror', '-pedantic',
                'scripts/scan-on-demand-exec-tests.c', str(guard_entry),
                *(str(owner / (name + '.c')) for name in (*common,
                    'ScanOnDemandGuard', 'ScanPrivateStackEndpoint', 'ScanPrivateStackChild',
                    'ScanPrivateStackGuardChannel', 'ScanPrivateStackObservation',
                    'ScanNativeLease', 'ScanPrivateDescriptors', 'ScanStartRoleIssuer')),
                '-o', str(executable),
            ], cwd=root, check=True, timeout=120)
            subprocess.run([str(executable)], check=True, timeout=25)
            foreground_guard = Path(temp) / 'foreground-guard-entry.o'
            foreground_flags = ['-DOHC_GUARD_ON_DEMAND_CANDIDATE', '-DOHC_GUARD_FOREGROUND_HANDOFF',
                                '-DOHC_ON_DEMAND_FOREGROUND_EXEC_FIXTURE']
            cflags = ['-std=c11', '-Wall', '-Wextra', '-Werror', '-pedantic']
            subprocess.run([
                *compiler, *cflags, *foreground_flags, '-DOHC_GUARD_SPAWN_TEST',
                '-Dmain=ohc_on_demand_guard_entry', '-c',
                str(owner / 'ScanNativeGuardCandidateMain.c'), '-o', str(foreground_guard),
            ], cwd=root, check=True, timeout=120)
            foreground_fixture = Path(temp) / 'foreground-exec-fixture'
            subprocess.run([
                *compiler, *cflags, *foreground_flags,
                'scripts/scan-on-demand-exec-tests.c', str(foreground_guard),
                *(str(owner / (name + '.c')) for name in (*common,
                    'ScanOnDemandGuard', 'ScanPrivateStackEndpoint', 'ScanPrivateStackChild',
                    'ScanPrivateStackGuardChannel', 'ScanPrivateStackObservation',
                    'ScanNativeLease', 'ScanPrivateDescriptors', 'ScanStartRoleIssuer',
                    'ScanGuardForegroundHandoff')),
                '-o', str(foreground_fixture),
            ], cwd=root, check=True, timeout=120)
            subprocess.run([str(foreground_fixture)], check=True, timeout=25)
            fixed_owner_fixture(root, owner, compiler, temp)
            if args.independent_wiring_only:
                print('P1_INDEPENDENT_WIRING_ONLY;VENDOR_DAEMON_INTEGRATION_NOT_RUN;NO_DEVICE_ACCEPTANCE')
                return
            vendor = Path('vendor/btstack-personal')
            includes = [owner, vendor / 'src', vendor / 'port/ios',
                        vendor / 'platform/daemon/src', vendor / 'platform/posix']
            vendor_sources = [Path('scripts/scan-private-stack-state-server-tests.c')]
            vendor_sources.extend(vendor / name for name in [
                'src/btstack_linked_list.c', 'src/btstack_util.c', 'src/btstack_run_loop.c',
                'src/btstack_run_loop_base.c', 'platform/posix/btstack_run_loop_posix.c', 'src/hci_dump.c'])
            vendor_objects = []
            for index, source in enumerate(vendor_sources):
                output = Path(temp) / f'state-server-{index}.o'
                subprocess.run([
                    *compiler, '-std=c11', '-DHAVE_UNIX_SOCKETS',
                    *('-I' + str(path) for path in includes),
                    '-c', str(source), '-o', str(output),
                ], cwd=root, check=True, timeout=120)
                vendor_objects.append(str(output))
            target_executable = Path(temp) / 'target-exec-fixture'
            subprocess.run([
                *compiler, '-std=c11', '-Wall', '-Wextra', '-Werror', '-pedantic',
                '-DOHC_TARGET_RECOVERY_TEST_LINK',
                'scripts/scan-on-demand-target-exec-tests.c', str(guard_entry), *vendor_objects,
                str(owner / 'ScanPrivateStackClientAdmission.c'),
                str(owner / 'ScanPrivateStackPeerIdentity.c'),
                str(owner / 'ScanPrivateStackPeerIdentityDarwin.c'),
                str(owner / 'ScanPrivateStackChildIdentity.c'),
                str(owner / 'ScanPrivateStackLifecycle.c'),
                str(owner / 'ScanPrivateStackPeerRoles.c'),
                str(owner / 'ScanPrivateStackDaemonAdmission.c'),
                str(owner / 'ScanPrivateStackOwnerChannel.c'),
                *([str(owner / 'ScanOwnerExecRelease.c')] if os.uname().sysname == 'Darwin' else []),
                *(str(owner / (name + '.c')) for name in (*common,
                    'ScanOnDemandGuard', 'ScanPrivateStackEndpoint', 'ScanPrivateStackChild',
                    'ScanPrivateStackGuardChannel', 'ScanPrivateStackObservation',
                    'ScanNativeLease', 'ScanPrivateDescriptors', 'ScanStartRoleIssuer',
                    'ScanTargetRecoveryFacts')),
                '-o', str(target_executable),
            ], cwd=root, check=True, timeout=120)
            subprocess.run([str(target_executable)], check=True, timeout=25)


if __name__ == '__main__':
    main()
