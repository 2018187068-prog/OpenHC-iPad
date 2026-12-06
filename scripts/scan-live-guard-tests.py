#!/usr/bin/env python3
"""Run the actual Guard entry under an inert, separate-link provider on POSIX."""
import argparse
import json
import os
from pathlib import Path
import shlex
import subprocess
import sys
import tempfile

ROOT = Path(__file__).resolve().parents[1]
OWNER = ROOT / 'theos' / 'scan-owner'
FIXTURE = ROOT / 'scripts' / 'scan-live-guard-tests.c'
RIGHTS = ROOT / 'theos' / 'mach-receipt-candidate' / 'IssuerLease.c'
CORE = ('ScanNativeRecoveryCandidate', 'ScanStartRoleIssuer', 'ScanRecoveryJournal',
        'ScanRecoveryRecord', 'ScanPrivateDescriptors', 'ScanLeaseChannel', 'ScanLeaseProtocol',
        'ScanRecoveryObserverChannel', 'ScanRecoveryObserverAdapter')
CASES = ('lease-eof', 'lease-stop', 'missing-prearm', 'wrong-observer-binding', 'stale-final',
         'missing-final', 'wrong-attempt', 'missing-custody', 'wrong-custody', 'wrong-config',
         'old-journal', 'foreground-missing', 'foreground-owner-swapped', 'foreground-cancel', 'foreground-wrong-pin', 'foreground-cancel-during-sample')


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--cc', default=os.environ.get('CC', 'cc'))
    parser.add_argument('--compile-only', action='store_true')
    args = parser.parse_args()
    if os.name != 'posix' and not args.compile_only:
        parser.error('running requires POSIX; use --compile-only with a POSIX target')
    cc = shlex.split(args.cc) + ['-std=c11', '-Wall', '-Wextra', '-Werror', '-pedantic']

    def compile_to(target, names, flags=()):
        sources = [str(OWNER / f'{name}.c') for name in names]
        if target.name != 'owner':
            sources.append(str(RIGHTS))
        subprocess.run(cc + list(flags) + sources + [str(FIXTURE), '-o', str(target)],
                       cwd=ROOT, timeout=120, check=True)

    with tempfile.TemporaryDirectory(prefix='ohc-live-guard-') as name:
        temp = Path(name)
        guard, owner, driver = (temp / n for n in ('guard', 'owner', 'driver'))
        compile_to(owner, ('ScanLeaseChannel', 'ScanLeaseProtocol'), ['-DOHC_LIVE_GUARD_OWNER', '-DOPENHC_SCAN_OWNER_PROCESS_TEST'])
        driver_core = ('ScanRecoveryObserverChannel', 'ScanRecoveryObserverAdapter',
                       'ScanRecoveryRecord', 'ScanRecoveryJournal', 'ScanLeaseChannel',
                       'ScanLeaseProtocol', 'ScanNativeRecoveryCandidate', 'ScanStartRoleIssuer',
                       'ScanPrivateDescriptors', 'ScanGuardForegroundHandoff')
        mach = sys.platform == 'darwin' or (args.compile_only and 'macos' in args.cc)
        if mach:
            mach_flags = ['-DOHC_LIVE_GUARD_MACH_DRIVER', '-DOHC_OWNER_GRANT_GUARD_HANDOFF',
                          '-DOHC_FIXED_OWNER_GRANT', '-DOPENHC_MACH_OWNER_SESSION',
                          '-DOPENHC_MACH_OWNER_FIXTURE']
            mach_sources = [RIGHTS.with_name(name + '.c') for name in
                            ('MachReceipt', 'OwnerSessionReply', 'OwnerSessionGrant')]
            launcher_foreground = OWNER / 'ScanFixedLauncherForeground.c'
            sources = [OWNER / (name + '.c') for name in driver_core] + [FIXTURE, RIGHTS, launcher_foreground] + mach_sources
            objects = []
            for source in sources:
                identity = ['-DOPENHC_MACH_RENDEZVOUS_IDENTITY'] if source in (FIXTURE, launcher_foreground, mach_sources[-1]) else []
                obj = temp / (source.stem + '.o')
                subprocess.run(cc + mach_flags + identity + ['-c', str(source), '-o', str(obj)],
                               cwd=ROOT, timeout=120, check=True)
                objects.append(str(obj))
            subprocess.run(cc + objects + ['-o', str(driver)], cwd=ROOT, timeout=120, check=True)
        else:
            compile_to(driver, driver_core + ('ScanNativeFixedCandidate', 'ScanNativeAuthorityUnavailable'))
        strict_guard = temp / 'guard-with-required-foreground'
        guard_core = CORE + ('ScanNativeGuardCandidateMain', 'ScanNativeFixedCandidate', 'ScanNativeLease',
                             'ScanGuardForegroundHandoff')
        direct_guard = temp / 'guard-direct-owner'
        for executable in (guard, strict_guard, direct_guard):
            flags = ['-DOHC_GUARD_SPAWN_TEST', '-DOHC_FIXED_POSIX_FIXTURE', '-DOHC_LIVE_GUARD_PROVIDER',
                     '-DOHC_GUARD_FOREGROUND_HANDOFF',
                     '-DOHC_FIXED_FIXTURE_GUARD=' + json.dumps(executable.as_posix()),
                     '-DOHC_FIXED_FIXTURE_OWNER=' + json.dumps(owner.as_posix())]
            if executable == guard:
                flags.append('-DOHC_GUARD_FOREGROUND_FIXTURE')
            if executable == direct_guard:
                flags.append('-DOHC_GUARD_DIRECT_OWNER')
            compile_to(executable, guard_core, flags)
        print('Actual Guard entry and separately linked inert lifecycle fixture built', flush=True)
        if args.compile_only:
            print('POSIX runtime not executed (compile-only)')
        else:
            cases = (('foreground-mach',) if mach else ()) + CASES
            for case in cases:
                storage = temp / case
                storage.mkdir(mode=0o700)
                executable = strict_guard if case.startswith('foreground-') else guard
                if case in ('foreground-mach', 'foreground-owner-swapped'):
                    executable = direct_guard
                subprocess.run([driver, executable, storage, case], cwd=storage, timeout=20, check=True)


if __name__ == '__main__':
    main()
