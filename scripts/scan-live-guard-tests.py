#!/usr/bin/env python3
"""Run the actual Guard entry under an inert, separate-link provider on POSIX."""
import argparse
import json
import os
from pathlib import Path
import shlex
import subprocess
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
         'old-journal', 'foreground-cancel', 'foreground-wrong-pin', 'foreground-cancel-during-sample')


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
        compile_to(owner, ('ScanLeaseChannel', 'ScanLeaseProtocol'), ['-DOHC_LIVE_GUARD_OWNER'])
        # Driver does not link fixed executor/issuer code or hold effect authority.
        compile_to(driver, ('ScanRecoveryObserverChannel', 'ScanRecoveryObserverAdapter',
                            'ScanRecoveryRecord', 'ScanRecoveryJournal', 'ScanLeaseChannel',
                            'ScanLeaseProtocol', 'ScanNativeRecoveryCandidate',
                            'ScanNativeFixedCandidate', 'ScanNativeAuthorityUnavailable',
                            'ScanStartRoleIssuer', 'ScanPrivateDescriptors', 'ScanGuardForegroundHandoff'))
        compile_to(guard, CORE + ('ScanNativeGuardCandidateMain', 'ScanNativeFixedCandidate', 'ScanNativeLease',
                                  'ScanGuardForegroundHandoff'),
                   ['-DOHC_GUARD_SPAWN_TEST', '-DOHC_FIXED_POSIX_FIXTURE', '-DOHC_LIVE_GUARD_PROVIDER',
                    '-DOHC_GUARD_FOREGROUND_FIXTURE',
                    '-DOHC_FIXED_FIXTURE_GUARD=' + json.dumps(guard.as_posix()),
                    '-DOHC_FIXED_FIXTURE_OWNER=' + json.dumps(owner.as_posix())])
        print('Actual Guard entry and separately linked inert lifecycle fixture built', flush=True)
        if args.compile_only:
            print('POSIX runtime not executed (compile-only)')
        else:
            for case in CASES:
                storage = temp / case
                storage.mkdir(mode=0o700)
                subprocess.run([driver, guard, storage, case], cwd=ROOT, timeout=20, check=True)


if __name__ == '__main__':
    main()
