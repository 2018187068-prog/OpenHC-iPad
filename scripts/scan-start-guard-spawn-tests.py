#!/usr/bin/env python3
"""Build the current Guard entry and run standalone synthetic POSIX tests."""
import argparse
import os
from pathlib import Path
import shlex
import subprocess
import tempfile

ROOT = Path(__file__).resolve().parents[1]
OWNER = ROOT / 'theos' / 'scan-owner'
COMMON = (
    'ScanStartRoleIssuer', 'ScanNativeRecoveryCandidate', 'ScanPrivateDescriptors',
    'ScanRecoveryRecord', 'ScanRecoveryJournal', 'ScanLeaseProtocol', 'ScanLeaseChannel',
    'ScanRecoveryObserverAdapter', 'ScanRecoveryObserverChannel',
)
CASES = (
    'spawn', 'spawn-fail', 'observer-binding', 'observer-guard', 'observer-timeout',
    'lease-binding', 'destroy', 'expired', 'wrong-pin', 'authority-changed', 'take-once',
    'pins-version', 'pins-size', 'pins-attempt', 'pins-guard', 'pins-binding',
    'pins-expired', 'pins-short', 'pins-trailing', 'pins-open-writer', 'pins-valid',
)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--cc', default=os.environ.get('CC', 'cc'))
    parser.add_argument('--compile-only', action='store_true')
    args = parser.parse_args()
    if os.name != 'posix' and not args.compile_only:
        parser.error('running requires POSIX; use --compile-only with a POSIX target')
    cc = shlex.split(args.cc) + ['-std=c11', '-Wall', '-Wextra', '-Werror', '-pedantic', '-DOHC_GUARD_SPAWN_TEST']
    common = [str(OWNER / f'{source}.c') for source in COMMON]
    with tempfile.TemporaryDirectory(prefix='ohc-guard-spawn-') as temp:
        guard = Path(temp) / 'guard-candidate'
        fixture = Path(temp) / 'spawn-fixture'
        on_demand = Path(temp) / 'guard-on-demand-denied'
        # Link the candidate with the production deny provider. Only the
        # separate test driver supplies the fixture authority and collector.
        subprocess.run(cc + common + [str(OWNER / f'{source}.c') for source in (
            'ScanNativeGuardCandidateMain', 'ScanNativeAuthorityUnavailable', 'ScanNativeFixedCandidate',
            'ScanNativeLease',
        )] + [str(ROOT / 'scripts' / 'owner-configuration-inert-denial.c'), '-o', str(guard)],
                       check=True, cwd=ROOT, timeout=120)
        subprocess.run(cc + common + ['-DOHC_GUARD_ON_DEMAND_CANDIDATE'] +
                       [str(OWNER / f'{source}.c') for source in (
                           'ScanNativeGuardCandidateMain', 'ScanNativeAuthorityUnavailable', 'ScanNativeFixedCandidate',
                           'ScanNativeLease', 'ScanOnDemandFacts', 'ScanOnDemandJournal', 'ScanOnDemandGuard',
                           'ScanOnDemandGuardUnavailable',
                       )] + [str(ROOT / 'scripts' / 'owner-configuration-inert-denial.c'), '-o', str(on_demand)],
                       check=True, cwd=ROOT, timeout=120)
        subprocess.run(cc + common + [str(ROOT / 'scripts' / 'scan-start-guard-spawn-tests.c'),
                                      '-o', str(fixture)], check=True, cwd=ROOT, timeout=120)
        print('Guard candidate and synthetic fixture compiled with strict POSIX flags', flush=True)
        if not args.compile_only:
            bare = subprocess.run([str(guard)], cwd=ROOT, capture_output=True, timeout=5)
            if bare.returncode != 78 or b'DIRECT_EXEC_PROVISION_AUTHORITY_UNAVAILABLE_DENIED' not in bare.stderr:
                raise SystemExit(f'bare Guard exit={bare.returncode}, stderr={bare.stderr!r}')
            denied = subprocess.run([str(fixture), str(on_demand), 'pins-on-demand-unavailable'], cwd=ROOT,
                                    capture_output=True, timeout=15)
            if denied.returncode or b'DIRECT_EXEC_PROVISION_AUTHORITY_UNAVAILABLE_DENIED' not in denied.stderr:
                raise SystemExit(f'on-demand Guard denial exit={denied.returncode}, stderr={denied.stderr!r}')
            print('SCAN_ON_DEMAND_GUARD_EXEC_DENIED;VALID_PINS;NO_OBSERVATION_OR_EFFECTS', flush=True)
            for case in CASES:
                result = subprocess.run([str(fixture), str(guard), case], cwd=ROOT,
                                        capture_output=True, timeout=15)
                print(result.stdout.decode(errors='replace'), end='', flush=True)
                expected = (b'EFFECT_AUTHORITY_UNAVAILABLE_DENIED' if case == 'pins-valid'
                            else b'DIRECT_EXEC_PROVISION_AUTHORITY_UNAVAILABLE_DENIED')
                if result.returncode or (case.startswith('pins-') and expected not in result.stderr):
                    raise SystemExit(f'{case} exit={result.returncode}, stderr={result.stderr!r}')
                if result.stderr:
                    print(result.stderr.decode(errors='replace'), end='', flush=True)


if __name__ == '__main__':
    main()
