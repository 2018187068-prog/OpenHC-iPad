"""Exercise the fixed Owner START with real POSIX exec and synthetic readiness.

macOS: python3 scripts/scan-fixed-owner-spawn-tests.py --cc 'xcrun --sdk macosx clang'
Windows: python scripts/scan-fixed-owner-spawn-tests.py --cc 'zig cc -target x86_64-linux-musl' --compile-only
No installed executable, service, radio, or device path is used by this runner.
"""
import argparse
import json
import os
from pathlib import Path
import shlex
import subprocess
import tempfile

ROOT = Path(__file__).resolve().parents[1]
OWNER = ROOT / 'theos' / 'scan-owner'
CORE = [OWNER / (name + '.c') for name in (
    'ScanNativeRecoveryCandidate', 'ScanStartRoleIssuer', 'ScanRecoveryJournal',
    'ScanRecoveryRecord', 'ScanPrivateDescriptors', 'ScanLeaseChannel', 'ScanLeaseProtocol',
)]
PROBE = ROOT / 'scripts' / 'scan-fixed-owner-probe.c'
FIXTURE = ROOT / 'scripts' / 'scan-fixed-owner-spawn-tests.c'
CASES = ('on-demand-owner-lost-wait', 'on-demand-owner-lost-wait-stop', 'on-demand-owner', 'on-demand-owner-release', 'on-demand-owner-release-denied', 'success', 'untaken-revoke', 'cancel', 'cancel-before-guard', 'expired', 'issuer-lost', 'binding',
         'wrong-attempt', 'not-ready', 'setup-deadline', 'setup-failure', 'spawn-failure', 'guard-spawn-failure')


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--cc', default=os.environ.get('CC', 'cc'))
    parser.add_argument('--compile-only', action='store_true')
    args = parser.parse_args()
    if os.name != 'posix' and not args.compile_only:
        parser.error('running requires POSIX; use --compile-only with a POSIX target')
    cc = shlex.split(args.cc) + ['-std=c11', '-Wall', '-Wextra', '-Werror', '-pedantic']

    def compile_to(target, files, flags=()):
        subprocess.run(cc + list(flags) + [str(p) for p in files] + ['-o', str(target)],
                       cwd=ROOT, timeout=120, check=True)

    with tempfile.TemporaryDirectory(prefix='ohc-fixed-owner-') as name:
        tmp = Path(name)
        guard, owner, fixture, denied = (tmp / n for n in ('guard', 'owner', 'fixture', 'denied'))
        compile_to(guard, [PROBE], ['-DOHC_FIXED_PROBE_GUARD'])
        compile_to(owner, [PROBE])
        flags = ['-DOHC_GUARD_SPAWN_TEST', '-DOHC_FIXED_POSIX_FIXTURE',
                 '-DOHC_FIXED_FIXTURE_GUARD=' + json.dumps(guard.as_posix()),
                 '-DOHC_FIXED_FIXTURE_OWNER=' + json.dumps(owner.as_posix())]
        compile_to(fixture, [FIXTURE] + CORE, flags)
        compile_to(denied, [FIXTURE, OWNER / 'ScanNativeAuthorityUnavailable.c'] + CORE,
                   flags + ['-DOHC_FIXED_TEST_DENY'])
        print('Fixed Owner POSIX fixture, role probes, and deny provider built with strict flags', flush=True)
        if not args.compile_only:
            subprocess.run([denied], cwd=ROOT, timeout=10, check=True)
            for case in CASES:
                if case == 'spawn-failure':
                    # No fallback and no spawn shim: make the compiled path absent.
                    owner.rename(tmp / 'owner-unused')
                if case == 'guard-spawn-failure':
                    guard.rename(tmp / 'guard-unused')
                subprocess.run([fixture, case], cwd=ROOT, timeout=22, check=True)
        else:
            print('POSIX runtime not executed (compile-only)')


if __name__ == '__main__':
    main()
