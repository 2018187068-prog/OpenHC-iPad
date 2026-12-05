"""Fixed-launcher foreground custody fixture; no installed paths or services.

Darwin execute: python3 scripts/scan-fixed-foreground-tests.py
Windows strict Darwin compile (no execution): python scripts/scan-fixed-foreground-tests.py --compile-only
"""
import argparse
import json
from pathlib import Path
import shlex
import subprocess
import sys
import tempfile

ROOT = Path(__file__).resolve().parents[1]
OWNER = ROOT / 'theos' / 'scan-owner'
MACH = ROOT / 'theos' / 'mach-receipt-candidate'
CORE = [OWNER / (name + '.c') for name in (
    'ScanNativeRecoveryCandidate', 'ScanStartRoleIssuer', 'ScanRecoveryJournal',
    'ScanRecoveryRecord', 'ScanPrivateDescriptors', 'ScanLeaseChannel', 'ScanLeaseProtocol',
    'ScanRecoveryObserverAdapter',
)]
PROBE = ROOT / 'scripts' / 'scan-fixed-owner-probe.c'
FIXTURE = ROOT / 'scripts' / 'scan-fixed-foreground-tests.c'
CASES = ('success', 'missing', 'stale', 'stop', 'timeout', 'child-exit')


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--cc', help='Darwin compiler command')
    parser.add_argument('--compile-only', action='store_true')
    args = parser.parse_args()
    if sys.platform != 'darwin' and not args.compile_only:
        parser.error('execution requires Darwin')
    cc = shlex.split(args.cc or ('zig cc -target aarch64-macos' if args.compile_only else
                                 'xcrun --sdk macosx clang'))
    cc += ['-std=c11', '-Wall', '-Wextra', '-Werror', '-pedantic']

    with tempfile.TemporaryDirectory(prefix='ohc-fixed-foreground-') as name:
        tmp = Path(name)
        guard, owner, fixture = (tmp / n for n in ('guard', 'owner', 'fixture'))

        def compile_to(output, sources, flags=()):
            objects = []
            for src in sources:
                obj = output.with_suffix('.' + src.stem + '.o')
                # Keep both client and server in the fixture transport TU.
                identity = ['-DOPENHC_MACH_RENDEZVOUS_IDENTITY'] if src in (
                    FIXTURE, MACH / 'OwnerSessionGrant.c') else []
                subprocess.run(cc + list(flags) + identity + ['-c', str(src), '-o', str(obj)],
                               cwd=ROOT, timeout=120, check=True)
                objects.append(str(obj))
            subprocess.run(cc + objects + ['-o', str(output)], cwd=ROOT, timeout=120, check=True)

        compile_to(guard, [PROBE], ['-DOHC_FIXED_PROBE_GUARD'])
        compile_to(owner, [PROBE])
        flags = ['-DOHC_FIXED_OWNER_GRANT', '-DOPENHC_MACH_OWNER_SESSION',
                 '-DOPENHC_MACH_ISSUER_DIAGNOSTIC',
                 '-DOPENHC_MACH_OWNER_FIXTURE', '-DOHC_FIXED_POSIX_FIXTURE',
                 '-DOHC_FIXED_FIXTURE_GUARD=' + json.dumps(guard.as_posix()),
                 '-DOHC_FIXED_FIXTURE_OWNER=' + json.dumps(owner.as_posix())]
        compile_to(fixture, [FIXTURE] + CORE + [MACH / (name + '.c') for name in (
            'OwnerSessionGrant', 'OwnerSessionReply', 'MachReceipt',
        )], flags)
        if args.compile_only:
            print('Fixed foreground fixture: strict Darwin compile/link only (not executed)')
        else:
            for case in CASES:
                subprocess.run([fixture, case], cwd=ROOT, timeout=26, check=True)


if __name__ == '__main__':
    main()
