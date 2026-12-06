"""Run the isolated transaction-to-Mach grant fixture (no target/device effects)."""
import argparse
import os
from pathlib import Path
import shlex
import subprocess
import sys
import tempfile

parser = argparse.ArgumentParser(description=__doc__)
parser.add_argument('--compile-only', action='store_true', help='strict Darwin compile, default: Zig arm64 macOS')
parser.add_argument('--cc', default=os.environ.get('CC'), help='override compiler command')
args = parser.parse_args()
darwin = args.compile_only or sys.platform == 'darwin'
if not darwin and os.name != 'posix':
    parser.error('running the fixture needs POSIX; use --compile-only on Windows')

here = Path(__file__).resolve().parent
owner = here.parent / 'scan-owner'
flags = ['-std=c11', '-Wall', '-Wextra', '-Werror', '-pedantic']
sources = [here / f'{name}.c' for name in ('OwnerSessionGrant', 'test-owner-session-grant')]
sources += [owner / f'{name}.c' for name in (
    'ScanStartRoleIssuer', 'ScanPrivateDescriptors', 'ScanRecoveryRecord', 'ScanNativeRecoveryCandidate',
    'ScanRecoveryObserverAdapter', 'ScanLeaseChannel', 'ScanLeaseProtocol', 'ScanGuardForegroundHandoff',
)]
flags += ['-DOHC_OWNER_GRANT_GUARD_HANDOFF_FIXTURE']
if darwin:
    flags += ['-DOPENHC_MACH_ISSUER_DIAGNOSTIC', '-DOPENHC_MACH_OWNER_SESSION', '-DOPENHC_MACH_OWNER_FIXTURE']
    sources += [here / f'{name}.c' for name in ('MachReceipt', 'OwnerSessionReply')]
else:
    flags += ['-DOHC_OWNER_GRANT_POSIX_TEST', '-I', str(here / 'test-owner-session-grant-stubs')]
compiler = shlex.split(args.cc) if args.cc else (
    ['zig', 'cc', '-target', 'aarch64-macos'] if args.compile_only else
    ['xcrun', '--sdk', 'macosx', 'clang'] if darwin else ['cc'])
with tempfile.TemporaryDirectory(prefix='owner-session-grant-') as build_dir:
    build = Path(build_dir)
    objects = []
    for source in sources:
        obj = build / f'{source.stem}.o'
        # Keep the fixture's MachReceipt.c both client and server. Its normal
        # identity configuration deliberately compiles just one side per TU.
        identity = ['-DOPENHC_MACH_RENDEZVOUS_IDENTITY'] if source.stem in (
            'OwnerSessionGrant', 'test-owner-session-grant') else []
        subprocess.run([*compiler, *flags, *identity, '-c', str(source), '-o', str(obj)],
                       check=True, timeout=120)
        objects.append(obj)
    executable = build / 'fixture'
    subprocess.run([*compiler, *map(str, objects), '-o', str(executable)], check=True, timeout=120)
    if args.compile_only:
        print('Owner grant: strict Darwin compile and link passed (not executed)')
    else:
        subprocess.run([str(executable)], check=True, timeout=20)
