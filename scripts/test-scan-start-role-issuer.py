import argparse
import os
from pathlib import Path
import shlex
import subprocess
import tempfile


parser = argparse.ArgumentParser(description='Build and run the no-radio Start role issuer tests')
parser.add_argument('--cc', default=os.environ.get('CC', 'cc'), help='compiler command')
parser.add_argument('--compile-only', action='store_true', help='build but do not run (cross-compile)')
args = parser.parse_args()
if os.name != 'posix' and not args.compile_only:
    parser.error('running this test requires POSIX; use --compile-only with a POSIX target')

root = Path(__file__).resolve().parents[1]
owner = root / 'theos' / 'scan-owner'
with tempfile.TemporaryDirectory(prefix='scan-start-role-issuer-') as temp:
    for label, provider in (
        ('fixture', ['-DOHC_START_ROLE_TEST_AUTHORITY']),
        ('deployment-deny', [str(owner / 'ScanNativeAuthorityUnavailable.c')]),
    ):
        executable = Path(temp) / label
        subprocess.run([
            *shlex.split(args.cc), '-std=c11', '-Wall', '-Wextra', '-Werror', '-pedantic',
            str(root / 'scripts' / 'scan-start-role-issuer-tests.c'),
            *(str(owner / (name + '.c')) for name in (
                'ScanStartRoleIssuer', 'ScanPrivateDescriptors', 'ScanRecoveryRecord',
                'ScanNativeRecoveryCandidate', 'ScanLeaseChannel', 'ScanLeaseProtocol',
            )), *provider, '-o', str(executable),
        ], check=True, timeout=120)
        if not args.compile_only:
            subprocess.run([str(executable)], check=True, timeout=20)
        print(f'{label}: {"compiled" if args.compile_only else "passed"}')
