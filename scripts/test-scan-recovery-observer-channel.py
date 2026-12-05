from pathlib import Path
import os
import subprocess
import tempfile

root = Path(__file__).resolve().parents[1]
if os.name != 'posix':
    raise SystemExit('This test requires POSIX socketpair and fork')
owner = root / 'theos' / 'scan-owner'
with tempfile.TemporaryDirectory(prefix='scan-observer-ipc-') as temp:
    executable = Path(temp) / 'test'
    subprocess.run([
        'cc', '-std=c11', '-Wall', '-Wextra', '-Werror', '-pedantic',
        str(root / 'scripts' / 'scan-recovery-observer-channel-tests.c'),
        *(str(owner / (name + '.c')) for name in (
            'ScanRecoveryObserverChannel', 'ScanRecoveryObserverAdapter',
            'ScanRecoveryRecord', 'ScanNativeRecoveryCandidate',
            'ScanNativeAuthorityUnavailable', 'ScanLeaseChannel', 'ScanLeaseProtocol',
        )), '-o', str(executable),
    ], check=True, timeout=60)
    subprocess.run([str(executable)], check=True, timeout=20)
