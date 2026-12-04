"""Exercise real storage in temporary directories, not a launchd or device test."""
import os
from pathlib import Path
import shutil
import subprocess
import tempfile

root = Path(__file__).resolve().parents[1]
cc = ['zig', 'cc'] if shutil.which('zig') else ['cc']
is_windows = os.name == 'nt'
target = ['-target', 'aarch64-linux-musl'] if is_windows else []
flags = ['-std=c11', '-Wall', '-Wextra', '-Werror', '-pedantic']
with tempfile.TemporaryDirectory(prefix='ohc-no-radio-once-') as tmp:
    work = Path(tmp)
    check = work / 'storage'
    subprocess.run(cc + target + flags + ['-c', 'theos/scan-no-radio-once/Grant.c',
                   '-o', str(work / 'grant.o')], cwd=root, check=True, timeout=120)
    subprocess.run(cc + target + flags + ['scripts/no-radio-once-tests.c',
                   'theos/scan-owner/ScanRecoveryRecord.c', 'theos/scan-owner/ScanNativeRecoveryCandidate.c',
                   '-o', str(check)], cwd=root, check=True, timeout=120)
    if is_windows:
        print('NO_RADIO_STORAGE_POSIX_CROSS_COMPILE_OK;RUNTIME_NOT_RUN=Windows')
    else:
        sandbox = work / 'state'
        sandbox.mkdir(mode=0o700)
        subprocess.run([str(check), str(sandbox)], check=True, timeout=25)
