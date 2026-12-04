"""Local, read-only backend regression; fixture writes only into a temp tree."""
import os
from pathlib import Path
import shutil
import subprocess
import tempfile


root = Path(__file__).resolve().parents[1]
cc = ['zig', 'cc'] if shutil.which('zig') else ['cc']
target = ['-target', 'aarch64-linux-musl'] if os.name == 'nt' else []
flags = ['-std=c11', '-Wall', '-Wextra', '-Werror', '-pedantic']
with tempfile.TemporaryDirectory(prefix='ohc-state-dir-') as temporary:
    work = Path(temporary)
    check = work / 'check'
    subprocess.run(cc + target + flags + ['-c', 'theos/scan-owner/ScanOwnerStateDirectory.c',
                   '-o', str(work / 'state.o')], cwd=root, check=True, timeout=120)
    subprocess.run(cc + target + flags + ['scripts/owner-state-directory-tests.c',
                   '-o', str(check)], cwd=root, check=True, timeout=120)
    if os.name == 'nt':
        print('OWNER_STATE_DIR_POSIX_CROSS_COMPILE_OK;RUNTIME_NOT_RUN=Windows')
    else:
        fixture = work / 'physical-root'
        fixture.mkdir()
        subprocess.run([str(check), str(fixture)], check=True, timeout=10)
        print('OWNER_STATE_DIR_NOFOLLOW_OWNER_MODE_AND_FD_OK;NO_AUTHORITY')
