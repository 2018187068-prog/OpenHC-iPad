"""Bounded original-owner executable core; inert separately linked authority.
Windows executes production binding/state/protocol. No synthetic configuration
or compilation proves target activation.
"""
from pathlib import Path
import os, shutil, subprocess, tempfile
ROOT=Path(__file__).resolve().parents[1]
OWNER='theos/scan-owner/'
def main():
    cc=['zig','cc'] if shutil.which('zig') else ['cc']
    with tempfile.TemporaryDirectory(prefix='owner-original-') as tmp:
        exe=Path(tmp)/('original.exe' if os.name=='nt' else 'original')
        subprocess.run(cc+['-std=c11','-Wall','-Wextra','-Werror','-pedantic',
            'scripts/owner-original-tests.c']+[OWNER+p for p in ['ScanOwnerOriginal.c','ScanOwner.c',
            'ScanNativeLease.c','ScanLeaseProtocol.c','ScanRecoveryRecord.c','ScanNativeRecoveryCandidate.c']]+
            ['-o',str(exe)],cwd=ROOT,check=True,timeout=120)
        subprocess.run([str(exe)],cwd=ROOT,check=True,timeout=10)
    print('OWNER_ORIGINAL_PORTABLE_OK;TARGET_AND_OBJC_RUNTIME_NOT_PROVEN')
if __name__=='__main__':main()
