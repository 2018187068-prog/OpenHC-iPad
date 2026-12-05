from pathlib import Path
import os, shutil, subprocess, tempfile
ROOT=Path(__file__).resolve().parents[1]
cc=['zig','cc'] if shutil.which('zig') else ['cc']
with tempfile.TemporaryDirectory(prefix='scan-handoff-adapter-') as d:
    exe=Path(d)/('handoff.exe' if os.name=='nt' else 'handoff')
    subprocess.run(cc+['-std=c11','-Wall','-Wextra','-Werror','-pedantic','scripts/scan-handoff-adapter-tests.c','theos/scan-owner/ScanFiniteHandoffAdapter.c','theos/scan-owner/ScanRecoveryObserverAdapter.c','theos/scan-owner/ScanFiniteHandoffUnavailable.c','theos/scan-owner/ScanRecoveryRecord.c','-o',str(exe)],cwd=ROOT,check=True,timeout=120)
    subprocess.run([str(exe)],cwd=ROOT,check=True,timeout=10)
print('SCAN_HANDOFF_ADAPTER_FOCUSED_OK;NO_TARGET_PLATFORM_VALIDATION')
