import os
from pathlib import Path
import platform
import shutil
import subprocess
import tempfile

ROOT=Path(__file__).resolve().parents[1]
SOURCE=ROOT/'scripts/recovery-process-collector-tests.c'
ZIG=shutil.which('zig')
CC=[ZIG,'cc'] if ZIG else [shutil.which('clang') or shutil.which('cc')]
if not CC[-1]:
    raise SystemExit('C compiler required')
flags=['-std=c11','-O2','-Wall','-Wextra','-Werror','-pedantic']
darwin=platform.system()=='Darwin'
with tempfile.TemporaryDirectory(prefix='recovery-process-collector-') as directory:
    tmp=Path(directory)
    test=tmp/('collector.exe' if os.name=='nt' else 'collector')
    helper=tmp/'CarDisplaySim'
    link=['-lproc'] if darwin else []
    subprocess.run([*CC,*flags,str(SOURCE),*link,'-o',str(test)],check=True,timeout=120)
    if darwin:
        subprocess.run([*CC,*flags,'-DOHC_RECOVERY_HELPER_MAIN',str(SOURCE),'-o',str(helper)],
                       check=True,timeout=120)
        subprocess.run([str(test),str(helper)],check=True,timeout=10)
    else:
        subprocess.run([str(test)],check=True,timeout=10)
