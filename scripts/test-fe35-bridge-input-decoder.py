"""Optimized synthetic regression for the shared FE35 v1 native decoder."""
from pathlib import Path
import os
import shlex
import shutil
import subprocess
import tempfile

ROOT=Path(__file__).resolve().parents[1]
def compiler():
    configured=os.environ.get('CC')
    if configured:return shlex.split(configured)
    if shutil.which('zig'):return ['zig','cc']
    if shutil.which('clang'):return ['clang']
    if shutil.which('cc'):return ['cc']
    raise RuntimeError('C compiler required for FE35 decoder regression')
def main():
    with tempfile.TemporaryDirectory(prefix='fe35-v1-decoder-') as directory:
        binary=Path(directory)/('decoder.exe' if os.name=='nt' else 'decoder')
        subprocess.run(compiler()+['-O2','-std=c11','-Wall','-Wextra','-Werror','-pedantic',
            'scripts/fe35-bridge-input-decoder-tests.c','-o',str(binary)],cwd=ROOT,check=True,timeout=60)
        subprocess.run([str(binary)],cwd=ROOT,check=True,timeout=10)
if __name__=='__main__':main()
