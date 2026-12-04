"""Focused candidate checks only. Inert authority backend is a separate link;
no deployment admission switch. Actual production socket helper load is real
loopback, not target launch/recovery/FE35/auth/video/decode/visible acceptance.
"""
import os
from pathlib import Path
import shutil
import subprocess
import tempfile
ROOT=Path(__file__).resolve().parents[1]
def main():
    cc=['zig','cc'] if shutil.which('zig') else ['cc']
    common=['-std=c11','-Wall','-Wextra','-Werror']
    owner='theos/scan-owner/'
    with tempfile.TemporaryDirectory(prefix='r1-convergence-') as d:
        def build(name,paths,extra=()):
            p=Path(d)/(name+('.exe' if os.name=='nt' else ''))
            subprocess.run(cc+common+list(paths)+['-o',str(p)]+list(extra),cwd=ROOT,check=True,timeout=120)
            return p
        p=build('candidate',['scripts/receiver-convergence-tests.c',owner+'ScanLaunchCandidate.c',owner+'ScanLeaseProtocol.c',owner+'ScanVideoChannel.c'])
        subprocess.run([str(p)],check=True,timeout=10)
        p=build('load',['scripts/receiver-socket-load-tests.c',owner+'ScanVideoChannel.c'],['-lws2_32'] if os.name=='nt' else [])
        subprocess.run([str(p)],check=True,timeout=12)
        p=build('deployment-deny',[owner+'ScanLaunchCandidateMain.c',owner+'ScanLaunchCandidate.c',owner+'ScanLaunchUnavailable.c'])
        r=subprocess.run([str(p)],capture_output=True,timeout=5)
        assert r.returncode==78 and b'PLATFORM_BACKEND_UNPROVEN_DENIED' in r.stderr
        print('RECEIVER_CANDIDATE_DEPLOYMENT_DENY_OK=1;NO_RUNTIME_ADMISSION_SWITCH')
    # Uninstalled candidates cannot accidentally enter the production package.
    for p in ['theos/scan-owner/Makefile','theos/scan-ui/Makefile']:
        text=(ROOT/p).read_text()
        assert 'ScanLaunchCandidate' not in text and 'ScanVideoChannel' not in text and 'OHCForegroundVideoPipe' not in text
    text=(ROOT/'theos/scan-owner/ScanOwnerForeground.m').read_text()
    production = text.split('+ (dispatch_block_t)connectProductionWithCompletion:',1)[1].split('#ifdef OPENHC_RECEIVER_OWNER_SIM_FIXTURE',1)[0]
    assert '[pending deliver:nil]' in production and 'socket(' not in production
    print('RECEIVER_CONVERGENCE_FOCUSED_OK;PLATFORM_BACKEND_AND_PRIVATE_FD_GRANT_UNPROVEN')
if __name__=='__main__':main()
