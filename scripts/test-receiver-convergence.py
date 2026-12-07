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
    # A passive foreground consumer is not a launch authority. Keep the
    # original daemon package free of candidate roles and the UI free of any
    # native Launcher, responder or simulator authority. The app can consume
    # the original Mach response, with a deployment-deny provisioning source.
    owner_package=(ROOT/'theos/scan-owner/Makefile').read_text()
    ui_package=(ROOT/'theos/scan-ui/Makefile').read_text()
    assert all(name not in owner_package for name in ('ScanLaunchCandidate','ScanVideoChannel','OHCForegroundVideoPipe'))
    assert all(name in ui_package for name in ('ScanVideoChannel.c','OHCForegroundVideoPipe.m','OPENHC_RECEIVER_PROJECTION_CONSUMER'))
    assert all(name not in ui_package for name in ('ScanLaunchCandidate','ScanNativeFixedCandidate',
        'OwnerSessionGrant','ReceiptIdentity.c','OPENHC_RECEIVER_OWNER_SIM_FIXTURE','OPENHC_MACH_ISSUER_DIAGNOSTIC'))
    assert all(name in ui_package for name in ('ScanOwnerForegroundMach.m','ScanOwnerForegroundStartUnavailable.m',
        'OHC_MACH_OWNER_CLIENT_ONLY','OPENHC_MACH_RENDEZVOUS_IDENTITY'))
    deny = (ROOT/owner/'ScanOwnerForegroundStartUnavailable.m').read_text()
    assert '#if' not in deny and 'offer(MACH_PORT_NULL,' in deny
    assert 'bootstrap_look_up' not in deny and 'ScanHelperClient' not in deny
    text=(ROOT/'theos/scan-owner/ScanOwnerForeground.m').read_text()
    production = text.split('+ (dispatch_block_t)connectProductionWithCompletion:',1)[1].split('#ifdef OPENHC_RECEIVER_OWNER_SIM_FIXTURE',1)[0]
    assert '[pending deliver:nil failure:OHC_START_ERROR_GENERIC]' in production and 'socket(' not in production
    assert 'ohc_foreground_request_original_start' in production and 'ohc_foreground_connect_original_mach' in production
    print('RECEIVER_CONVERGENCE_FOCUSED_OK;PLATFORM_BACKEND_AND_PRIVATE_FD_GRANT_UNPROVEN')
if __name__=='__main__':main()
