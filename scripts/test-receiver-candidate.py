#!/usr/bin/env python3
"""Execute production foreground fence logic with numeric events, not device IO.
No identity assets, secrets, target commands, environment admission or network.
Source checks below are wiring constraints, not runtime/platform acceptance.
"""
import os
from pathlib import Path
import shlex
import shutil
import subprocess
import tempfile
ROOT=Path(__file__).resolve().parents[1]
def source(path):return (ROOT/path).read_text(encoding='utf-8-sig')
def main():
    cc=shlex.split(os.environ.get('CC', 'zig cc' if shutil.which('zig') else 'cc'))
    with tempfile.TemporaryDirectory(prefix='receiver-candidate-') as d:
        exe=Path(d)/('view.exe' if os.name=='nt' else 'view')
        command=cc+['-std=c11','-Wall','-Wextra','-Werror','-pedantic',
            'scripts/receiver-candidate-view-tests.c','theos/scan-owner/ScanOwner.c',
            'theos/scan-owner/ScanLeaseProtocol.c','-o',str(exe)]
        subprocess.run(command,cwd=ROOT,check=True,timeout=120)
        subprocess.run([str(exe)],cwd=ROOT,check=True,timeout=10)
    foreground=source('theos/scan-owner/ScanOwnerForeground.m')
    assert '+ (instancetype)productionClient { return nil; }' in foreground
    assert '+ (NSString *)productionBlockReason' in foreground
    assert 'ohc_view_observe(&self->_view' in foreground and 'ohc_view_tick(&self->_view' in foreground
    assert 'frameInteger(deadline)' in foreground and 'CFBooleanGetTypeID()' in foreground
    runtime=source('theos/scan-owner/ScanOwnerRuntime.m')
    assert 'frame[@"deadlineMillis"]=@(_publicationDeadline)' in runtime
    assert '_publicationDeadline=MIN(_owner.deadline,_session.deadlineMillis.longLongValue)' in runtime
    assert 'ohc_receiver_new_enqueue(accepted,before,self.sink.enqueuedFrames)' in runtime and '[self.sink acceptUnit:unit]' in runtime
    assert 'enableHiSight:_videoConfig consumer:_videoObservation closeSink:^{[sink close];}' in runtime
    assert 'strong->_owner.cancelled || strong->_videoObservation!=observation' in runtime
    assert '[config.selfAuthId isEqualToString:' in runtime
    assert 'profile.videoWidth>sink.maximumWidth' in runtime
    assert 'return false;' in source('theos/scan-owner/ScanLeaseProtocol.c').split('bool ohc_lease_production_available(void)',1)[1]
    controller=source('theos/scan-ui/ReceiverController.m')
    assert '_client=[OHCScanOwnerForeground productionClient]' in controller
    assert 'ohc_owner_start_allowed(&_ownerFence)' in controller
    assert 'ohc_owner_fence_close(&_ownerFence)' in controller
    assert 'ohc_owner_fence_local_end(&_ownerFence,OHC_LOCAL_STOP)' in controller
    assert 'ohc_owner_fence_local_end(&_ownerFence,OHC_LOCAL_BACKGROUND)' in controller
    assert 'ohc_owner_fence_local_end(&strong->_ownerFence,OHC_LOCAL_WITHDRAWN)' in controller
    assert 'ohc_owner_fence_restore(' not in controller
    assert 'ohc_owner_start_allowed(&_ownerFence)' in controller.split('- (void)resumeForeground',1)[1]
    for forbidden in ['syntheticDemoProvider','ScanReceiverSession alloc','dispatch_after','pingWithTimeout','getenv','NSUserDefaults','takeAuthHandoff']:
        assert forbidden not in controller, 'CANDIDATE_NO_SYNTHETIC_OR_ADMISSION_SHORTCUT'
    main=source('theos/scan-ui/main.m')
    assert '#ifdef OPENHC_SCAN_UI_TEST' in main and 'NSStringFromClass(OHCReceiverDelegate.class)' in main
    # The real socket carrier spins a bounded main run loop while awaiting
    # adapter dispatches to main. Its entry must not hold a main-queue block.
    demo=source('theos/scan-ui/ScanDemo.m')
    test_entry=demo.split('@implementation OHCScanDemoDelegate',1)[1]
    assert '#ifdef OPENHC_SCAN_UI_TEST\n- (void)runScanUITests' in test_entry
    assert 'OHCCheckScanUI(self.controller);' in test_entry
    assert '[self performSelector:@selector(runScanUITests) withObject:nil afterDelay:1.0];' in test_entry
    assert 'dispatch_after(' not in test_entry
    carrier=source('scripts/receiver-candidate-ui-tests.m')
    assert 'RECEIVER_CANDIDATE_UI_FAILED line=%u check=%u' in carrier
    config=source('bridge/src/commonMain/kotlin/io/github/gcbond/openhc/bridge/NearbyReceiverDeviceMessages.kt')
    assert '104 -> {require(body.size==4);listOf(Fe35SessionEvent("DMSDP_SERVICES_EMPTY"))}' in config
    print('RECEIVER_CANDIDATE_WIRING_CONSTRAINTS_OK=1;NOT_PLATFORM_RUNTIME')
if __name__=='__main__':main()
