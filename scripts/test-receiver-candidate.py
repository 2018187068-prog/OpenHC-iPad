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
    production = foreground.split('+ (dispatch_block_t)connectProductionWithCompletion:',1)[1].split('#ifdef OPENHC_RECEIVER_OWNER_SIM_FIXTURE',1)[0]
    assert '[pending deliver:nil failure:OHC_START_ERROR_GENERIC]' in production
    assert 'socket(' not in production and 'ScanOwnerAssembly' in production
    assert 'else [client discardUnstartedConnection]' in foreground
    assert '+ (NSString *)productionBlockReason' in foreground
    assert 'ohc_view_observe(&self->_view' in foreground and 'ohc_view_tick(&self->_view' in foreground
    assert 'frameInteger(deadline)' in foreground and 'CFBooleanGetTypeID()' in foreground
    runtime=source('theos/scan-owner/ScanOwnerRuntime.m')
    assert 'frame[@"deadlineMillis"]=@(_publicationDeadline)' in runtime
    assert '_publicationDeadline=MIN(_owner.deadline,_session.deadlineMillis.longLongValue)' in runtime
    assert 'ohc_receiver_new_enqueue(accepted,before,after)' in runtime and 'self.consumer ? [self.consumer acceptUnit:unit]' in runtime
    assert 'configureForegroundVideoAuthentication' in runtime and 'bindOwnerGeneration:ownerGeneration' in runtime
    assert 'setOwnerResultHandler' in runtime and 'publishForegroundResult' in runtime
    assert '[self revokeForegroundVideo]' in runtime and 'revokeOwnerGeneration' in runtime
    pipe=source('theos/scan-owner/OHCForegroundVideoPipe.m')
    assert '_resultSource' in pipe and 'pumpReadResult' in pipe and 'pumpResultWrite' in pipe
    assert 'ohc_video_result_channel_feed' in pipe and 'ohc_video_channel_acknowledged' in pipe
    assert 'OHC_VIDEO_RESULT_FRAME' in pipe and '_resultPending' in pipe
    assert 'enableHiSight:_videoConfig consumer:_videoObservation closeSink:^{' in runtime
    assert 'strong->_owner.cancelled || strong->_videoObservation!=observation' in runtime
    assert '[config.selfAuthId isEqualToString:' in runtime
    assert 'profile.videoWidth>sink.maximumWidth' in runtime
    assert 'return false;' in source('theos/scan-owner/ScanLeaseProtocol.c').split('bool ohc_lease_production_available(void)',1)[1]
    launch=source('theos/scan-owner/ScanLaunchCandidate.h')
    assert 'ohc_launch_revoke' in launch and 'ohc_launch_query' in launch and 'ohc_launch_recovery_complete' in launch
    launch_c=source('theos/scan-owner/ScanLaunchCandidate.c')
    assert 'same(&s->binding,&o.binding)' in launch_c and 'OHC_LAUNCH_RESTORED' in launch_c
    controller=source('theos/scan-ui/ReceiverController.m')
    assert '_cancelConnection=[OHCScanOwnerForeground connectProductionWithStartCompletion:completion]' in controller
    assert 'strong->_attempt!=attempt || !strong->_foreground' in controller
    assert '[client discardUnstartedConnection]' in controller
    assert 'BOOL pending=[self cancelPendingConnection]' in controller
    assert 'ohc_owner_start_allowed(&_ownerFence)' in controller
    assert 'ohc_owner_fence_close(&_ownerFence)' in controller
    assert 'ohc_owner_fence_bind(&strong->_ownerFence,generation)' in controller
    assert 'strong->_ownerFence.generation!=generation)return' in controller
    common=source('bridge/src/commonMain/kotlin/io/github/gcbond/openhc/bridge/ScanReceiverSession.kt')
    assert 'listOf(event("CLEAR_PAIRING"), event("CONTROL_CONNECTED"))' in common
    assert runtime.count('publishKind:@"CONTROL_CONNECTED"')==1
    consume=runtime.split('- (void)consume:(NSArray<OHCBScanReceiverEvent *> *)events {',1)[1]
    assert consume.index('if(e.generation!=_commonGeneration) continue;') < consume.index('ohc_owner_observe_control_connected(')
    assert consume.index('publishKind:@"CONTROL_CONNECTED" generation:_workerGeneration qr:nil pin:nil') < consume.index('ohc_owner_handoff(')
    assert 'FE35_SCAN_PHASE phase=CONTROL_CONNECTED generation=%llu' in controller
    assert runtime.count('publishKind:@"FE36_AUTHENTICATED"')==1
    commit=runtime.split('commit:^BOOL(OHCFe36AuthTransport *adapter',1)[1].split('if(!_authTransport)',1)[0]
    assert commit.index('[strong pollConnection]') < commit.index('tickGeneration:') < commit.index('[adapter deliver:')
    assert commit.index('if(delivered && sameAuthConnection') < commit.index('publishKind:@"FE36_AUTHENTICATED" generation:ownerGeneration qr:nil pin:nil') < commit.index('delivered=delivered && stored;')
    assert 'strong->_connection.connected' in commit and 'observed<strong->_publicationDeadline' in commit
    assert 'FE35_SCAN_PHASE phase=FE36_AUTHENTICATED generation=%llu' in controller
    assert '[strong stopReceiver]' in controller.split('if([kind isEqualToString:@"STARTED"])',1)[1].split('if(!strong->_foreground',1)[0]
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
    assert '[self performSelector:@selector(runScanUITests) withObject:nil afterDelay:0.0];' in test_entry
    assert 'dispatch_after(' not in test_entry
    carrier=source('scripts/receiver-candidate-ui-tests.m')
    assert 'RECEIVER_CANDIDATE_UI_FAILED line=%u check=%u' in carrier
    assert 'foregroundMediaPartialIo(c.view.layer);' in carrier
    assert 'writer.partialOperations>0 && reader.shortReadOperations>0' in carrier
    assert 'poll(&state,1,0)' in carrier and 'pending>0 && pending<framedBytes' in carrier
    assert 'sink.acceptedUnits==1 && acknowledgements==1' in carrier
    assert 'sequence==1 && !decoded && enqueued==1 && !displayed && !terminal' in carrier
    assert 'bindPipe(writer,binding)' in carrier and 'bindPipe(reader,binding)' in carrier
    assert 'foregroundMediaDeadlineRevocation(c.view.layer);' in carrier
    assert 'reader.transferredUnits==0 && reader.bufferedBytes==0 && sink.closed' in carrier
    gate=source('scripts/check-scan-ui.sh')
    assert 'RECEIVER_FOREGROUND_PARTIAL_IO_OK=1;SHORT_WRITE=1;WRITE_READY_RESUMED=1;SHORT_READ=1;FRAMING=1;MOCK_RECEIPT_ACK=1;NO_BUFFER_RETAINED=1;DECODE_NOT_CLAIMED=1' in gate
    assert 'RECEIVER_FOREGROUND_DEADLINE_REVOKE_OK=1;SAME_GENERATION=1;NO_READ_AFTER_EXPIRY=1;NO_BUFFER_RETAINED=1' in gate
    config=source('bridge/src/commonMain/kotlin/io/github/gcbond/openhc/bridge/NearbyReceiverDeviceMessages.kt')
    assert 'val services=if(peerId==null) emptyList() else buildList' in config
    assert 'if(services.isEmpty()) listOf(Fe35SessionEvent("DMSDP_SERVICES_EMPTY"))' in config
    assert 'config.display?.candidate?.let { addAll(it.services(mask,config.deviceId,config.host.deviceName)) }' in config
    assert 'if(mask and 4L != 0L && speakerAllowed())' in config
    assert 'Ea.encode(102)' in config and 'DMSDP_SERVICES_SENT' in config
    print('RECEIVER_CANDIDATE_WIRING_CONSTRAINTS_OK=1;NOT_PLATFORM_RUNTIME')
if __name__=='__main__':main()
