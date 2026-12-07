"""Offline candidate tests. Windows runs inert core and deployment denial only.
Darwin service/child effects are NEVER invoked by this test or enabled by flags.
"""
import ast
import json
import os
from pathlib import Path
import shutil
import subprocess
import tempfile
ROOT=Path(__file__).resolve().parents[1]
OWNER='theos/scan-owner/'
def fixture_audit():
    facts=[]
    # All scripts that reference this CID runner or patch subprocess for the
    # inherited launch contract; stdout-only PID parser inputs are not results.
    paths=['test-fe36-cid-simulator.py','test-fe36-case-matrix.py',
           'test-fe36-negative-terminal.py','test-peer-crypto.py',
           'test-simulator-failure-evidence.py','test-fe35-cli-inbound-simulator.py',
           'test-fe36-cancellation-order.py','test-fe36-wifi-diagnostics.py',
           'test-nearby-wifi-harness.py','nearby-tcp-test-phone.py']
    for name in paths:
        tree=ast.parse((ROOT/'scripts'/name).read_text(encoding='utf-8-sig'))
        for node in ast.walk(tree):
            if not isinstance(node,ast.Call):continue
            call=ast.unparse(node.func);fields={k.arg for k in node.keywords}
            if call=='SimpleNamespace' and 'returncode' in fields:
                assert {'stdout','stderr'}<=fields,(name,node.lineno,fields)
                facts.append((name,node.lineno,'full-result-namespace'))
            elif call=='subprocess.CompletedProcess':
                # Constructor itself guarantees returncode/stdout/stderr,
                # including deliberate None/empty output on failed launches.
                obj=subprocess.CompletedProcess([],1)
                assert all(hasattr(obj,k) for k in ('returncode','stdout','stderr'))
                facts.append((name,node.lineno,'standard-result'))
            elif call=='subprocess.TimeoutExpired':
                obj=subprocess.TimeoutExpired([],30)
                assert all(hasattr(obj,k) for k in ('stdout','stderr','timeout'))
                facts.append((name,node.lineno,'standard-timeout'))
    assert len([x for x in facts if x[2]=='full-result-namespace'])==4
    print('CID_LAUNCH_FIXTURE_CONTRACT_AUDIT='+json.dumps(facts,separators=(',',':')))
def guard_observer_turn_order():
    # Check the device-only entry even on hosts that cannot use Darwin peer tokens.
    source = (ROOT / OWNER / 'ScanNativeGuardCandidateMain.c').read_text()
    _, _, on_demand = source.partition('static int run_on_demand_guard(')
    run, _, entry = on_demand.partition('int main(int argc,')
    ordered = [
        'if(!ohc_device_guard_configuration_preflight(a,&binding,now))',
        'send(OHC_GUARD_OBSERVER_FD,OHC_START_OBSERVER_TURN',
        '*observer_consumed=true;',
        'ohc_observer_channel_adopt_verified_on_demand(',
        'if(!ohc_on_demand_guard_bind_recovery(a,&binding,observer) ||',
        '*custody_result=OHC_GUARD_EXEC_RECOVERY_BACKEND_UNAVAILABLE;\n        return 78;',
        'ohc_guard_exec_complete(custody,OHC_GUARD_EXEC_READY)',
        'ohc_recovery_journal_open(',
    ]
    assert all(marker in run for marker in ordered), 'Guard must authenticate and check the Observer before READY'
    offsets = [run.index(marker) for marker in ordered]
    assert offsets == sorted(offsets)
    assert source.count('OHC_START_OBSERVER_TURN') == 1
    assert '&custody,&custody_result,&observer_consumed);' in entry
    assert 'else (void)close(OHC_GUARD_OBSERVER_FD);' in entry
    print('SCAN_DEVICE_GUARD_OBSERVER_RECOVERY_CHECK_PRECEDES_READY;SOURCE_ORDER_OK')

def main():
    fixture_audit()
    guard_observer_turn_order()
    cc=['zig','cc'] if shutil.which('zig') else ['cc']
    common=['-std=c11','-Wall','-Wextra','-Werror','-pedantic']
    with tempfile.TemporaryDirectory(prefix='receiver-native-candidate-') as d:
        def build(name,paths):
            p=Path(d)/(name+('.exe' if os.name=='nt' else ''))
            subprocess.run(cc+common+paths+['-o',str(p)],cwd=ROOT,check=True,timeout=120)
            return str(p)
        if os.name!='nt':
            p=build('guard-backend-denial',['-DOHC_GUARD_EXEC_CUSTODY','scripts/scan-guard-backend-denial-tests.c',OWNER+'ScanOnDemandGuardUnavailable.c', OWNER+'ScanRecoveryObserverChannel.c',
                OWNER+'ScanNativeRecoveryCandidate.c', OWNER+'ScanNativeAuthorityUnavailable.c',
                OWNER+'ScanRecoveryRecord.c', OWNER+'ScanLeaseChannel.c', OWNER+'ScanLeaseProtocol.c'])
            subprocess.run([p],check=True,timeout=10)
        p=build('recovery',['scripts/receiver-native-recovery-tests.c',OWNER+'ScanNativeRecoveryCandidate.c'])
        subprocess.run([p],check=True,timeout=10)
        p=build('config-snapshot',['scripts/receiver-config-snapshot-tests.c',OWNER+'ScanNativeRecoveryCandidate.c'])
        subprocess.run([p],check=True,timeout=10)
        backend=[OWNER+'ScanNativeFixedCandidate.c',OWNER+'ScanNativeAuthorityUnavailable.c']
        if os.name!='nt':
            backend += [OWNER+'ScanRecoveryRecord.c', OWNER+'ScanRecoveryJournal.c',
                        OWNER+'ScanPrivateDescriptors.c',OWNER+'ScanNativeLease.c',
                        OWNER+'ScanLeaseProtocol.c',OWNER+'ScanLeaseChannel.c',OWNER+'ScanStartRoleIssuer.c',
                        OWNER+'ScanRecoveryObserverAdapter.c',OWNER+'ScanRecoveryObserverChannel.c']
        guards=[] if os.name=='nt' else [OWNER+'ScanOnDemandGuardUnavailable.c']
        p=build('fixed',['scripts/receiver-native-fixed-tests.c',OWNER+'ScanNativeRecoveryCandidate.c']+guards+backend)
        subprocess.run([p],check=True,timeout=10)
        for kind in ['Launcher','Guard']:
            p=build(kind,[OWNER+'ScanNative'+kind+'CandidateMain.c',OWNER+'ScanNativeRecoveryCandidate.c',
                          'scripts/owner-configuration-inert-denial.c']+backend)
            # Even conflicting deployment-looking input does not issue grants.
            env=dict(os.environ,OPENHC_SCAN_OWNER_PROCESS_TEST='1',OPENHC_NATIVE_VERIFIED='1')
            for args in [[],['--verified','--pid','1','--path','/tmp/forged']]:
                r=subprocess.run([p]+args,capture_output=True,timeout=5,env=env)
                assert r.returncode==78
                if not args:assert b'AUTHORITY_UNAVAILABLE_DENIED' in r.stderr
    for path in ['theos/scan-owner/Makefile','theos/scan-ui/Makefile']:
        assert 'ScanNative' not in (ROOT/path).read_text()
    # The deny link may omit duplicate symbols for specialized role builds.
    # Its standalone denial is checked by the compiled fixed/role probes above.
    native=(ROOT/OWNER/'ScanNativeFixedCandidate.c').read_text()
    assert 'POSIX_SPAWN_CLOEXEC_DEFAULT' in native and 'waitpid(originalChild' in native
    assert 'posix_spawn(child,args[0]' in native and 'execvp' not in native and 'getenv' not in native
    assert 'ohc_native_authority_effect(a,e)' in native and 'e>=OHC_N_EFFECT_COUNT' in native
    metadata=json.loads((ROOT/OWNER/'native-recovery-candidate.json').read_text())
    assert metadata['deploymentAdmission']=='unavailable-deny-all'
    assert metadata['targetEffectsExecuted'] is False and metadata['deviceAcceptance'] is False
    print('RECEIVER_NATIVE_CANDIDATE_FOCUSED_OK;NOT_INSTALLED;DARWIN_RUNTIME_NOT_RUN;ADMISSION_DENIED')
if __name__=='__main__':main()
