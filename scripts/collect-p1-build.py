"""Audit five build-only role images and the standalone daemon. Never install, issue policy or contact a device."""
import hashlib
import json
import os
from pathlib import Path
import plistlib
import re
import shutil
import subprocess
import sys
import tempfile

ROOT = Path(__file__).resolve().parents[1]

def run(*args):
    result = subprocess.run(args, cwd=ROOT, text=True, stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
    if result.returncode:
        print(result.stdout, file=sys.stderr)
        result.check_returncode()
    return result.stdout

def sha(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()

def main():
    out = Path(sys.argv[1]).resolve()
    signer = sys.argv[2]
    out.mkdir(parents=True, exist_ok=True)
    if run('git', 'status', '--porcelain', '--untracked-files=no').strip():
        raise RuntimeError('TRACKED_SOURCE_DRIFT')
    source = run('git', 'rev-parse', 'HEAD').strip()
    if source != os.environ['GITHUB_SHA']:
        raise RuntimeError('CI_SOURCE_MISMATCH')
    (out / 'source-blobs.txt').write_text(run('git', 'ls-tree', '-r', 'HEAD'))
    public_key = out / 'start-policy-public.pem'
    sys.path.insert(0, str(ROOT / "theos/mach-receipt-candidate"))
    from start_trust_policy import audit_verifier_pin

    epoch = int(os.environ['OHC_START_BUILD_EPOCH'])
    keychain_group = os.environ.get('OPENHC_START_KEYCHAIN_ACCESS_GROUP', '')
    manifest = dict(source_sha=source, run_id=os.environ['GITHUB_RUN_ID'],
                    run_attempt=os.environ['GITHUB_RUN_ATTEMPT'],
                    mode='actual-mach-exec-wiring-with-unavailable-platform',
                    signing='CI ad-hoc; no deployment approval',
                    policy_issued=False, receiver_configuration='absent',
                    receiver_keychain_access_group=keychain_group or None,
                    legal_start_verified=False, device_installed=False,
                    auxiliary_roles='Independent Observer ARM, FINALIZE and guarded Apple repair linked; private BTdaemon admission unavailable',
                    public_key_source=os.environ['OHC_START_KEY_SOURCE'],
                    start_policy_epoch=epoch,
                    public_key_sha256=sha(public_key),
                    packages=[], roles={})
    manifest['build_tools'] = dict(signer_path=signer, signer_sha256=sha(Path(signer).resolve()),
                                  theos_sha=run('git', '-C', os.environ['THEOS'], 'rev-parse', 'HEAD').strip(),
                                  xcode=run('xcodebuild', '-version').strip(),
                                  sdk=run('xcrun', '--sdk', 'iphoneos', '--show-sdk-version').strip())
    framework = Path(os.environ['OPENHC_BRIDGE_FRAMEWORK_DIR']) / 'OpenHCBridge.framework' / 'OpenHCBridge'
    manifest['framework'] = dict(source_sha=source, sha256=sha(framework))
    daemon = out / 'OpenHC-BTdaemon-candidate'
    run('lipo', str(daemon), '-verify_arch', 'arm64')
    audit_verifier_pin(public_key, epoch, daemon)
    daemon_entitlements = run(signer, '-e', str(daemon))
    (out / 'BTdaemon-entitlements.plist').write_text(daemon_entitlements)
    if daemon_entitlements.strip() and plistlib.loads(daemon_entitlements.encode()).get('keychain-access-groups', []):
        raise RuntimeError('KEYCHAIN_GROUP_ENTITLEMENT_MISMATCH:BTdaemon')
    daemon_signature = run(signer, '-h', str(daemon))
    (out / 'BTdaemon-ldid.txt').write_text(daemon_signature)
    daemon_hashes = re.findall(r'^CDHash=([a-fA-F0-9]{40})$', daemon_signature, re.M)
    if len(daemon_hashes) != 1:
        raise RuntimeError('MISSING_UNIQUE_CDHASH:BTdaemon')
    manifest['bluetooth_daemon'] = dict(name=daemon.name, sha256=sha(daemon), cdhash=daemon_hashes[0].lower(), interface_sha=source,
        vendor_tree=run('git', 'rev-parse', '40e17e07aac2fd46901d2a700d4b6cdb5277a3c6:vendor/btstack-personal').strip(),
        policy_verifier_pin_audited=True, packaged=False, device_verified=False)
    roles = {
        'App': ('var/jb/Applications/OpenHCScanProbe.app/OpenHCScanProbe', '_ohc_start_mach_begin'),
        'Launcher': ('var/jb/usr/libexec/openhc-owner-candidate/openhc-native-launcher', '_ohc_fixed_launcher_run_exec_custody'),
        'Observer': ('var/jb/usr/libexec/openhc-owner-candidate/openhc-start-observer', '_ohc_target_bluetooth_baseline'),
        'Guard': ('var/jb/usr/libexec/openhc-owner-candidate/openhc-native-guard', '_ohc_guard_exec_accept'),
        'Owner': ('var/jb/usr/libexec/openhc-owner-candidate/openhc-scan-owner', '_ohc_device_owner_import'),
    }
    job_template = ROOT / 'theos/scan-owner-candidate/StartLauncherJob.plist'
    start_header = (ROOT / 'theos/mach-receipt-candidate/StartIngressMach.h').read_text()
    service = re.search(r'^#define OHC_START_SERVICE "([^"]+)"$', start_header, re.M)
    if not service:
        raise RuntimeError('START_MACH_SERVICE_NOT_DEFINED')
    label = service.group(1)
    expected_job = dict(Label=label, MachServices={label: True},
                        ProgramArguments=['/' + roles['Launcher'][0]],
                        RunAtLoad=False, KeepAlive=False, UserName='root')
    if plistlib.loads(job_template.read_bytes()) != expected_job:
        raise RuntimeError('START_JOB_TEMPLATE_DOES_NOT_MATCH_LAUNCHER')
    shutil.copy2(job_template, out / job_template.name)
    manifest['launcher_job_template'] = dict(name=job_template.name, sha256=sha(job_template),
                                             installed=False, loaded=False)
    for target in ('scan-ui', 'scan-owner-candidate'):
        packages = list((ROOT / 'theos' / target / 'packages').glob('*.deb'))
        if len(packages) != 1:
            raise RuntimeError('EXPECTED_ONE_PACKAGE:' + target)
        package = packages[0]
        command = ['python3', 'scripts/check-scan-demo-archive.py', '--require-xz', str(package)]
        if target == 'scan-owner-candidate':
            command = ['python3', 'scripts/check-scan-owner-package.py', '--candidate', '--observer', str(package)]
        (out / (target + '-archive-audit.log')).write_text(run(*command))
        shutil.copy2(package, out / package.name)
        manifest['packages'].append(dict(name=package.name, sha256=sha(package)))
        with tempfile.TemporaryDirectory(prefix='p1-audit-') as temp:
            run('dpkg-deb', '-x', str(package), temp)
            for role, (relative, symbol) in roles.items():
                binary = Path(temp) / relative
                if not binary.exists():
                    continue
                run('lipo', str(binary), '-verify_arch', 'arm64')
                hashes = run('codesign', '-d', '--verbose=4', str(binary))
                (out / (role + '-signature.txt')).write_text(hashes)
                (out / (role + '-ldid.txt')).write_text(run(signer, '-h', str(binary)))
                match = re.findall(r'^CDHash=([a-fA-F0-9]{40})$', hashes, re.M)
                if len(match) != 1:
                    raise RuntimeError('MISSING_UNIQUE_CDHASH:' + role)
                audit_verifier_pin(public_key, epoch, binary)
                symbols = run('nm', '-g', str(binary))
                if not re.search(r'\b[Tt]\s+' + re.escape(symbol) + r'$', symbols, re.M):
                    raise RuntimeError('START_SYMBOL_NOT_LINKED:' + role + ':' + symbol)
                if role == 'Guard' and not re.search(r'\b[Tt]\s+_ohc_private_stack_start$', symbols, re.M):
                    raise RuntimeError('GUARD_STACK_LIFECYCLE_NOT_LINKED')
                if role == 'Owner':
                    for config_symbol in ('_ohc_owner_configuration_acquire', '_ohc_device_owner_config_digest',
                                          '_ohc_device_nearby_network', '_ohc_device_nearby_network_platform',
                                          '_ohc_hotspot_mis_baseline_off', '_ohc_owner_open_device_trust',
                                          '_ohc_hotspot_radio_read', '_ohc_hotspot_radio_has_station',
                                          '_ohc_hotspot_neighbor_matches',
                                          '_ohc_owner_configuration_from_keychain',
                                          '_ohc_owner_open_protected_trust', '_ohc_start_trust_policy_load'):
                        if not re.search(r'\b[Tt]\s+' + re.escape(config_symbol) + r'$', symbols, re.M):
                            raise RuntimeError('OWNER_CONFIG_SYMBOL_NOT_LINKED:' + config_symbol)
                if role == 'Launcher' and not re.search(
                        r'\b[Tt]\s+_ohc_start_receiver_keychain_matches$', symbols, re.M):
                    raise RuntimeError('RECEIVER_KEYCHAIN_CHECK_NOT_LINKED:' + role)
                if role == 'Guard':
                    for config_symbol in ('_ohc_start_guard_receiver_identity_preflight',
                                          '_ohc_start_guard_media_matches', '_ohc_device_guard_configuration_preflight',
                                          '_ohc_on_demand_guard_bind_recovery',
                                          '_ohc_start_guard_protected_trust_available'):
                        if not re.search(r'\b[Tt]\s+' + re.escape(config_symbol) + r'$', symbols, re.M):
                            raise RuntimeError('GUARD_CONFIG_SYMBOL_NOT_LINKED:' + config_symbol)
                if role == 'Observer':
                    for recovery_symbol in ('_ohc_target_recovery_serve_next', '_ohc_target_recovery_service',
                                            '_ohc_native_fixed_recovery_command'):
                        if not re.search(r'\b[Tt]\s+' + recovery_symbol + r'$', symbols, re.M):
                            raise RuntimeError('OBSERVER_RECOVERY_SYMBOL_NOT_LINKED:' + recovery_symbol)
                entitlements = run(signer, '-e', str(binary))
                (out / (role + '-entitlements.plist')).write_text(entitlements)
                signed_entitlements = plistlib.loads(entitlements.encode()) if entitlements.strip() else {}
                expected_groups = [keychain_group] if keychain_group and role in ('Launcher', 'Guard', 'Owner') else []
                if signed_entitlements.get('keychain-access-groups', []) != expected_groups:
                    raise RuntimeError('KEYCHAIN_GROUP_ENTITLEMENT_MISMATCH:' + role)
                (out / (role + '-dependencies.txt')).write_text(run('otool', '-L', str(binary)))
                manifest['roles'][role] = dict(source_sha=source, path=relative,
                                               sha256=sha(binary), cdhash=match[0].lower(),
                                               linked_symbol=symbol, device_verified=False)
    if set(manifest['roles']) != set(roles):
        raise RuntimeError('P1_ROLES_REQUIRED')
    (out / 'unified-build-manifest.json').write_text(json.dumps(manifest, indent=2) + '\n')
    print('P1_FIVE_ROLE_UNIFIED_BUILD_AUDITED;NO_LEGAL_START;NO_DEVICE_ACCEPTANCE')

if __name__ == '__main__':
    main()
