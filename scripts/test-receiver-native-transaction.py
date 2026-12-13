"""Inert executable checks of production journal/descriptor implementation.
No installed paths, service/radio commands, target keys or device access.
Windows executes portable record logic; POSIX executes real storage/process/FD
checks. Darwin additionally compiles deployment objects against iphoneos SDK.
"""
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile

ROOT = Path(__file__).resolve().parents[1]
OWNER = 'theos/scan-owner/'
COMMON = ['-std=c11', '-Wall', '-Wextra', '-Werror', '-pedantic']
CORE = [OWNER + 'ScanRecoveryRecord.c', OWNER + 'ScanNativeRecoveryCandidate.c']
POSIX = ['scripts/receiver-recovery-posix-tests.c'] + CORE + [
    OWNER + 'ScanRecoveryJournal.c', OWNER + 'ScanPrivateDescriptors.c']


def checked_config_custody(header):
    if sys.platform != 'darwin':
        raise SystemExit('Checked config custody requires the macOS host Foundation SDK/runtime')
    if not header.is_file():
        raise SystemExit('Checked config custody requires the current generated OpenHCBridge header')
    cc = ['xcrun', '--sdk', 'macosx', 'clang']
    with tempfile.TemporaryDirectory(prefix='ohc-checked-config-custody-') as tmp:
        scratch = Path(tmp)
        include = scratch / 'OpenHCBridge'
        include.mkdir()
        shutil.copyfile(header, include / 'OpenHCBridge.h')
        custodian = scratch / 'custodian'
        recipient = scratch / 'recipient'
        subprocess.run(cc + COMMON + POSIX + ['-o', str(custodian)],
                       cwd=ROOT, check=True, timeout=120)
        provider = scratch / 'device-owner-configuration.o'
        subprocess.run(cc + ['-fobjc-arc', '-Wall', '-Wextra', '-Werror', '-isystem', tmp,
                             '-DOHC_START_KEYCHAIN_ACCESS_GROUP="synthetic"',
                             '-Dohc_owner_configuration_acquire=ohc_test_device_owner_configuration_acquire',
                             '-c', OWNER + 'ScanDeviceOwnerConfiguration.m', '-o', str(provider)],
                       cwd=ROOT, check=True, timeout=60)
        # The generated header types the gate's selectors. The test supplies
        # synthetic objects; there is no load/link of an iOS Bridge binary.
        subprocess.run(cc + ['-fobjc-arc', '-Wall', '-Wextra', '-Werror',
                             '-DOHC_OWNER_REQUIRE_PRIVATE_RELEASE',
                             '-isystem', tmp, '-framework', 'Foundation',
                             'scripts/receiver-config-custody-darwin-tests.m',
                             OWNER + 'ScanOwnerConfiguration.m',
                             OWNER + 'ScanOwnerKeychainConfiguration.m',
                             OWNER + 'ScanPrivateDescriptors.c', str(provider)] + CORE + ['-o', str(recipient)],
                       cwd=ROOT, check=True, timeout=120)
        subprocess.run([str(custodian), 'checked-config-custody', str(recipient)],
                       cwd=ROOT, check=True, timeout=20)
        for variant, flags in (('original', []), ('demo', ['-DOHC_DEMO_LOCAL_OWNER'])):
            network = scratch / ('deferred-device-nearby-' + variant)
            subprocess.run(cc + ['-fobjc-arc', '-Wall', '-Wextra', '-Werror', '-isystem', tmp,
                                 '-framework', 'Foundation', 'scripts/deferred-device-nearby-darwin-tests.m',
                                 OWNER + 'ScanDeviceNearbyNetwork.m', '-o', str(network)] + flags,
                           cwd=ROOT, check=True, timeout=60)
            subprocess.run([str(network)], cwd=ROOT, check=True, timeout=20)

def main():
    cc = ['zig', 'cc'] if shutil.which('zig') else ['cc']
    with tempfile.TemporaryDirectory(prefix='ohc-inert-recovery-') as tmp:
        def executable(name, sources):
            target = Path(tmp) / (name + ('.exe' if os.name == 'nt' else ''))
            subprocess.run(cc + COMMON + sources + ['-o', str(target)],
                           cwd=ROOT, check=True, timeout=120)
            subprocess.run([str(target)], cwd=ROOT, check=True, timeout=25)
        core = CORE
        executable('records', ['scripts/receiver-recovery-record-tests.c'] + core)
        if os.name != 'nt':
            executable('posix', POSIX)
            executable('maintenance', ['-Drenameat=ohc_test_renameat', '-Dfsync=ohc_test_fsync', '-Dwrite=ohc_test_write', 'scripts/scan-start-maintenance-posix-tests.c'] + CORE +
                       [OWNER + 'ScanRecoveryJournal.c'])
            if os.geteuid() == 0:
                executable('maintenance-namespace', [f'-DOHC_DEVICE_STACK_PARENT="{Path(tmp).resolve()}/stack-parent"',
                           'scripts/scan-start-maintenance-namespace-posix-tests.c',
                           OWNER + 'ScanDevicePrivateStackRoot.c', OWNER + 'ScanPrivateStackSessionCreate.c'])
        else:
            print('RECOVERY_POSIX_RUNTIME_NOT_RUN=Windows;NO_PLATFORM_ACCEPTANCE')
        if sys.platform == 'darwin':
            target = Path(tmp) / 'native-fixed-transaction'
            darwin = [OWNER + name for name in (
                'ScanRecoveryJournal.c', 'ScanPrivateDescriptors.c', 'ScanStartRoleIssuer.c',
                'ScanLeaseChannel.c', 'ScanLeaseProtocol.c',
            )]
            subprocess.run(cc + COMMON + ['scripts/receiver-native-transaction-darwin-tests.c'] + core +
                           darwin + ['-o', str(target)], cwd=ROOT, check=True, timeout=120)
            for mode in ['restore', 'spawn-failure', 'storage-failure', 'binding-mutation',
                         'prearm-missing-off', 'arm-intent-expiry', 'release-intent-expiry',
                         'release-grant-expiry', 'owner-lease-expiry', 'owner-lease-rollback',
                         'launcher-spawn-expiry']:
                subprocess.run([str(target), mode], cwd=ROOT, check=True, timeout=20)
            sdk = subprocess.check_output(['xcrun', '--sdk', 'iphoneos', '--show-sdk-path'],
                                          text=True).strip()
            sources = ['ScanRecoveryRecord.c', 'ScanRecoveryJournal.c', 'ScanPrivateDescriptors.c',
                       'ScanNativeRecoveryCandidate.c', 'ScanNativeFixedCandidate.c',
                       'ScanNativeAuthorityUnavailable.c', 'ScanNativeGuardCandidateMain.c',
                       'ScanNativeLauncherCandidateMain.c', 'ScanNativeLease.c']
            for name in sources:
                subprocess.run(['xcrun', '--sdk', 'iphoneos', 'clang', '-isysroot', sdk,
                                '-arch', 'arm64', '-miphoneos-version-min=15.0'] + COMMON +
                               ['-c', OWNER + name, '-o', str(Path(tmp) / (name + '.o'))],
                               cwd=ROOT, check=True, timeout=60)
            print('RECOVERY_IPHONEOS_ARM64_OBJECTS_OK=9;NOT_LINKED_OR_DEPLOYED')
    print('NATIVE_TRANSACTION_FOCUSED_OK;NO_TARGET_OR_PHONE_ACCEPTANCE')

if __name__ == '__main__':
    if len(sys.argv) == 3 and sys.argv[1] == '--checked-config-custody':
        checked_config_custody(Path(sys.argv[2]).resolve())
    elif len(sys.argv) == 1:
        main()
    else:
        raise SystemExit('usage: test-receiver-native-transaction.py [--checked-config-custody CURRENT_BRIDGE_HEADER]')
