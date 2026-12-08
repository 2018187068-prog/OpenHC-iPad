"""Strict target compilation and optional OS-fixture-only observer socket test."""
import argparse
import os
from pathlib import Path
import shlex
import shutil
import subprocess
import tempfile


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--cc', default=os.environ.get('CC', 'cc'), help='fixture compiler')
    parser.add_argument('--target-cc', help='override production compiler (e.g. zig cc -target aarch64-macos.11.0)')
    parser.add_argument('--compile-only', action='store_true', help='link but do not run the POSIX fixture')
    parser.add_argument('--inventory-root', action='store_true', help='run read-only Darwin inventory ABI check via sudo -n')
    parser.add_argument("--export-dir", type=Path, help="retain the iOS arm64 diagnostic executable")
    args = parser.parse_args()
    if args.export_dir and (os.sys.platform != "darwin" or args.target_cc):
        parser.error("--export-dir requires the native iPhoneOS SDK compiler")
    root = Path(__file__).resolve().parents[1]
    owner = root / 'theos' / 'scan-owner'
    strict = ['-std=c11', '-Wall', '-Wextra', '-Werror', '-pedantic']
    target = shlex.split(args.target_cc) if args.target_cc else (
        ['xcrun', '--sdk', 'iphoneos', 'clang', '-arch', 'arm64', '-miphoneos-version-min=15.0']
        if os.sys.platform == 'darwin' else None)
    collector = str(owner / 'ScanTargetRecoveryFacts.c')
    with tempfile.TemporaryDirectory(prefix='scan-target-recovery-') as temp:
        out = Path(temp)
        if os.sys.platform == 'darwin':
            subprocess.run(['xcrun', '--sdk', 'macosx', 'clang', *strict, '-c', collector,
                            '-o', str(out / 'macos.o')], check=True, timeout=90)
        if os.sys.platform == 'darwin':
            inventory = out / 'inventory-abi'
            subprocess.run([
                'xcrun', '--sdk', 'macosx', 'clang', *strict,
                '-DOHC_TARGET_LIBPROC_OPAQUE_TEST',
                str(root / 'scripts/scan-target-inventory-abi-tests.c'), collector,
                *(str(owner / (name + '.c')) for name in (
                    'ScanRecoveryObserverChannel', 'ScanRecoveryJournal', 'ScanRecoveryRecord', 'ScanNativeRecoveryCandidate',
                    'ScanNativeAuthorityUnavailable', 'ScanLeaseChannel', 'ScanLeaseProtocol',
                    'ScanPrivateStackEndpoint', 'ScanPrivateStackObservation')),
                '-o', str(inventory),
            ], check=True, timeout=120)
            if not args.compile_only:
                subprocess.run([str(inventory)], check=True, timeout=10)
                if args.inventory_root:
                    subprocess.run(['sudo', '-n', str(inventory)], check=True, timeout=10)
                    coverage = subprocess.run(['sudo', '-n', str(inventory), '--coverage'], timeout=10)
                    if coverage.returncode not in (0, 83):
                        raise RuntimeError(f'inventory coverage diagnostic failed: {coverage.returncode}')
        if target:
            subprocess.run([*target, *strict, '-c', collector, '-o', str(out / 'target.o')], check=True, timeout=90)
            subprocess.run([
                *target, *strict, str(root / 'scripts/scan-target-inventory-abi-tests.c'), collector,
                *(str(owner / (name + '.c')) for name in (
                    'ScanRecoveryObserverChannel', 'ScanRecoveryJournal', 'ScanRecoveryRecord', 'ScanNativeRecoveryCandidate',
                    'ScanNativeAuthorityUnavailable', 'ScanLeaseChannel', 'ScanLeaseProtocol',
                    'ScanPrivateStackEndpoint', 'ScanPrivateStackObservation')),
                '-o', str(out / 'target-inventory-abi'),
            ], check=True, timeout=120)
            if args.export_dir:
                args.export_dir.mkdir(parents=True, exist_ok=True)
                shutil.copy2(out / 'target-inventory-abi', args.export_dir / 'target-inventory-abi')
            print('SCAN_TARGET_RECOVERY_DARWIN_BUILD_OK;INVENTORY_ABI_LINKED;NOT_DEVICE_EXECUTED', flush=True)
        fixture = out / 'fixture'
        cc = shlex.split(args.cc)
        fixture_clock = out / 'fixture-clock.o'
        subprocess.run([
            *cc, *strict, '-Dclock_gettime=ohc_fixture_clock_gettime',
            '-c', str(owner / 'ScanLeaseChannel.c'), '-o', str(fixture_clock),
        ], check=True, timeout=90)
        subprocess.run([
            *cc, *strict, '-DOHC_TARGET_RECOVERY_TEST_LINK', str(fixture_clock),
            str(root / 'scripts' / 'scan-target-recovery-facts-tests.c'), collector,
            *(str(owner / (name + '.c')) for name in (
                'ScanRecoveryObserverChannel', 'ScanRecoveryJournal', 'ScanRecoveryRecord', 'ScanNativeRecoveryCandidate',
                'ScanNativeAuthorityUnavailable', 'ScanLeaseProtocol',
                'ScanPrivateStackEndpoint', 'ScanPrivateStackObservation',
                'ScanRecoveryPreparation', 'ScanOnDemandFacts', 'ScanOnDemandJournal',
            )), '-o', str(fixture),
        ], check=True, timeout=120)
        if not args.compile_only:
            subprocess.run([str(fixture)], check=True, timeout=20)


if __name__ == '__main__':
    main()
