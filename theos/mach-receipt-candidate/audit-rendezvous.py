#!/usr/bin/env python3
"""Verify exact rendezvous DEB metadata and extract only its reviewed binaries."""
import argparse
import hashlib
import importlib.util
from pathlib import Path, PurePosixPath
import plistlib

HERE = Path(__file__).resolve().parent
SPEC = importlib.util.spec_from_file_location('archive', HERE.parents[1] / 'scripts/check-scan-demo-archive.py')
archive = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(archive)

PACKAGE = 'com.gcbond.openhc-mach-port-test'
LABEL = 'com.gcbond.openhc.mach-receipt-preflight'
APP = 'var/jb/Applications/OpenHCMachPortTest.app'
BIN = 'var/jb/usr/libexec/openhc-mach-port-test/responder'
JOB = f'var/jb/usr/share/openhc-mach-port-test/{LABEL}.plist'
FILES = {f'{APP}/Info.plist': 0o644, f'{APP}/OpenHCMachPortTest': 0o755, BIN: 0o755, JOB: 0o644}
JOB_VALUE = dict(Label=LABEL, UserName='mobile', ProgramArguments=['/' + BIN],
                 RunAtLoad=False, KeepAlive=False, MachServices={LABEL: True},
                 StandardErrorPath='/private/var/tmp/openhc-mach-port-window/responder.stderr')


def audit(raw):
    control, data = archive.read_deb(raw)
    archive.require(data.startswith(b'\xfd7zXZ\x00'), 'DATA_NOT_XZ')
    controls = archive.read_tar(control)
    archive.require(set(controls) == {'control'} and controls['control'][0].isreg()
                    and controls['control'][0].mode == 0o644, 'CONTROL_LAYOUT')
    expected = (HERE / 'RendezvousControl').read_text().splitlines()
    actual = controls['control'][1].decode().splitlines()
    installed = [line for line in actual if line.startswith('Installed-Size: ')]
    archive.require(len(installed) <= 1 and all(line[16:].isdigit() for line in installed)
                    and sorted(line for line in actual if line not in installed) == sorted(expected), 'CONTROL_FIELDS')
    entries = archive.read_tar(data)
    dirs = {parent.as_posix() for name in FILES for parent in PurePosixPath(name).parents} - {'.'}
    archive.require(set(entries) == dirs | FILES.keys(), 'DATA_LAYOUT')
    for name in dirs:
        archive.require(entries[name][0].isdir() and entries[name][0].mode == 0o755, name)
    for name, mode in FILES.items():
        archive.require(entries[name][0].isreg() and entries[name][0].mode == mode, name)
    archive.require(plistlib.loads(entries[JOB][1]) == JOB_VALUE, 'JOB_SCOPE')
    info = plistlib.loads(entries[f'{APP}/Info.plist'][1])
    archive.require(info == plistlib.loads((HERE / 'RendezvousApp.plist').read_bytes())
                    and info['CFBundleIdentifier'] == PACKAGE, 'APP_SCOPE')
    return {Path(name).name: entries[name][1] for name, mode in FILES.items() if mode == 0o755}


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('deb', type=Path)
    parser.add_argument('--binary-dir', type=Path, required=True)
    args = parser.parse_args()
    archive.require(args.deb.name == f'{PACKAGE}_0.1.0_iphoneos-arm64.deb', 'PACKAGE_FILENAME')
    raw = args.deb.read_bytes()
    binaries = audit(raw)
    args.binary_dir.mkdir()
    for name, binary in binaries.items():
        (args.binary_dir / name).write_bytes(binary)
    print(f'RENDEZVOUS_LAYOUT_OK sha256={hashlib.sha256(raw).hexdigest()}')
