"""Offline: actual wire code on all hosts; actual process code on POSIX.
No UIKit, BTstack, production access, or CI dispatch.
"""
import argparse
import io
import os
import plistlib
from pathlib import Path
import shutil
import subprocess
import tempfile
import tarfile

ROOT = Path(__file__).resolve().parents[1]
SRC = ROOT / 'theos/scan-inert-diagnostic'


PACKAGE = 'com.gcbond.openhc-inert-diagnostic'
APP = 'var/jb/Applications/OpenHCInertDiagnostic.app'
CHILD = 'var/jb/usr/libexec/openhc-inert-diagnostic/openhc-inert-child'


def check_plist(data):
    info = plistlib.loads(data)
    assert info['CFBundleIdentifier'] == PACKAGE
    assert info['CFBundleExecutable'] == 'OpenHCInertDiagnostic'
    assert 'TEST ONLY' in info['CFBundleDisplayName']
    assert set(info) == {'CFBundleIdentifier', 'CFBundleExecutable', 'CFBundleName',
                         'CFBundleDisplayName', 'CFBundlePackageType', 'CFBundleVersion',
                         'CFBundleShortVersionString', 'LSRequiresIPhoneOS', 'UIDeviceFamily', 'UILaunchScreen'}


def check_control(data):
    fields = dict(line.split(': ', 1) for line in data.decode().splitlines() if line)
    assert fields['Package'] == PACKAGE and fields['Version'] == '0.1.0'
    assert fields['Architecture'] == 'iphoneos-arm64' and fields['Depends'] == 'firmware (>= 15.0)'
    assert set(fields) <= {'Package', 'Name', 'Version', 'Architecture', 'Description',
                           'Maintainer', 'Author', 'Section', 'Depends', 'Installed-Size'}


def check_source():
    make = (SRC / 'Makefile').read_text()
    statements = [line.strip() for line in make.splitlines() if line.strip() and not line.lstrip().startswith('#')]
    assert statements == [
        'ARCHS = arm64', 'TARGET = iphone:clang:latest:15.0', 'THEOS_PACKAGE_SCHEME = rootless',
        'THEOS_PLATFORM_DEB_COMPRESSION_TYPE = xz', 'include $(THEOS)/makefiles/common.mk',
        'override _THEOS_PLATFORM_DPKG_DEB := $(THEOS_PROJECT_DIR)/../../scripts/scan-demo-dpkg-deb.sh',
        'APPLICATION_NAME = OpenHCInertDiagnostic',
        'OpenHCInertDiagnostic_FILES = InertUIKit.m InertDeniedLinks.m InertProcess.c ../scan-ui/ReceiverController.m',
        'OpenHCInertDiagnostic_FRAMEWORKS = UIKit Foundation QuartzCore',
        'OpenHCInertDiagnostic_CFLAGS = -DID_PARENT_ONLY',
        'OpenHCInertDiagnostic_OBJCFLAGS = -fobjc-arc', 'TOOL_NAME = openhc-inert-child',
        'openhc-inert-child_FILES = InertChild.c InertProcess.c',
        'openhc-inert-child_CFLAGS = -DID_CHILD_ONLY',
        'openhc-inert-child_INSTALL_PATH = /usr/libexec/openhc-inert-diagnostic',
        'include $(THEOS_MAKE_PATH)/application.mk', 'include $(THEOS_MAKE_PATH)/tool.mk',
    ]
    writer = (ROOT / 'scripts/scan-demo-dpkg-deb.sh').read_text()
    assert [line.strip() for line in writer.splitlines() if line.strip() and not line.lstrip().startswith('#')] == [
        'set -eu', 'exec dpkg-deb --root-owner-group "$@"',
    ]
    assert not (SRC / 'layout').exists()
    assert sorted((SRC / 'Resources').iterdir()) == [SRC / 'Resources/Info.plist']
    check_plist((SRC / 'Resources/Info.plist').read_bytes())
    check_control((SRC / 'control').read_bytes())
    print('INERT_SOURCE_BUILD_ALLOWLIST_OK')


def check_deb(path):
    def dpkg(option):
        return subprocess.check_output(['dpkg-deb', option, path], timeout=20)

    def archive(option, allowed):
        with tarfile.open(fileobj=io.BytesIO(dpkg(option)), mode='r:') as archive:
            files, seen = {}, set()
            for member in archive:
                name = member.name.removeprefix('./').rstrip('/')
                assert name not in seen and not member.mode & 0o7000, name
                assert (member.uid, member.gid) == (0, 0), name
                seen.add(name)
                if member.isdir():
                    assert name in ('', '.') or any(p.startswith(name + '/') for p in allowed), name
                else:
                    assert member.isfile() and name in allowed and member.size <= 16 * 1024 * 1024, name
                    assert bool(member.mode & 0o111) == allowed[name], name
                    files[name] = archive.extractfile(member).read()
            assert set(files) == set(allowed)
            return files

    check_control(archive('--ctrl-tarfile', {'control': False})['control'])
    files = archive('--fsys-tarfile', {APP + '/Info.plist': False, APP + '/OpenHCInertDiagnostic': True, CHILD: True})
    check_plist(files[APP + '/Info.plist'])
    print('INERT_DEB_CONTENT_ALLOWLIST_OK; Mach-O/signing review still required')


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('--deb', type=Path, help='audit an already built package; never install or build it')
    args = parser.parse_args()
    check_source()
    if args.deb:
        check_deb(args.deb)
    cc = ['zig', 'cc'] if shutil.which('zig') else ['cc']
    flags = ['-std=c11', '-Wall', '-Wextra', '-Werror', '-pedantic']
    with tempfile.TemporaryDirectory(prefix='openhc-inert-') as tmp:
        work = Path(tmp)
        exe = work / ('wire.exe' if os.name == 'nt' else 'wire')
        subprocess.run(cc + flags + [SRC / 'InertWireTest.c', '-o', exe], check=True, timeout=120)
        subprocess.run([exe], check=True, timeout=10)
        if os.name == 'nt':
            for name, define in [('parent', 'ID_PARENT_ONLY'), ('child', 'ID_CHILD_ONLY'), ('test', 'ID_PARENT_ONLY')]:
                subprocess.run(cc + flags + ['-target', 'aarch64-linux-musl', '-D' + define,
                               '-c', SRC / ('InertProcessTest.c' if name == 'test' else 'InertProcess.c'), '-o', work / (name + '.o')],
                               check=True, timeout=120)
            print('INERT_POSIX_CROSS_COMPILE_ONLY; UIKit/target and POSIX execution not proven')
            return
        child, driver = work / 'child', work / 'driver'
        subprocess.run(cc + flags + ['-DID_CHILD_ONLY', SRC / 'InertChild.c', SRC / 'InertProcess.c',
                       '-o', child], check=True, timeout=120)
        subprocess.run(cc + flags + [SRC / 'InertProcessTest.c', SRC / 'InertProcess.c',
                       '-o', driver], check=True, timeout=120)
        subprocess.run([driver, child, work], check=True, timeout=20)


if __name__ == '__main__':
    main()
