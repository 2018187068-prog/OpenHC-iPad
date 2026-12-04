#!/usr/bin/env python3
"""Audit the fixed, read-only OpenHC platform-status plugin package."""
import argparse
import hashlib
import importlib.util
import pathlib
import tarfile
import tempfile

spec = importlib.util.spec_from_file_location('scan_archive', pathlib.Path(__file__).with_name('check-scan-demo-archive.py'))
archive_check = importlib.util.module_from_spec(spec)
spec.loader.exec_module(archive_check)

PACKAGE = 'com.gcbond.openhc-platform-status'
LIBRARY = 'var/jb/usr/lib/libopenhcplatformstatus.dylib'
LAYOUT = {'var': 0o755, 'var/jb': 0o755, 'var/jb/usr': 0o755,
          'var/jb/usr/lib': 0o755, LIBRARY: 0o755}


def check(raw, require_xz=False):
    control_raw, data_raw = archive_check.read_deb(raw)
    if require_xz:
        archive_check.require(data_raw.startswith(b'\xfd7zXZ\x00'), 'DATA_COMPRESSION_NOT_XZ')
    control = archive_check.read_tar(control_raw)
    archive_check.require(set(control) == {'control'}, 'PLUGIN_CONTROL_SCRIPTS_OR_EXTRA')
    content = control['control'][1].decode('utf-8')
    fields = dict(line.split(': ', 1) for line in content.splitlines() if ': ' in line)
    archive_check.require(fields.get('Package') == PACKAGE, 'PLUGIN_PACKAGE_ID')
    archive_check.require(fields.get('Version') == '0.1.0', 'PLUGIN_VERSION')
    archive_check.require(fields.get('Architecture') == 'iphoneos-arm64', 'PLUGIN_ARCH')
    archive_check.require(fields.get('Depends') == 'firmware (>= 15.0)', 'PLUGIN_DEPENDS')
    data = archive_check.read_tar(data_raw)
    archive_check.require(set(data) == set(LAYOUT), 'PLUGIN_LAYOUT:'+repr(sorted(data)))
    for name, mode in LAYOUT.items():
        member, payload = data[name]
        archive_check.require(member.mode == mode, 'PLUGIN_MODE:'+name)
        archive_check.require(member.isreg() if name == LIBRARY else member.isdir(), 'PLUGIN_TYPE:'+name)
        if name == LIBRARY:
            magic = payload[:4]
            archive_check.require(magic in (b'\xcf\xfa\xed\xfe', b'\xfe\xed\xfa\xcf',
                                               b'\xca\xfe\xba\xbe', b'\xbe\xba\xfe\xca'), 'PLUGIN_NOT_MACHO')
    return PACKAGE


def fixture(compression='gz'):
    import io
    import tarfile as tf
    def tar(entries):
        b = io.BytesIO()
        with tf.open(fileobj=b, mode='w:'+compression) as out:
            for name, mode, content in entries:
                ti = tf.TarInfo(name); ti.mode=mode; ti.uid=ti.gid=0
                ti.type=tf.DIRTYPE if content is None else tf.REGTYPE
                ti.size=len(content or b'')
                out.addfile(ti, io.BytesIO(content) if content is not None else None)
        return b.getvalue()
    c=tar([('control',0o644,(f'Package: {PACKAGE}\nVersion: 0.1.0\nArchitecture: iphoneos-arm64\nDepends: firmware (>= 15.0)\n').encode())])
    d=tar([(n,m,b'\xcf\xfa\xed\xfe'+b'fixture' if n==LIBRARY else None) for n,m in LAYOUT.items()])
    members=[('debian-binary',b'2.0\n'),('control.tar.'+compression,c),('data.tar.'+compression,d)]
    result=b'!<arch>\n'
    for name,payload in members:
        header=f'{name+"/":<16}{0:<12}{0:<6}{0:<6}{"100644":<8}{len(payload):<10}`\n'.encode()
        result+=header+payload+(b'\n' if len(payload)%2 else b'')
    return result


def self_test():
    package=fixture()
    assert check(package)==PACKAGE
    try:
        check(package,require_xz=True)
    except archive_check.InvalidArchive as error:
        assert str(error)=='DATA_COMPRESSION_NOT_XZ'
    else: raise AssertionError('compression gate did not reject gzip fixture')
    print('PLATFORM_STATUS_PLUGIN_PACKAGE_FIXTURE_OK=2')


def main():
    ap=argparse.ArgumentParser(description=__doc__)
    ap.add_argument('--require-xz',action='store_true')
    ap.add_argument('--self-test',action='store_true')
    ap.add_argument('packages',nargs='*',type=pathlib.Path)
    args=ap.parse_args()
    if args.self_test: self_test()
    for path in args.packages:
        raw=path.read_bytes(); check(raw,args.require_xz)
        print(f'PLATFORM_STATUS_PLUGIN_ARCHIVE_OK package={PACKAGE} sha256={hashlib.sha256(raw).hexdigest()}')
    if not args.self_test and not args.packages: ap.error('provide --self-test or one or more packages')

if __name__=='__main__': main()
