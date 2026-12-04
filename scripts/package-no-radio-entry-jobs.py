"""Build/audit an inert rootless DEB from the exact previously audited pair."""
import argparse
import hashlib
import importlib.util
from pathlib import Path
import plistlib
import stat
import subprocess
import tempfile
from pathlib import PurePosixPath


def sibling(name):
    spec = importlib.util.spec_from_file_location(name, Path(__file__).with_name(name + '.py'))
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


archive = sibling('check-scan-demo-archive')
macho = sibling('audit-role-binary')
PACKAGE = 'org.openhc.no-radio-entry-jobs'
VERSION = '0.1.0'
DEB = f'{PACKAGE}_{VERSION}_iphoneos-arm64.deb'
PREFIX = 'var/jb/usr/libexec/openhc-no-radio-entry-jobs'
LOGS = '/private/var/openhc-no-radio-entry-jobs'
MEMBERS = {
    'main': 'f8d4117b1cc82852b5fc97e26320938d43d0935757d36ab21535e09c9f366625',
    'acl': 'bd4fdcf3faeb82c9fa431993a9ace86f190c897e11fb7630b07398eabb16688f',
}
CONTROL = (f'Package: {PACKAGE}\nVersion: {VERSION}\nArchitecture: iphoneos-arm64\n'
           'Depends: firmware (>= 15.0)\nMaintainer: OpenHC-iPad validation\n'
           'Section: Development\nDescription: Inactive no-radio launchd entry diagnostics\n').encode()
require = archive.require


def digest(raw):
    return hashlib.sha256(raw).hexdigest()


def job(role):
    return {
        'Label': f'{PACKAGE}.{role}',
        'ProgramArguments': [f'/{PREFIX}/openhc-entry-{role}'],
        'UserName': 'root',
        'RunAtLoad': False,
        'KeepAlive': False,
        'StandardErrorPath': f'{LOGS}/{role}.stderr',
    }


def audit_pair(binaries):
    for role, expected in MEMBERS.items():
        require(digest(binaries[role]) == expected, f'PAIR_47313639978_SHA256:{role}')
    macho.compare_entry_pair(*(macho.audit(binaries[role], entry_pair=True) for role in MEMBERS))


def payload(binaries):
    audit_pair(binaries)
    files = {}
    for role, binary in binaries.items():
        files[f'{PREFIX}/openhc-entry-{role}'] = (0o755, binary)
        files[f'{PREFIX}/{PACKAGE}.{role}.plist'] = (0o644, plistlib.dumps(job(role)))
    return files


def audit_deb(raw):
    control_raw, data_raw = archive.read_deb(raw)
    require(data_raw.startswith(b'\xfd7zXZ\x00'), 'EXPECTED_XZ_DATA')
    controls = archive.read_tar(control_raw)
    require(set(controls) == {'control'}, 'NO_MAINTAINER_SCRIPTS_OR_TRIGGERS')
    info, content = controls['control']
    require(info.isreg() and info.mode == 0o644 and not info.pax_headers and content == CONTROL,
            'CONTROL_MISMATCH')
    data = archive.read_tar(data_raw)
    paths = {f'{PREFIX}/openhc-entry-{r}' for r in MEMBERS}
    paths |= {f'{PREFIX}/{PACKAGE}.{r}.plist' for r in MEMBERS}
    dirs = {parent.as_posix() for p in paths for parent in PurePosixPath(p).parents if parent != PurePosixPath('.')}
    require(set(data) == paths | dirs, 'UNEXPECTED_DATA_LAYOUT')
    for name, (member, _) in data.items():
        require(not member.pax_headers, f'UNEXPECTED_EXTENDED_METADATA:{name}')
        if name in dirs:
            require(member.isdir() and member.mode == 0o755, f'BAD_DIRECTORY:{name}')
        else:
            require(member.isreg(), f'BAD_FILE:{name}')
    binaries = {role: data[f'{PREFIX}/openhc-entry-{role}'][1] for role in MEMBERS}
    for name, (mode, expected) in payload(binaries).items():
        member, actual = data[name]
        require(member.isreg() and member.mode == mode and actual == expected, f'BAD_FILE:{name}')
    return digest(raw)


def build(pair_dir, output):
    require(output.name == DEB, f'EXPECTED_OUTPUT_NAME:{DEB}')
    require(not output.exists() and not output.is_symlink(), 'OUTPUT_ALREADY_EXISTS')
    binaries = {}
    for role in MEMBERS:
        source = pair_dir / f'openhc-entry-{role}'
        require(stat.S_ISREG(source.lstat().st_mode), f'INPUT_NOT_REGULAR:{role}')
        binaries[role] = source.read_bytes()
    files = payload(binaries)
    with tempfile.TemporaryDirectory(prefix='openhc-entry-jobs-') as work:
        work = Path(work)
        stage = work / 'stage'
        for name, (mode, raw) in (files | {'DEBIAN/control': (0o644, CONTROL)}).items():
            target = stage / name
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_bytes(raw)
            target.chmod(mode)
        for path in [stage, *(p for p in stage.rglob('*') if p.is_dir())]:
            path.chmod(0o755)
        scratch = work / DEB
        subprocess.run(['dpkg-deb', '--root-owner-group', '-Zxz', '--build', stage, scratch],
                       check=True, timeout=60)
        raw = scratch.read_bytes()
        sha = audit_deb(raw)
        with output.open('xb') as handle:
            handle.write(raw)
    return sha


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--pair-dir', type=Path, help='exact run 47313639978 entry pair; omit for audit only')
    parser.add_argument('deb', type=Path)
    args = parser.parse_args()
    try:
        sha = build(args.pair_dir, args.deb) if args.pair_dir else audit_deb(args.deb.read_bytes())
    except (ValueError, OSError, subprocess.SubprocessError) as exc:
        parser.exit(1, f'ENTRY_JOBS_PACKAGE_REJECTED: {exc}\n')
    print(f'ENTRY_JOBS_PACKAGE_OK sha256={sha} path={args.deb}')


if __name__ == '__main__':
    main()
