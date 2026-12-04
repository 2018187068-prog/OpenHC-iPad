"""Offline DEB policy tests. No dpkg install, launchctl, network, or device."""
from contextlib import contextmanager
import importlib.util
import io
from pathlib import Path
import plistlib
import tarfile
import unittest
from unittest.mock import patch

here = Path(__file__).resolve().parent


def load(name):
    spec = importlib.util.spec_from_file_location(name, here / (name + '.py'))
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


pkg = load('package-no-radio-entry-jobs')
fixtures = load('test-role-binary-audit')
BINS = {'main': fixtures.entry_fixture(), 'acl': fixtures.entry_fixture(variant=1)}


@contextmanager
def fixture_pins():
    with patch.dict(pkg.MEMBERS, {role: pkg.digest(raw) for role, raw in BINS.items()}):
        yield


def deb(files, control=None):
    def tar(entries):
        buf = io.BytesIO()
        with tarfile.open(fileobj=buf, mode='w:xz') as out:
            for name, mode, raw, link, uid in entries:
                item = tarfile.TarInfo(name)
                item.mode = mode
                item.uid = uid
                if link:
                    item.type = tarfile.SYMTYPE
                    item.linkname = '/var/jb'
                elif raw is None:
                    item.type = tarfile.DIRTYPE
                else:
                    item.size = len(raw)
                out.addfile(item, io.BytesIO(raw) if raw is not None and not link else None)
        return buf.getvalue()

    result = b'!<arch>\n'
    for name, raw in (('debian-binary', b'2.0\n'), ('control.tar.xz', tar(control or [
            ('control', 0o644, pkg.CONTROL, False, 0)])), ('data.tar.xz', tar(files))):
        result += f'{name + "/":<16}{0:<12}{0:<6}{0:<6}{"100644":<8}{len(raw):<10}`\n'.encode()
        result += raw + (b'\n' if len(raw) % 2 else b'')
    return result


def data_entries(binaries=BINS):
    files = pkg.payload(binaries)
    parents = {parent.as_posix() for p in files for parent in Path(p).parents if parent != Path('.')}
    return [(p, 0o755, None, False, 0) for p in sorted(parents)] + [
        (p, m, raw, False, 0) for p, (m, raw) in files.items()]


class PackageTests(unittest.TestCase):
    def test_exact_package_and_explicit_only_jobs(self):
        with fixture_pins():
            entries = data_entries()
            self.assertEqual(pkg.audit_deb(deb(entries)), pkg.digest(deb(entries)))
            jobs = [plistlib.loads(raw) for p, _, raw, _, _ in entries if p.endswith('.plist')]
        self.assertEqual(len(jobs), 2)
        self.assertEqual(len({j['StandardErrorPath'] for j in jobs}), 2)
        for role, job in zip(('main', 'acl'), jobs):
            self.assertEqual(job, {
                'Label': 'org.openhc.no-radio-entry-jobs.' + role,
                'ProgramArguments': ['/var/jb/usr/libexec/openhc-no-radio-entry-jobs/openhc-entry-' + role],
                'UserName': 'root', 'RunAtLoad': False, 'KeepAlive': False,
                'StandardErrorPath': '/private/var/openhc-no-radio-entry-jobs/' + role + '.stderr',
            })
        self.assertFalse(any('LaunchDaemons' in p for p, *_ in entries))

    def test_no_fixed_pair_substitution(self):
        with self.assertRaisesRegex(ValueError, 'PAIR_47313639978_SHA256'):
            pkg.payload(BINS)
        with fixture_pins(), self.assertRaisesRegex(ValueError, 'PAIR_47313639978_SHA256'):
            pkg.payload(dict(BINS, main=BINS['acl']))

    def test_no_maintainer_script(self):
        with fixture_pins(), self.assertRaisesRegex(ValueError, 'NO_MAINTAINER'):
            pkg.audit_deb(deb(data_entries(), [('control', 0o644, pkg.CONTROL, False, 0),
                                             ('postinst', 0o755, b'exit 0\n', False, 0)]))

    def test_unexpected_path_link_uid_or_mode_rejected(self):
        with fixture_pins():
            entries = data_entries()
            prefix, (p, mode, raw, _, _) = entries[:-1], entries[-1]
            cases = [(entries + [('var/jb/Library/LaunchDaemons', 0o755, None, False, 0)], 'DATA_LAYOUT'),
                     (prefix + [(p, mode, None, True, 0)], 'LINK_OR_SPECIAL'),
                     (prefix + [(p, mode, raw, False, 501)], 'OWNER_NOT_ROOT'),
                     (prefix + [(p, 0o755, raw, False, 0)], 'BAD_FILE')]
            for changed, reason in cases:
                with self.subTest(reason=reason), self.assertRaisesRegex(ValueError, reason):
                    pkg.audit_deb(deb(changed))

    def test_reject_implicit_activation(self):
        with fixture_pins():
            entries = data_entries()
            p, mode, raw, _, _ = entries[-1]
            for extra in ({'Sockets': {}}, {'KeepAlive': True}, {'RunAtLoad': True},
                          {'MachServices': {'unexpected': True}}):
                changed = plistlib.dumps(plistlib.loads(raw) | extra)
                with self.subTest(extra=extra), self.assertRaisesRegex(ValueError, 'BAD_FILE'):
                    pkg.audit_deb(deb(entries[:-1] + [(p, mode, changed, False, 0)]))


if __name__ == '__main__':
    unittest.main(verbosity=2)
