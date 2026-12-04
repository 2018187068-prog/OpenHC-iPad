"""Validate the inert job's package-source contract without building/loading it."""
from pathlib import Path
import plistlib
import unittest

base = Path(__file__).resolve().parents[1] / 'theos/scan-no-radio-once'
label = 'org.openhc.no-radio-once'
name = 'openhc-no-radio-job-probe'
install_dir = '/usr/libexec/openhc-no-radio-once'
probe_dir = '/private/var/openhc-no-radio-once'
plist_path = f'usr/share/openhc-no-radio-once/{label}.plist'


class LayoutTests(unittest.TestCase):
    def test_only_explicitly_loadable_job_is_staged(self):
        layout = base / 'layout'
        self.assertEqual([p.relative_to(layout).as_posix() for p in layout.rglob('*')
                          if p.is_file() or p.is_symlink()], [plist_path])
        package = dict(line.split(': ', 1) for line in (base / 'control').read_text().splitlines())
        self.assertEqual(package['Package'], label + '-probe')
        self.assertEqual(package['Architecture'], 'iphoneos-arm64')
        self.assertEqual(package['Version'], '0.1.1')
        for name in ('preinst', 'postinst', 'prerm', 'postrm', 'triggers'):
            self.assertFalse((base / name).exists())

    def test_documented_cleanup_uses_only_the_fixed_probe_leaf(self):
        procedure = (base / 'README.md').read_text()
        for item in (probe_dir, f'{probe_dir}/job.sock', f'{probe_dir}/probe.log'):
            self.assertIn(f'`{item}`', procedure)
        self.assertNotIn('/private/var/run/openhc-no-radio-once', procedure)
        self.assertNotIn('/private/var/root/openhc-no-radio-once', procedure)

    def test_job_and_binary_agree_on_fixed_paths_and_socket(self):
        with (base / 'layout' / plist_path).open('rb') as f:
            job = plistlib.load(f)
        self.assertEqual(job, {
            'Label': label,
            'ProgramArguments': ['/var/jb' + install_dir + '/' + name],
            'RunAtLoad': False,
            'StandardOutPath': probe_dir + '/probe.log',
            'Sockets': {'OpenHCNoRadioOnce': {
                'SockType': 'stream', 'SockPassive': True, 'SockPathName': probe_dir + '/job.sock',
                'SockPathMode': 0o600}},
        })
        self.assertIs(job['RunAtLoad'], False)
        self.assertIs(job['Sockets']['OpenHCNoRadioOnce']['SockPassive'], True)
        make = (base / 'Makefile').read_text().splitlines()
        for line in ('THEOS_PACKAGE_SCHEME = rootless', f'TOOL_NAME = {name}',
                     f'{name}_FILES = JobProbe.c', f'{name}_INSTALL_PATH = {install_dir}'):
            self.assertIn(line, make)
        probe = (base / 'JobProbe.c').read_text()
        for value in ('OpenHCNoRadioOnce', probe_dir, probe_dir + '/job.sock'):
            self.assertIn(f'"{value}"', probe)


if __name__ == '__main__':
    unittest.main()
