"""Exercise the actual preflight exec/FD/report boundary; no target operations."""
import importlib.util
import os
from pathlib import Path
import shutil
import signal
import subprocess
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
spec = importlib.util.spec_from_file_location('preflight_report',
    Path(__file__).with_name('check-launch-preflight.py'))
reader = importlib.util.module_from_spec(spec)
spec.loader.exec_module(reader)
REPORT = b"""schema=openhc-launch-preflight-v1
platform=darwin
ambient_close=cloexec-default
machine=iPad5,1
os_release=21.7.0
os_build=19H999
rootless_link=1
transport_ok=1
ambient_fd_closed=1
child_reaped=1
spawn_error=0
peer_token_errno=0
peer_token_child_pid_match=1
peer_ids_match=1
issuer_authority=0
independent_recovery=0
production_admission=deny-all
"""


class ReportChecks(unittest.TestCase):
    def test_metadata_is_not_authority(self):
        report = reader.check(REPORT, target=True)
        self.assertEqual(report['issuer_authority'], 0)
        self.assertEqual(report['independent_recovery'], 0)

    def test_reject_conflicting_unknown_or_sensitive_output(self):
        for suffix in (b'issuer_authority=0\n', b'pid=123\n', b'key=redacted\n',
                       b'address=127.0.0.1\n', b'token=0000\n'):
            with self.subTest(suffix=suffix), self.assertRaises(ValueError):
                reader.check(REPORT + suffix)

    def test_reject_false_acceptance_or_incomplete_cleanup(self):
        for old, new in (
            (b'issuer_authority=0', b'issuer_authority=1'),
            (b'independent_recovery=0', b'independent_recovery=1'),
            (b'production_admission=deny-all', b'production_admission=allow'),
            (b'child_reaped=1', b'child_reaped=0'),
            (b'ambient_fd_closed=1', b'ambient_fd_closed=0'),
            (b'spawn_error=0', b'spawn_error=2'),
            (b'transport_ok=1', b'transport_ok=0'),
            (b'peer_token_errno=0', b'peer_token_errno=42'),
        ):
            with self.subTest(new=new), self.assertRaises(ValueError):
                reader.check(REPORT.replace(old, new))

    def test_unsupported_peer_api_remains_unproven(self):
        value = REPORT.replace(b'peer_token_errno=0', b'peer_token_errno=42').replace(
            b'peer_token_child_pid_match=1', b'peer_token_child_pid_match=0').replace(
            b'peer_ids_match=1', b'peer_ids_match=0')
        self.assertEqual(reader.check(value)['peer_token_errno'], 42)

    def test_strict_redaction_size_and_field_grammar(self):
        for value in (REPORT * 100, REPORT.replace(b'iPad5,1', b'/private/path'),
                      REPORT.replace(b'child_reaped=1', b'child_reaped=2'),
                      REPORT.replace(b'spawn_error=0', b'spawn_error=-1'),
                      REPORT.replace(b'schema=openhc', b'schema=other'),
                      REPORT.replace(b'os_build=19H999\n', b'')):
            with self.subTest(value=value[:30]), self.assertRaises(ValueError):
                reader.check(value)

    def test_host_is_not_target_evidence(self):
        for old, new in ((b'iPad5,1', b'arm64'), (b'rootless_link=1', b'rootless_link=0'),
                         (b'19H999', b'unavailable')):
            with self.subTest(new=new), self.assertRaises(ValueError):
                reader.check(REPORT.replace(old, new), target=True)


def native_checks():
    cc = ['zig', 'cc'] if shutil.which('zig') else ['cc']
    source = str(ROOT / 'theos/scan-owner/ScanLaunchPreflight.c')
    strict = ['-std=c11', '-Wall', '-Wextra', '-Werror', '-pedantic']
    with tempfile.TemporaryDirectory(prefix='ohc-launch-preflight-') as temporary:
        binary = Path(temporary) / 'preflight'
        target = ['-target', 'aarch64-linux-musl'] if os.name == 'nt' else []
        subprocess.run(cc + target + strict + [source, '-o', str(binary)],
                       check=True, timeout=120)
        if os.name == 'nt':
            print('PREFLIGHT_POSIX_CROSS_COMPILE_OK;RUNTIME_NOT_RUN=Windows')
        else:
            for iteration in range(3):
                # Parent must recover wait custody even with ignored SIGCHLD
                # inherited from its launcher. Its spawned child resets signals.
                result = subprocess.run([str(binary), '--preflight'], capture_output=True,
                    env=dict(os.environ, OPENHC_ALLOW='1', OPENHC_ROLE='root',
                             OPENHC_RECOVERED='1'), timeout=5,
                    preexec_fn=lambda: signal.signal(signal.SIGCHLD, signal.SIG_IGN))
                assert result.returncode == 0, (result.returncode, result.stdout, result.stderr)
                report = reader.check(result.stdout)
                assert not result.stderr
                assert report['platform'] == ('darwin' if sys.platform == 'darwin' else 'posix-harness')
                print('PREFLIGHT_REAL_SELF_EXEC_FD_CASE_OK=' + str(iteration + 1))
            for args in ([], ['START'], ['--preflight', 'root']):
                denied = subprocess.run([str(binary)] + args, capture_output=True, timeout=3)
                assert denied.returncode == 64 and not denied.stdout and not denied.stderr
            child = subprocess.run([str(binary), '--child'], capture_output=True, timeout=3)
            assert child.returncode == 80 and not child.stdout and not child.stderr
        # Separate test executables include the exact implementation.
        # No fault mode or test switch is linked into the packaged tool.
        wrappers = {
            'spawn-failure': r'''
#define main preflight_entry
#define posix_spawn preflight_spawn_fail
#include "ScanLaunchPreflight.c"
#undef main
#undef posix_spawn
int preflight_spawn_fail(pid_t *p,const char *s,const posix_spawn_file_actions_t *f,
const posix_spawnattr_t *a,char *const v[],char *const e[]) {
(void)p;(void)s;(void)f;(void)a;(void)v;(void)e;return ENOENT;
}
int main(int argc,char **argv){return preflight_entry(argc,argv);}
''',
            'child-timeout': r'''
#define main preflight_entry
#include "ScanLaunchPreflight.c"
#undef main
int main(int argc,char **argv) {
if(argc==2 && !strcmp(argv[1],"--child")) {
    struct timespec delay={10,0};(void)nanosleep(&delay,NULL);return 0;
}
return preflight_entry(argc,argv);
}
''',
        }
        for case, contents in wrappers.items():
            wrapper = Path(temporary) / (case + '.c')
            wrapper.write_text(contents, encoding='ascii')
            fault = Path(temporary) / case
            subprocess.run(cc + target + strict + ['-I', str(ROOT / 'theos/scan-owner'),
                str(wrapper), '-o', str(fault)], check=True, timeout=120)
            if os.name == 'nt':
                print('PREFLIGHT_FAILURE_CROSS_COMPILE_OK=' + case + ';RUNTIME_NOT_RUN=Windows')
                continue
            result = subprocess.run([str(fault), '--preflight'], capture_output=True, timeout=5)
            assert result.returncode == 1 and not result.stderr
            fields = dict(line.split('=', 1) for line in result.stdout.decode('ascii').splitlines())
            assert fields['transport_ok'] == '0' and fields['issuer_authority'] == '0'
            assert fields['child_reaped'] == ('1' if case == 'child-timeout' else '0')
            assert fields['production_admission'] == 'deny-all'
            with unittest.TestCase().assertRaises(ValueError):
                reader.check(result.stdout)
            print('PREFLIGHT_REAL_FAILURE_CLEANUP_OK=' + case)
        if sys.platform == 'darwin':
            sdk = subprocess.check_output(['xcrun', '--sdk', 'iphoneos', '--show-sdk-path'],
                                          text=True).strip()
            subprocess.run(['xcrun', '--sdk', 'iphoneos', 'clang', '-isysroot', sdk,
                '-arch', 'arm64', '-miphoneos-version-min=15.0'] + strict +
                [source, '-o', str(Path(temporary) / 'preflight-ios')], check=True, timeout=90)
            print('PREFLIGHT_IPHONEOS_ARM64_LINK_OK;RUNTIME_NOT_RUN=1')


if __name__ == '__main__':
    outcome = unittest.TextTestRunner(verbosity=2).run(
        unittest.defaultTestLoader.loadTestsFromTestCase(ReportChecks))
    if not outcome.wasSuccessful():
        raise SystemExit(1)
    native_checks()
    print('LAUNCH_PREFLIGHT_SOFTWARE_OK;ISSUER_CONFIG_RECOVERY_UNPROVEN')
