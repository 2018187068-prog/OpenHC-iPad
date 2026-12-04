"""Inject runner tool output; never invoke Apple tools or sign real code."""
import importlib.util
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

here = Path(__file__).resolve().parent
spec = importlib.util.spec_from_file_location('fixture', here / 'test-role-binary-audit.py')
fixtures = importlib.util.module_from_spec(spec)
spec.loader.exec_module(fixtures)

TOOLS = {
    'xcrun': '''case "$*" in
  *--show-sdk-version*) echo 18.5 ;;
  *clang*OHC_ENTRY_ACL=0*) cp "$FIXTURES/base" "${@: -1}" ;;
  *clang*OHC_ENTRY_ACL=1*) cp "$FIXTURES/acl" "${@: -1}" ;;
  *vtool*) printf '%s\\n' 'fixture:' ' cmd LC_BUILD_VERSION' ' platform 2' ' minos 15.0' ' sdk 18.5' ;;
  *otool*) echo 'fixture load command view' ;;
  *) exit 88 ;;
esac
''',
    'ldid': '''case "$*" in
  '-S -Cadhoc -Hsha1 -Hsha256 -Iorg.openhc.no-radio-entry-pair '*) ;;
  '-h '*) echo 'CodeDirectory v=20400 (fixture: no Identifier line)' ;;
  '-e '*) ;;
  *) exit 89 ;;
esac
''',
    'codesign': '''case "$*" in
  '--display --verbose=4 '*) echo 'Ad hoc display variant (fixture)' >&2 ;;
  '--verify --strict -R identifier "org.openhc.no-radio-entry-pair" '*)
    if [[ "$FAIL_VERIFY" == 1 ]]; then echo 'fixture signature verification failed' >&2; exit 9; fi ;;
  *) exit 90 ;;
esac
''',
    'python3': 'exec "$python_exe" "$@"\n',
    'shasum': 'sha256sum "${@:3}"\n',
}
WRAPPER = '''
set -eu
to_shell_path() {
    if [[ "$OSTYPE" == msys* || "$OSTYPE" == cygwin* ]]; then cygpath -u "$1"; else printf '%s' "$1"; fi
}
FIXTURES=$(to_shell_path "$1")
source_script=$(to_shell_path "$2")
python_exe=$(to_shell_path "$3")
export FIXTURES python_exe
export PATH="$FIXTURES:$PATH"
exec bash "$source_script" "$FIXTURES/ldid" "$FIXTURES/out"
'''


def shell():
    return Path(os.environ['ProgramFiles']) / 'Git/bin/bash.exe' if os.name == 'nt' else 'bash'


class BuildAuditTests(unittest.TestCase):
    def run_build(self, *, sdk=0x120500, fail_verify=False):
        with tempfile.TemporaryDirectory(prefix='openhc-entry-build-') as tmp:
            work = Path(tmp)
            (work / 'base').write_bytes(fixtures.entry_fixture(sdk=sdk))
            (work / 'acl').write_bytes(fixtures.entry_fixture(variant=1))
            for name, script in TOOLS.items():
                # macOS has shasum but need not have sha256sum.
                if name == 'shasum' and sys.platform == 'darwin':
                    continue
                path = work / name
                path.write_text('#!/bin/bash\n' + script, encoding='ascii', newline='\n')
                path.chmod(0o700)
            process = subprocess.run([shell(), '-c', WRAPPER, 'fixture', str(work),
                                      str(here / 'build-no-radio-entry-pair.sh'), sys.executable],
                                     env=dict(os.environ, FAIL_VERIFY=str(int(fail_verify))),
                                     capture_output=True, text=True, timeout=30)
            output = process.stdout + process.stderr
            self.assertTrue((work / 'out').is_dir(), output)
            logs = {p.name: p.read_text() for p in (work / 'out').glob('*.txt')}
            return process.returncode, output, logs, (work / 'out/SHA256SUMS').exists()

    def test_numeric_platform_and_display_format_do_not_override_binary(self):
        rc, output, logs, checksums = self.run_build()
        self.assertEqual(rc, 0, output)
        self.assertTrue(checksums)
        self.assertIn('ENTRY_PAIR PASS', output)
        build_view = logs['openhc-entry-main.build.txt']
        self.assertIn('platform 2', build_view)
        # Reproduce 09cf790's original text gate against the same injected view.
        old_gate = r'''sed '1d' | awk '$1=="platform" {platform++; ios+=($2=="IOS")}
            $1=="minos" {minos++; floor+=($2 ~ /^15\.0(\.0)?$/)}
            $1=="sdk" {sdk++; sdk185+=($2 ~ /^18\.5(\.0)?$/)}
            END {exit !(platform==1 && ios==1 && minos==1 && floor==1 && sdk==1 && sdk185==1)}' '''
        old = subprocess.run([shell(), '-c', old_gate], input=build_view, text=True,
                             capture_output=True, timeout=5)
        self.assertEqual((old.returncode, old.stdout, old.stderr), (1, '', ''))
        self.assertIn('CodeDirectory', logs['openhc-entry-main.signature.txt'])
        self.assertIn('Ad hoc display variant', logs['openhc-entry-main.codesign.txt'])

    def test_real_metadata_failure_is_attributed_before_display(self):
        rc, output, logs, checksums = self.run_build(sdk=0x120400)
        self.assertEqual(rc, 1, output)
        self.assertFalse(checksums)
        self.assertIn('FAIL member=openhc-entry-main step=macho-member rc=1', output)
        self.assertIn('REQUIRES_IOS_15_0_SDK_18_5', logs['openhc-entry-main.macho.txt'])
        self.assertNotIn('START member=openhc-entry-main step=vtool', output)

    def test_strict_verification_failure_stops_and_keeps_stderr(self):
        rc, output, logs, checksums = self.run_build(fail_verify=True)
        self.assertEqual(rc, 9, output)
        self.assertFalse(checksums)
        self.assertIn('FAIL member=openhc-entry-main step=codesign-verify rc=9', output)
        self.assertIn('fixture signature verification failed', logs['openhc-entry-main.verify.txt'])
        self.assertNotIn('START member=openhc-entry-acl', output)


if __name__ == '__main__':
    unittest.main(verbosity=2)
