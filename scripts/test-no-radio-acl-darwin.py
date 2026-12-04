"""SDK link smoke and real Mac temporary-directory ACL controls; no device or CI."""
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

base = Path(__file__).resolve().parents[1] / 'theos/scan-no-radio-once'
flags = ['-std=c11', '-Wall', '-Wextra', '-Werror']


def run(*args):
    return subprocess.run(list(map(str, args)), capture_output=True, text=True, timeout=45)


@unittest.skipUnless(sys.platform == 'darwin', 'requires macOS and Apple SDKs')
class AclTests(unittest.TestCase):
    def test_iphoneos_declares_and_links_api(self):
        with tempfile.TemporaryDirectory(prefix='ohc-acl-sdk-') as work:
            source = Path(work) / 'sdk.c'
            # Direct references are intentional in this throwaway link witness.
            source.write_text('''#define _DARWIN_C_SOURCE
#include <fcntl.h>
#include <sys/stat.h>
#include <unistd.h>
int main(void) {
    struct stat st;
    int present;
    filesec_t sec = filesec_init();
    if (!sec) return 1;
    int err = lstatx_np("/", &st, sec) || filesec_query_property(sec, FILESEC_ACL, &present);
    filesec_free(sec);
    return err || pathconf("/", _PC_EXTENDED_SECURITY_NP) != 1;
}
''')
            command = ['xcrun', '--sdk', 'iphoneos', 'clang', '-arch', 'arm64',
                       '-miphoneos-version-min=15.0', *flags]
            for src in (source, base / 'AclProbe.c'):
                result = run(*command, src, '-o', Path(work) / src.stem)
                self.assertEqual(result.returncode, 0, result.stderr)

    def test_darwin_controls(self):
        with tempfile.TemporaryDirectory(prefix='ohc-acl-controls-') as work:
            work = Path(work).resolve()
            executable = work / 'fixture'
            result = run('xcrun', '--sdk', 'macosx', 'clang', *flags,
                         base / 'AclProbeDarwinTest.c', '-o', executable)
            self.assertEqual(result.returncode, 0, result.stderr)
            clear = work / 'clear'
            marked = work / 'marked'
            clear.mkdir(mode=0o700)
            marked.mkdir(mode=0o700)
            # Modify only objects in this fresh, test-owned temporary dir.
            for path in (clear, marked):
                result = run('/bin/chmod', '-N', path)
                self.assertEqual(result.returncode, 0, result.stderr)
            result = run('/bin/chmod', '+a', 'everyone allow list,search', marked)
            self.assertEqual(result.returncode, 0, result.stderr)
            link = work / 'link'
            link.symlink_to(clear, target_is_directory=True)
            for path, code, marker in ((clear, 0, 'ACL=none META=ok'),
                                       (marked, 78, 'ACL=present META=ok'),
                                       (link, 78, 'META=reject'),
                                       (work / 'missing', 78, 'ACL=unknown STAGE=lstatx')):
                with self.subTest(path=path.name):
                    result = run(executable, path)
                    self.assertEqual(result.returncode, code, result.stdout + result.stderr)
                    self.assertIn(marker, result.stdout)
            # The fixed device entry rejects caller-selected paths before any read.
            device = work / 'fixed'
            result = run('xcrun', '--sdk', 'macosx', 'clang', *flags,
                         base / 'AclProbe.c', '-o', device)
            self.assertEqual(result.returncode, 0, result.stderr)
            result = run(device, clear)
            self.assertEqual((result.returncode, result.stdout), (64, ''))


if __name__ == '__main__':
    unittest.main()
