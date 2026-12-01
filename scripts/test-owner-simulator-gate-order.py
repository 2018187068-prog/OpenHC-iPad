"""Exercise the exact owner Simulator pipelines with safe Bash stubs."""
from pathlib import Path
import os
import shutil
import subprocess
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
SCRIPT = ROOT / 'scripts/check-scan-owner-apple.sh'
UI = 'bash scripts/check-scan-ui.sh 2>&1 | tee artifacts/logs/owner-ui-app.log'
FE35 = 'bash scripts/test-fe35-cli-smoke-simulator.sh 2>&1 | tee artifacts/logs/owner-fe35-common-simulator.log'


def owner_pipelines(source):
    lines = source.splitlines()
    selected = [line for line in lines if line in (UI, FE35)]
    if selected.count(UI) != 1 or selected.count(FE35) != 1:
        raise AssertionError('each exact simulator pipeline must occur once')
    if selected.index(UI) > selected.index(FE35):
        raise AssertionError('iPad UI pipeline must precede iPhone FE35 pipeline')
    return selected


class OwnerSimulatorGateOrderTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        candidates = [shutil.which('bash'), r'C:\Program Files\Git\bin\bash.exe',
                      r'C:\Program Files\Git\usr\bin\bash.exe']
        cls.bash = next((candidate for candidate in candidates if candidate and Path(candidate).is_file()), None)
        if cls.bash is None:
            raise RuntimeError('Bash is required; orchestration test will not be simulated')

    def execute(self, ui_status, fe35_status):
        source = SCRIPT.read_text(encoding='utf-8')
        stages = owner_pipelines(source)
        with tempfile.TemporaryDirectory(prefix='owner-simulator-gates-') as folder:
            root = Path(folder)
            scripts = root / 'scripts'
            logs = root / 'artifacts' / 'logs'
            scripts.mkdir()
            logs.mkdir(parents=True)
            for name, label, status in (
                ('check-scan-ui.sh', 'ui', ui_status),
                ('test-fe35-cli-smoke-simulator.sh', 'fe35', fe35_status),
            ):
                (scripts / name).write_text(
                    'printf "%s\n" "' + label + '" >> "$INVOCATION_LOG"\n'
                    'printf "%s\n" "stub-' + label + '-output"\n'
                    'exit "${' + label.upper() + '_STATUS}"\n', encoding='utf-8')
            env = dict(os.environ, INVOCATION_LOG='invocations.txt',
                       UI_STATUS=str(ui_status), FE35_STATUS=str(fe35_status))
            command = 'set -euo pipefail\n' + '\n'.join(stages) + '\n'
            result = subprocess.run([self.bash, '-c', command], cwd=root, env=env,
                                    capture_output=True, text=True, timeout=10)
            invocations = (root / 'invocations.txt').read_text().splitlines()
            ui_log = (logs / 'owner-ui-app.log').read_text()
            fe35_log_path = logs / 'owner-fe35-common-simulator.log'
            fe35_log = fe35_log_path.read_text() if fe35_log_path.exists() else None
            return result, invocations, ui_log, fe35_log

    def test_actual_script_orders_exact_fatal_pipelines(self):
        source = SCRIPT.read_text(encoding='utf-8')
        self.assertIn('set -euo pipefail', source)
        self.assertEqual(owner_pipelines(source), [UI, FE35])

    def test_ui_failure_is_fatal_and_skips_fe35(self):
        result, invoked, ui_log, fe35_log = self.execute(2, 0)
        self.assertNotEqual(result.returncode, 0)
        self.assertEqual(invoked, ['ui'])
        self.assertIn('stub-ui-output', ui_log)
        self.assertIsNone(fe35_log)

    def test_fe35_failure_after_ui_preserves_failure(self):
        result, invoked, ui_log, fe35_log = self.execute(0, 96)
        self.assertEqual(result.returncode, 96)
        self.assertEqual(invoked, ['ui', 'fe35'])
        self.assertIn('stub-ui-output', ui_log)
        self.assertIn('stub-fe35-output', fe35_log)

    def test_both_successful_stages_are_required(self):
        result, invoked, ui_log, fe35_log = self.execute(0, 0)
        self.assertEqual(result.returncode, 0)
        self.assertEqual(invoked, ['ui', 'fe35'])
        self.assertIn('stub-ui-output', ui_log)
        self.assertIn('stub-fe35-output', fe35_log)


if __name__ == '__main__':
    unittest.main()
