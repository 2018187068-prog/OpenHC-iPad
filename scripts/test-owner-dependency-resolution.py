"""Deterministic owner dependency transport fixtures: no network or sleeps."""
from contextlib import redirect_stdout
import importlib.util
import io
import json
from pathlib import Path
import subprocess
import tempfile
import unittest

HELPER = Path(__file__).with_name("resolve-owner-dependencies.py")
spec = importlib.util.spec_from_file_location("owner_dependencies", HELPER)
owner = importlib.util.module_from_spec(spec)
spec.loader.exec_module(owner)
URL = ("https://repo.maven.apache.org/maven2/org/jetbrains/kotlinx/"
       "kotlinx-serialization-json/1.8.1/kotlinx-serialization-json-1.8.1.pom")
THROTTLED = f"""FAILURE: Build failed with an exception.

* What went wrong:
Execution failed for task '{owner.TASK}'.
> Could not resolve all files for configuration ':bridge:iosArm64CInterop'.
   > Could not resolve org.jetbrains.kotlinx:kotlinx-serialization-json:1.8.1.
     Required by:
         project :bridge
      > Could not resolve org.jetbrains.kotlinx:kotlinx-serialization-json:1.8.1.
         > Could not get resource '{URL}'.
            > Could not GET '{URL}'. Received status code 429 from server: Too Many Requests

* Try:
> Run with --info or --debug option to get more log output.
"""


class ResolutionTests(unittest.TestCase):
    def exercise(self, outcomes, expected, attempts, delays):
        calls, sleeps = [], []

        def fake_command(command, **kwargs):
            self.assertEqual(command, owner.COMMAND)
            self.assertNotIn("--refresh-dependencies", command)
            self.assertEqual(kwargs["stderr"], subprocess.STDOUT)
            self.assertFalse(kwargs["check"])
            code, output = outcomes[len(calls)]
            calls.append(command)
            kwargs["stdout"].write(output)
            return subprocess.CompletedProcess(command, code)

        with tempfile.TemporaryDirectory() as temporary, redirect_stdout(io.StringIO()):
            result = owner.resolve(temporary, run=fake_command, sleep=sleeps.append)
            self.assertEqual(result, expected)
            self.assertEqual(len(calls), attempts)
            self.assertEqual(sleeps, delays)
            directory = Path(temporary)
            self.assertEqual(len(list(directory.glob("*.log"))), attempts)
            self.assertEqual(len(list(directory.glob("*.json"))), attempts)
            for i in range(attempts):
                self.assertEqual((directory / f"attempt-{i + 1}.log").read_text(), outcomes[i][1])
                status = json.loads((directory / f"attempt-{i + 1}.json").read_text())
                self.assertEqual(status["exitCode"], outcomes[i][0])
                self.assertEqual(status["retry"], i + 1 < attempts)
                self.assertEqual(status["backoffSeconds"], delays[i] if i < len(delays) else 0)

    def test_success_first(self):
        self.exercise([(0, "BUILD SUCCESSFUL\n")], 0, 1, [])

    def test_429_then_success(self):
        self.exercise([(1, THROTTLED), (0, "BUILD SUCCESSFUL\n")], 0, 2, [15])

    def test_429_exhaustion_preserves_final_status(self):
        self.exercise([(1, THROTTLED), (1, THROTTLED), (23, THROTTLED)], 23, 3, [15, 45])

    def test_non429_dependency_failure(self):
        self.exercise([(17, THROTTLED.replace("429", "503"))], 17, 1, [])

    def test_compile_failure_never_retries_even_with_429(self):
        output = THROTTLED.replace(owner.TASK, ":bridge:compileKotlinIosArm64")
        self.exercise([(19, output)], 19, 1, [])

    def test_test_failure_never_retries_even_with_429(self):
        output = THROTTLED.replace(owner.TASK, ":bridge:iosSimulatorArm64Test")
        self.exercise([(20, output)], 20, 1, [])

    def test_429_then_compiler_failure_stops_immediately(self):
        output = "* What went wrong:\nCompilation failed: type mismatch\n* Try:\n"
        self.exercise([(1, THROTTLED), (31, output)], 31, 2, [15])

    def test_signal_status_is_returned(self):
        self.exercise([(-15, THROTTLED)], -15, 1, [])

    def test_unknown_mixed_or_untrusted_failure_is_not_retryable(self):
        for output in (
            "429 Too Many Requests",
            THROTTLED.replace("repo.maven.apache.org", "untrusted.invalid"),
            THROTTLED.replace("iosArm64CInterop", "jvmCompileClasspath"),
            THROTTLED.replace("* Try:", "> Connection timed out\n* Try:"),
            THROTTLED.replace("* Try:", "> Could not GET 'https://repo.maven.apache.org/maven2/other.pom'. Received status code 403 from server: Forbidden\n* Try:"),
            THROTTLED + THROTTLED,
        ):
            with self.subTest(output=output):
                self.exercise([(11, output)], 11, 1, [])

    def test_missing_command_records_failure(self):
        def unavailable(*args, **kwargs):
            raise FileNotFoundError("fake missing gradle")
        with tempfile.TemporaryDirectory() as temporary, redirect_stdout(io.StringIO()):
            self.assertEqual(owner.resolve(temporary, run=unavailable,
                                          sleep=lambda _: self.fail("sleep")), 127)
            status = json.loads((Path(temporary) / "attempt-1.json").read_text())
            self.assertEqual(status["exitCode"], 127)
            self.assertFalse(status["retry"])

    def test_existing_log_is_not_overwritten(self):
        with tempfile.TemporaryDirectory() as temporary:
            log = Path(temporary) / "attempt-1.log"
            log.write_text("original evidence")
            with self.assertRaises(FileExistsError):
                owner.resolve(temporary, run=lambda *a, **k: self.fail("command"))
            self.assertEqual(log.read_text(), "original evidence")

    def test_build_and_manifest_integration(self):
        root = HELPER.parent.parent
        script = (root / "scripts/check-scan-owner-apple.sh").read_text()
        self.assertIn("'scripts/resolve-owner-dependencies.py'", script)
        self.assertIn("'scripts/test-owner-dependency-resolution.py'", script)
        resolution = "python3 scripts/resolve-owner-dependencies.py artifacts/logs/owner-dependencies"
        build = "gradle :bridge:linkReleaseFrameworkIosArm64"
        self.assertEqual(script.count(resolution), 1)
        self.assertEqual(script.count(build), 1)
        self.assertLess(script.index(resolution), script.index(build))
        task = (root / "bridge/build.gradle.kts").read_text().split(
            'tasks.register("resolveOwnerAppleDependencies")', 1)[1].split('\nkotlin {', 1)[0]
        self.assertIn("configuration.resolve()", task)
        self.assertNotIn("dependsOn", task)


if __name__ == "__main__":
    unittest.main(verbosity=2)
