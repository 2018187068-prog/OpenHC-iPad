"""Bounded Maven Central 429 recovery for the owner resolution-only task."""
import json
from pathlib import Path
import re
import subprocess
import sys
import time

TASK = ":bridge:resolveOwnerAppleDependencies"
COMMAND = ("gradle", TASK, "--no-daemon", "--console=plain")
BACKOFF_SECONDS = (15, 45)  # Three total attempts; no retry of compile/test.


def transient_429(output):
    """Fail closed on unknown/mixed failure causes, tasks, hosts or statuses."""
    if output.count("* What went wrong:") != 1:
        return False
    section = output.split("* What went wrong:", 1)[1].split("* Try:", 1)[0].strip()
    lines = [line.strip() for line in section.splitlines() if line.strip()]
    if not lines or lines.pop(0) != f"Execution failed for task '{TASK}'.":
        return False
    config = re.compile(
        r"Could not resolve all files for configuration ':bridge:ios(?:Arm64|SimulatorArm64)[A-Za-z0-9]*'\."
    )
    coordinate = re.compile(r"Could not resolve [A-Za-z0-9_.:+-]+\.")
    resource = re.compile(
        r"Could not get resource 'https://repo\.maven\.apache\.org/maven2/[^'\s]+'\."
    )
    throttled = re.compile(
        r"Could not (?:GET|HEAD) 'https://repo\.maven\.apache\.org/maven2/[^'\s]+'\. "
        r"Received status code 429 from server: Too Many Requests"
    )
    saw_config = saw_429 = False
    for line in lines:
        if line in ("Required by:", "project :bridge"):
            continue
        if not line.startswith("> "):
            return False
        cause = line[2:]
        if config.fullmatch(cause):
            saw_config = True
        elif throttled.fullmatch(cause):
            saw_429 = True
        elif not (coordinate.fullmatch(cause) or resource.fullmatch(cause)):
            return False
    return saw_config and saw_429


def resolve(log_directory, run=subprocess.run, sleep=time.sleep):
    directory = Path(log_directory)
    directory.mkdir(parents=True, exist_ok=True)
    for attempt in range(1, len(BACKOFF_SECONDS) + 2):
        log = directory / f"attempt-{attempt}.log"
        status = directory / f"attempt-{attempt}.json"
        # Never overwrite evidence from an earlier invocation.
        with log.open("x", encoding="utf-8") as stream:
            try:
                result = run(COMMAND, stdout=stream, stderr=subprocess.STDOUT, check=False)
                code = result.returncode
            except OSError as error:
                stream.write(f"Dependency command unavailable: {error}\n")
                code = 127
        output = log.read_text(encoding="utf-8", errors="replace")
        sys.stdout.write(output)
        retry = code > 0 and transient_429(output) and attempt <= len(BACKOFF_SECONDS)
        delay = BACKOFF_SECONDS[attempt - 1] if retry else 0
        with status.open("x", encoding="utf-8") as stream:
            json.dump(dict(attempt=attempt, command=COMMAND, exitCode=code,
                           retry=retry, backoffSeconds=delay), stream, indent=2)
            stream.write("\n")
        print(f"OWNER_DEPENDENCY_ATTEMPT={attempt} EXIT={code} RETRY={int(retry)}", flush=True)
        if not retry:
            return code
        sleep(delay)
    raise AssertionError("unreachable")


if __name__ == "__main__":
    if len(sys.argv) != 2:
        raise SystemExit("usage: resolve-owner-dependencies.py LOG_DIRECTORY")
    result = resolve(sys.argv[1])
    # subprocess uses negative values for signals; preserve the shell convention.
    raise SystemExit(result if result >= 0 else 128 - result)
