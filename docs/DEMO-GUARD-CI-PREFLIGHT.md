# Demo Guard CI preflight

Baseline: `406ee8850ea357ab1f32b3f52d845e2273edda49`. Fixture-only recovery evidence; production hotspot custody, authentication and packaging are unchanged. No Apple CI, push or device access.

- The fixture checks the actual wait status on direct reap, timed wait and termination, including when a failed read skips the normal wait. It allows the specific scripted exits/cancellations and verifies all synthetic children have been reaped. The Guard's deliberate `_exit(86)` at the durable OFF fence is still required by its scenario.
- A fresh Guard enters `--recover` with a durable `ARMED` record and no live session. Under synthetic custody it samples ON/up, records `OFF_ATTEMPTED` before exactly one OFF, and confirms OFF/down with a new sample. The Bluetooth observer fails every time: a second fresh recovery still confirms OFF/down without another OFF, both runs exit 74, and an independent Start receives `RECOVERY_REQUIRED` with `EOWNERDEAD` without altering pending. A healthy recovery then removes the record.
- `sh scripts/demo-local-run-tests.sh negative-control` deliberately asserts in the hotspot observer before its response. The ordinary Guard logic would otherwise treat the resulting EOF as an unknown hotspot state. The invocation must fail and must not emit `DEMO_GUARD_FIXTURES_PASSED`.

## Offline Linux verification

Used the existing local v86 Linux guest, with no network relay, and ran as UID 65534. The guest init mounted `/dev`, disabled core dumps, and reported each fixture's exit status. WSL had no distro; the POSIX binaries, not the shell build runner, executed in the guest. With Zig 0.17.0, run from PowerShell at the worktree root:

```powershell
$vm = Join-Path $env:TEMP 'openhc-demo-guard-ci-preflight'
$guard = @('scripts/demo-local-guard-tests.c','theos/demo-local/DemoDarwin.c','theos/demo-local/DemoLifecycle.c','theos/demo-local/DemoHotspotRecovery.c','theos/scan-owner/ScanHotspotLifecycle.c')
zig cc -target x86_64-linux-gnu -std=gnu11 -Wall -Wextra -Werror -Itheos/demo-local @guard -ldl -o "$vm/guard-linux"
zig cc -target x86-linux-musl -static -std=gnu11 -Wall -Wextra -Werror -Wno-error=sign-compare -Itheos/demo-local @guard -ldl -o "$vm/guard-tests"
zig cc -target x86-linux-musl -static -std=c11 -Wall -Wextra -Werror -Itheos/demo-local scripts/demo-local-lifecycle-tests.c theos/demo-local/DemoLifecycle.c -o "$vm/lifecycle"
zig cc -target x86-linux-musl -static -std=c11 -Wall -Wextra -Werror -Itheos/demo-local scripts/demo-hotspot-recovery-tests.c theos/demo-local/DemoHotspotRecovery.c theos/scan-owner/ScanHotspotLifecycle.c -o "$vm/hotspot-recovery"
zig cc -target x86-linux-musl -static -DNEGATIVE_CONTROL "$vm/init.c" -o "$vm/init"
python "$vm/cpio.py" "$vm"
node "$vm/vm-final.mjs" > "$vm/negative.log" 2>&1
$LASTEXITCODE  # 1
zig cc -target x86-linux-musl -static "$vm/init.c" -o "$vm/init"
python "$vm/cpio.py" "$vm"
node "$vm/vm-final.mjs" > "$vm/normal.log" 2>&1
$LASTEXITCODE  # 0
```

All build and initramfs commands exited 0. `NEGATIVE_CONTROL` runs `/guard-tests /tmp negative-control`; normal init runs `/lifecycle`, `/hotspot-recovery`, and `/guard-tests /tmp` in order. Full serial logs and the guest harness are local under `$vm`.

Negative log excerpt (`normal.log` has no assertion or unexpected-child diagnostics):

```text
negative control: injecting hotspot observer assertion
Assertion failed: !"injected hotspot observer failure" (scripts/demo-local-guard-tests.c: fake_child: 288)
unexpected fixture child status: /var/jb/usr/libexec/openhc-demo-v1/openhc-demo-observer pid=97 status=0x6
GUEST_EXIT /guard-tests negative-control = 134
OPENHC_TESTS_FAILED
```

Neither `DEMO_GUARD_FIXTURES_PASSED` nor `OPENHC_TESTS_PASSED` occurs in `negative.log`. Normal log excerpt:

```text
GUEST_UID = 65534
GUEST_EXIT /lifecycle = 0
GUEST_EXIT /hotspot-recovery = 0
Demo Guard --recover: OFF/down recaptured despite Bluetooth failure; pending fenced Start
DEMO_GUARD_FIXTURES_PASSED
GUEST_EXIT /guard-tests = 0
OPENHC_TESTS_PASSED
```

Static checks exited 0: `python scripts/demo-v1-static-check.py`, `python scripts/demo-local-derive-tests.py`, `& 'C:/Program Files/Git/bin/bash.exe' -n scripts/demo-local-run-tests.sh`, and `git diff --check`.
