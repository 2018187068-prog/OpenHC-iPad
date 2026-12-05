#!/bin/zsh
# Run only in the approved USB management session. No package operations.
set -eu
export LC_ALL=C
label=com.gcbond.openhc.mach-receipt-preflight
service=system/$label
plist=/var/jb/usr/share/openhc-mach-port-test/$label.plist
run=/private/var/tmp/openhc-mach-port-window

[[ $(id -u) == 0 && -f "$plist" && ! -L "$plist" ]]
launchctl print system >/dev/null
if baseline=$(launchctl print "$service" 2>&1); then
    printf '%s\n' 'Candidate label already registered' >&2
    exit 1
fi
[[ "$baseline" == *"Could not find service"* && "$baseline" == *"$label"* ]]
umask 077
mkdir -- "$run" # Refuse an existing evidence directory, including a symlink.
printf '%s\n' "$baseline" > "$run/baseline"
: > "$run/responder.stderr"
# Keep the directory and other evidence root-owned. Permit mobile to open
# just the precreated stderr leaf even if launchd opens it after setuid.
chown 501 "$run/responder.stderr"
chmod 200 "$run/responder.stderr"
chmod 711 "$run"

stamp() {
    printf 'epoch=%s %s\n' "$(date +%s)" "$*"
}

(
    trap '' HUP INT TERM
    # Clock starts before registration. This child owns the scheduled bootout.
    sleep 90 &
    timer=$!
    kill -0 "$timer"
    stamp "ARMED timer=$timer" > "$run/armed"
    wait "$timer" || stamp WATCHDOG_TIMER_INTERRUPTED
    : > "$run/cutoff"
    stamp BOOTOUT_BEGIN
    rc=0
    launchctl bootout "$service" || rc=$?
    stamp "BOOTOUT_END rc=$rc"
    bootout_rc=$rc
    rc=0
    removed=$(launchctl print "$service" 2>&1) || rc=$?
    printf '%s\n' "$removed"
    stamp "POST_BOOTOUT_PRINT_END rc=$rc"
    : > "$run/finished"
    [[ "$bootout_rc" == 0 && "$rc" != 0 && "$removed" == *"Could not find service"* && "$removed" == *"$label"* ]]
) >> "$run/watchdog.log" 2>&1 &
watchdog=$!

# zsh retains the child while this runner is active. Ignoring HUP lets the
# watchdog finish if the USB terminal closes after bootstrap.
for n in 1 2 3 4 5; do
    [[ -s "$run/armed" ]] && break
    kill -0 "$watchdog"
    sleep 1
done
[[ -s "$run/armed" ]]
kill -0 "$watchdog"
armed=$(cat "$run/armed")
timer=${armed##*timer=}
case "$timer" in ''|*[!0-9]*) exit 1 ;; esac
kill -0 "$timer"
[[ ! -e "$run/cutoff" ]]
printf '%s\n' "$armed"
stamp "WATCHDOG_ALIVE pid=$watchdog"

: > "$run/window.log"
(
    trap '' HUP
    kill -0 "$watchdog"
    kill -0 "$timer"
    [[ ! -e "$run/cutoff" ]]
    stamp BOOTSTRAP_BEGIN
    rc=0
    launchctl bootstrap system "$plist" || rc=$?
    stamp "BOOTSTRAP_END rc=$rc"
    if (( rc != 0 )); then
        exit "$rc"
    fi
    if [[ -e "$run/cutoff" ]]; then
        # A delayed registration could complete after the scheduled bootout.
        stamp LATE_BOOTSTRAP_CLEANUP_BEGIN
        rc=0
        launchctl bootout "$service" || rc=$?
        stamp "LATE_BOOTSTRAP_CLEANUP_END rc=$rc"
        exit 1
    fi
    while [[ ! -e "$run/finished" ]]; do
        stamp PRINT_BEGIN
        rc=0
        launchctl print "$service" || rc=$?
        stamp "PRINT_END rc=$rc"
        sleep 1
    done
) > "$run/window.log" 2>&1 &
observer=$!

# Show registration and per-sample evidence live in the USB terminal. The
# bounded watcher is independent of this output stream.
tail -n +1 -f "$run/window.log" &
viewer=$!
trap 'kill "$viewer" 2>/dev/null || true' EXIT
observe_rc=0
wait "$observer" || observe_rc=$?
watchdog_rc=0
wait "$watchdog" || watchdog_rc=$?
cat "$run/watchdog.log" "$run/responder.stderr"
(( observe_rc == 0 && watchdog_rc == 0 ))
