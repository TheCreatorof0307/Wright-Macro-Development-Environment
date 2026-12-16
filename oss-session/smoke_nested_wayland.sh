#!/usr/bin/env bash
# Bounded headless end-to-end smoke test for the nested Wright OSS session.
#
# Boots the real launcher (kwin_wayland --virtual, systemd-run --user --scope
# cgroup v2, wright-kerneld on an isolated socket, wright-ui), proves the
# session is live, stops it gracefully and proves the launcher cleaned up:
#   * the isolated wright-kerneld UDS answers `wright-kerneld ping`
#   * the cgroup v2 scope enforces CPUQuota=80%, MemoryHigh=4G, TasksMax=256
#   * kwin_wayland --virtual and wright-ui were running in the session tree
#   * zero orphan wright-kerneld / wright-ui / kwin_wayland processes remain
#   * the runtime directory is removed by the launcher (rmdir, never rm -rf)
#
# The real wright-ui runs as the session application. The interactive UI has no
# self-quit path, so a tiny supervisor shim (in a private temporary directory)
# forwards the smoke test's stop request to wright-ui and exits 0; that lets
# kwin_wayland --exit-with-session and the launcher's cleanup take their normal
# success path instead of the "preserve for debugging" branch.
#
# Environment:
#   WRIGHT_KERNELD / WRIGHT_UI   binary overrides (same contract as the launcher)
#   WRIGHT_OSS_SMOKE_TIMEOUT     hard bound for the whole session (default 120 s)
#   WRIGHT_OSS_BOOT_TIMEOUT      per-stage boot bound (default 60 s)
set -euo pipefail

readonly SCRIPT_NAME="${0##*/}"
SCRIPT_DIR=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)
readonly SCRIPT_DIR
readonly LAUNCHER="$SCRIPT_DIR/launch_nested_oss_session.sh"
readonly RUNTIME_BASE="${XDG_RUNTIME_DIR:-/tmp}"
readonly SOCKET_NAME="wright-oss-session.sock"
readonly SMOKE_TIMEOUT="${WRIGHT_OSS_SMOKE_TIMEOUT:-120}"
readonly BOOT_TIMEOUT="${WRIGHT_OSS_BOOT_TIMEOUT:-60}"

CHECKS=0

pass() {
    CHECKS=$((CHECKS + 1))
    printf 'PASS  %s\n' "$*"
}

fail() {
    printf 'FAIL  %s\n' "$*" >&2
    exit 1
}

resolve_bin() {
    local override=$1 candidate
    shift
    if [[ -n $override && -x $override ]]; then
        printf '%s\n' "$override"
        return 0
    fi
    for candidate in "$@"; do
        if [[ -x $candidate ]]; then
            printf '%s\n' "$candidate"
            return 0
        fi
    done
    return 1
}

cmdline_of() {
    local pid=$1
    tr '\0' ' ' <"/proc/$pid/cmdline" 2>/dev/null || true
}

KERNELD_BIN=$(resolve_bin "${WRIGHT_KERNELD:-}" \
    /opt/wright-oss/wright-kerneld \
    /mnt/kira1/build/cargo/release/wright-kerneld) \
    || fail "wright-kerneld not found (set WRIGHT_KERNELD)"
readonly KERNELD_BIN
UI_BIN=$(resolve_bin "${WRIGHT_UI:-}" \
    /opt/wright-oss/wright-ui \
    /mnt/kira1/build/wright-sde/cmake/wright-ui) \
    || fail "wright-ui not found (set WRIGHT_UI)"
readonly UI_BIN

[[ -x $LAUNCHER ]] || fail "launcher not executable: $LAUNCHER"
command -v kwin_wayland >/dev/null 2>&1 || fail "kwin_wayland not found in PATH"
command -v systemd-run >/dev/null 2>&1 || fail "systemd-run not found in PATH"
command -v systemctl >/dev/null 2>&1 || fail "systemctl not found in PATH"
systemctl --user show-environment >/dev/null 2>&1 \
    || fail "no systemd user manager: the cgroup v2 scope cannot be created"
[[ -d $RUNTIME_BASE ]] || fail "runtime base directory not found: $RUNTIME_BASE"

WORK_DIR=$(mktemp -d "${TMPDIR:-/tmp}/wright-oss-smoke.XXXXXX")
readonly WORK_DIR
readonly LAUNCHER_LOG="$WORK_DIR/launcher.log"
readonly SUPERVISOR="$WORK_DIR/wright-ui-supervisor.sh"
readonly SUPERVISOR_PID_FILE="$WORK_DIR/supervisor.pid"

# Supervisor shim for the session application: runs the real wright-ui and
# turns an external TERM/INT stop request into a clean exit 0.
cat >"$SUPERVISOR" <<'EOF'
#!/usr/bin/env bash
# Smoke-test session-app supervisor: run the real wright-ui and translate a
# stop request into a graceful session exit.
set -euo pipefail
printf '%s\n' "$$" >"${WRIGHT_SMOKE_SUPERVISOR_PID:?}"
"${WRIGHT_SMOKE_REAL_UI:?}" "$@" &
ui_pid=$!
stop() {
    trap - TERM INT
    kill -TERM "$ui_pid" 2>/dev/null || true
    wait "$ui_pid" 2>/dev/null || true
    exit 0
}
trap stop TERM INT
ui_rc=0
wait "$ui_pid" || ui_rc=$?
exit "$ui_rc"
EOF
chmod 700 "$SUPERVISOR"

LAUNCHER_PID=""
SESSION_DIR=""
KWIN_SOCKET=""
KERNELD_PID=""
KWIN_PID=""
SUP_PID=""
UI_PID=""
SCOPE_UNIT=""

stop_session() {
    local sup_pid=""
    if [[ -f $SUPERVISOR_PID_FILE ]]; then
        sup_pid=$(cat "$SUPERVISOR_PID_FILE" 2>/dev/null || true)
    fi
    if [[ -n $sup_pid ]] && kill -0 "$sup_pid" 2>/dev/null; then
        kill -TERM "$sup_pid" 2>/dev/null || true
        return 0
    fi
    # Before the session application exists the compositor is the session
    # root; terminating it lets the launcher's trap run its cleanup.
    if [[ -n $KWIN_PID ]] && kill -0 "$KWIN_PID" 2>/dev/null; then
        kill -TERM "$KWIN_PID" 2>/dev/null || true
    fi
    return 0
}

cleanup() {
    local rc=$?
    trap - EXIT INT TERM
    if [[ -n $LAUNCHER_PID ]] && kill -0 "$LAUNCHER_PID" 2>/dev/null; then
        stop_session
        wait "$LAUNCHER_PID" 2>/dev/null || true
    fi
    if ((rc != 0)) && [[ -s $LAUNCHER_LOG ]]; then
        printf '\n--- launcher log (%s) ---\n' "$LAUNCHER_LOG" >&2
        cat "$LAUNCHER_LOG" >&2
        printf -- '--- end launcher log ---\n' >&2
    fi
    rm -f "$LAUNCHER_LOG" "$SUPERVISOR" "$SUPERVISOR_PID_FILE"
    if ! rmdir "$WORK_DIR" 2>/dev/null; then
        printf '%s: work directory preserved: %s\n' "$SCRIPT_NAME" "$WORK_DIR" >&2
    fi
    exit "$rc"
}
trap cleanup EXIT INT TERM

declare -A PREEXISTING=()
for dir in "$RUNTIME_BASE"/wright-oss-session-*; do
    [[ -d $dir ]] || continue
    PREEXISTING["$dir"]=1
done

printf 'Wright OSS nested Wayland smoke test (%s)\n' "$(date -u '+%Y-%m-%dT%H:%M:%SZ')"
printf '  launcher: %s\n' "$LAUNCHER"
printf '  kerneld:  %s\n' "$KERNELD_BIN"
printf '  ui:       %s\n' "$UI_BIN"
printf '  bounds:   session %ss, per-stage %ss\n\n' "$SMOKE_TIMEOUT" "$BOOT_TIMEOUT"

# The timeout guard is the hard bound: on expiry it terminates the whole
# process group it created, so even a wedged compositor cannot leak.
WRIGHT_UI="$SUPERVISOR" \
WRIGHT_SMOKE_SUPERVISOR_PID="$SUPERVISOR_PID_FILE" \
WRIGHT_SMOKE_REAL_UI="$UI_BIN" \
    timeout --signal=TERM --kill-after=15 "$SMOKE_TIMEOUT" \
    "$LAUNCHER" --headless --width 1280 --height 800 >"$LAUNCHER_LOG" 2>&1 &
LAUNCHER_PID=$!

deadline=$((SECONDS + BOOT_TIMEOUT))
while ((SECONDS < deadline)); do
    kill -0 "$LAUNCHER_PID" 2>/dev/null \
        || fail "the session launcher exited before creating its runtime directory"
    for dir in "$RUNTIME_BASE"/wright-oss-session-*; do
        [[ -d $dir ]] || continue
        if [[ -z ${PREEXISTING[$dir]:-} ]]; then
            SESSION_DIR=$dir
            break
        fi
    done
    if [[ -n $SESSION_DIR ]]; then
        break
    fi
    sleep 0.2
done
[[ -n $SESSION_DIR ]] \
    || fail "timed out after ${BOOT_TIMEOUT}s waiting for the session runtime directory"

SESSION_MODE=$(stat -c %a "$SESSION_DIR")
[[ $SESSION_MODE == 700 ]] || fail "runtime directory mode is $SESSION_MODE, expected 700"
pass "isolated runtime directory created with mode 0700: $SESSION_DIR"

SOCK="$SESSION_DIR/$SOCKET_NAME"
deadline=$((SECONDS + BOOT_TIMEOUT))
while [[ ! -S $SOCK ]]; do
    ((SECONDS < deadline)) \
        || fail "timed out after ${BOOT_TIMEOUT}s waiting for the kernel socket: $SOCK"
    kill -0 "$LAUNCHER_PID" 2>/dev/null \
        || fail "the session launcher exited before the kernel socket appeared"
    sleep 0.2
done
pass "wright-kerneld created its isolated Unix domain socket: $SOCK"

PING_OUT=$("$KERNELD_BIN" ping --socket "$SOCK" 2>&1) \
    || fail "wright-kerneld ping failed: $PING_OUT"
[[ $PING_OUT == *ok=true* ]] || fail "wright-kerneld ping did not report ok=true: $PING_OUT"
pass "wright-kerneld ping over the isolated socket succeeded: ${PING_OUT//$'\n'/ }"

LAUNCHER_INSTANCE=${SESSION_DIR##*-}
KWIN_SOCKET="wright-oss-wayland-$LAUNCHER_INSTANCE"

for _ in {1..50}; do
    [[ -s $SESSION_DIR/wright-kerneld.pid ]] && break
    sleep 0.1
done
[[ -s $SESSION_DIR/wright-kerneld.pid ]] || fail "wright-kerneld pid file was not written"
KERNELD_PID=$(cat "$SESSION_DIR/wright-kerneld.pid")
[[ $KERNELD_PID =~ ^[0-9]+$ ]] || fail "invalid wright-kerneld pid: $KERNELD_PID"
kill -0 "$KERNELD_PID" 2>/dev/null || fail "wright-kerneld (pid $KERNELD_PID) is not running"
[[ $(cmdline_of "$KERNELD_PID") == *"--socket $SOCK"* ]] \
    || fail "wright-kerneld pid $KERNELD_PID is not serving $SOCK"

CGROUP_PATH=$(awk -F: '$1 == "0" { print $3 }' "/proc/$KERNELD_PID/cgroup")
[[ -n $CGROUP_PATH ]] || fail "cannot read the cgroup v2 path of wright-kerneld"
[[ $CGROUP_PATH == */run-p"$KERNELD_PID"-*.scope ]] \
    || fail "wright-kerneld is not in a systemd user scope: $CGROUP_PATH"
SCOPE_UNIT=${CGROUP_PATH##*/}
CPU_MAX=$(cat "/sys/fs/cgroup$CGROUP_PATH/cpu.max")
MEMORY_HIGH=$(cat "/sys/fs/cgroup$CGROUP_PATH/memory.high")
PIDS_MAX=$(cat "/sys/fs/cgroup$CGROUP_PATH/pids.max")
[[ $CPU_MAX == "80000 100000" ]] \
    || fail "cgroup v2 cpu.max is '$CPU_MAX', expected '80000 100000' (CPUQuota=80%)"
[[ $MEMORY_HIGH == "4294967296" ]] \
    || fail "cgroup v2 memory.high is '$MEMORY_HIGH', expected 4294967296 (MemoryHigh=4G)"
[[ $PIDS_MAX == "256" ]] \
    || fail "cgroup v2 pids.max is '$PIDS_MAX', expected 256 (TasksMax=256)"
pass "systemd-run --user --scope $SCOPE_UNIT enforces cgroup v2: cpu.max='$CPU_MAX', memory.high=$MEMORY_HIGH, pids.max=$PIDS_MAX"

deadline=$((SECONDS + BOOT_TIMEOUT))
KWIN_PID=""
while ((SECONDS < deadline)); do
    KWIN_PID=$(pgrep -f -- "kwin_wayland --socket $KWIN_SOCKET" | head -1 || true)
    if [[ -n $KWIN_PID ]]; then
        break
    fi
    kill -0 "$LAUNCHER_PID" 2>/dev/null \
        || fail "the session launcher exited before kwin_wayland started"
    sleep 0.1
done
[[ -n $KWIN_PID ]] || fail "timed out waiting for kwin_wayland (socket $KWIN_SOCKET)"
[[ $(cmdline_of "$KWIN_PID") == *"--virtual"* ]] \
    || fail "kwin_wayland (pid $KWIN_PID) was not started with --virtual"
[[ $(cmdline_of "$KWIN_PID") == *"--exit-with-session"* ]] \
    || fail "kwin_wayland (pid $KWIN_PID) was not started with --exit-with-session"
pass "kwin_wayland --virtual is running (pid $KWIN_PID, socket $KWIN_SOCKET)"

deadline=$((SECONDS + BOOT_TIMEOUT))
SUP_PID=""
while ((SECONDS < deadline)); do
    if [[ -s $SUPERVISOR_PID_FILE ]]; then
        SUP_PID=$(cat "$SUPERVISOR_PID_FILE")
        break
    fi
    kill -0 "$KWIN_PID" 2>/dev/null || fail "kwin_wayland exited before the session application started"
    sleep 0.2
done
[[ -n $SUP_PID ]] || fail "timed out waiting for the wright-ui supervisor"
kill -0 "$SUP_PID" 2>/dev/null || fail "wright-ui supervisor (pid $SUP_PID) exited prematurely"

deadline=$((SECONDS + BOOT_TIMEOUT))
UI_PID=""
while ((SECONDS < deadline)); do
    UI_PID=$(pgrep -f -- "wright-ui --socket $SOCK" | head -1 || true)
    if [[ -n $UI_PID ]]; then
        break
    fi
    kill -0 "$SUP_PID" 2>/dev/null || fail "the wright-ui supervisor exited before wright-ui started"
    sleep 0.2
done
[[ -n $UI_PID ]] || fail "timed out waiting for wright-ui"
[[ $(cmdline_of "$UI_PID") == *"--workspace "* ]] \
    || fail "wright-ui (pid $UI_PID) was not started with --workspace"

SUP_PPID=$(ps -o ppid= -p "$SUP_PID" | tr -d ' ')
[[ $SUP_PPID == "$KWIN_PID" ]] \
    || fail "wright-ui supervisor (pid $SUP_PID) is not a child of kwin (parent: $SUP_PPID)"
UI_PPID=$(ps -o ppid= -p "$UI_PID" | tr -d ' ')
[[ $UI_PPID == "$SUP_PID" ]] \
    || fail "wright-ui (pid $UI_PID) is not supervised by $SUP_PID (parent: $UI_PPID)"
pass "wright-ui is running (pid $UI_PID) under kwin_wayland -> supervisor $SUP_PID"

if UNIT_LINE=$(grep -F 'Running as unit' "$SESSION_DIR/wright-kerneld.log" 2>/dev/null | head -1); then
    printf '      kerneld: %s\n' "$UNIT_LINE"
fi

# Graceful stop: the supervisor forwards TERM to wright-ui and exits 0, so
# kwin_wayland --exit-with-session exits 0 and the launcher runs its success
# cleanup path (kill kerneld, remove artifacts, rmdir the runtime directory).
stop_session
LAUNCHER_RC=0
wait "$LAUNCHER_PID" || LAUNCHER_RC=$?
LAUNCHER_PID=""
[[ $LAUNCHER_RC -eq 0 ]] \
    || fail "launcher exited with status $LAUNCHER_RC after the graceful stop (see log above)"
pass "graceful stop: kwin_wayland --virtual exited 0 and the launcher cleanup completed"

[[ ! -e $SESSION_DIR ]] \
    || fail "the runtime directory was not cleaned up: $SESSION_DIR"
pass "runtime directory removed by the launcher's own rmdir cleanup (no rm -rf): $SESSION_DIR"

LEFTOVERS=$(pgrep -a -f -- "$SESSION_DIR" || true)
[[ -z $LEFTOVERS ]] || fail "orphan processes still reference $SESSION_DIR: $LEFTOVERS"
LEFTOVERS=$(pgrep -a -f -- "$KWIN_SOCKET" || true)
[[ -z $LEFTOVERS ]] || fail "orphan kwin_wayland process: $LEFTOVERS"
for orphan_label in "wright-kerneld:$KERNELD_PID" "wright-ui:$UI_PID" \
    "wright-ui supervisor:$SUP_PID" "kwin_wayland:$KWIN_PID"; do
    orphan_name=${orphan_label%%:*}
    orphan_pid=${orphan_label##*:}
    if kill -0 "$orphan_pid" 2>/dev/null; then
        fail "orphan $orphan_name process left behind (pid $orphan_pid)"
    fi
done
pass "zero orphan wright-kerneld / wright-ui / supervisor / kwin_wayland processes"

SCOPE_STATE=$(systemctl --user show -p ActiveState --value "$SCOPE_UNIT")
[[ $SCOPE_STATE != active ]] || fail "the systemd user scope $SCOPE_UNIT is still active"
pass "systemd user scope $SCOPE_UNIT is ${SCOPE_STATE:-gone}"

printf '\n--- launcher log ---\n'
cat "$LAUNCHER_LOG"
printf '\n%d checks, 0 failure(s)\n' "$CHECKS"
printf 'Wright OSS nested Wayland smoke test passed.\n'
