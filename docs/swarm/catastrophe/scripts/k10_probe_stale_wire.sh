#!/usr/bin/env bash
# K10 probe 3a: stale-wire / malformed / hostile UDS responses and stale socket takeover.
set -uo pipefail
SCRIPT_DIR=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd -P)
source "$SCRIPT_DIR/k10_common.sh"
FAKE="$SCRIPT_DIR/k10_fake_uds.py"

UI_OFF_JSON='{"_schemaVersion":2,"kernel.daemonAutoSpawn":false,"kernel.sanityCheckOnStartup":true,"kernel.auditLogEnabled":true,"layout.persistenceEnabled":true}'

run_fake_case() {
    local case_name="$1" autospawn="$2" mode="$3" timeout_s="$4"
    local sb; sb=$(k10_new_sandbox "$case_name")
    if [[ "$autospawn" == "false" ]]; then
        k10_write_settings "$sb" "$UI_OFF_JSON"
    fi
    local sock="$sb/fake.sock" ready="$sb/fake.ready"
    /usr/bin/python3 "$FAKE" "$mode" "$sock" "$ready" >"$sb/fake.out" 2>"$sb/fake.err" &
    local fake_pid=$!
    for _ in $(seq 1 100); do [[ -f "$ready" ]] && break; sleep 0.05; done
    local t0 t1 rc
    t0=$(date +%s)
    ( cd "$sb/cwd" && exec /usr/bin/env -i \
        PATH=/usr/bin:/bin HOME="$sb/home" \
        XDG_CONFIG_HOME="$sb/cfg" XDG_RUNTIME_DIR="$sb/run" \
        XDG_DATA_HOME="$sb/datahome" WRIGHT_SDE_DATA_DIR="$sb/sde-data" \
        QT_QPA_PLATFORM=offscreen \
        WRIGHT_CAPTURE_READY_PATH="$sb/shot.png" \
        /usr/bin/timeout -s TERM "$timeout_s" "$K10_UI" --launcher --socket "$sock" ) \
        >"$sb/out" 2>"$sb/err"
    rc=$?
    t1=$(date +%s)
    {
        echo "case=$case_name mode=$mode autoSpawn=$autospawn sandbox=$sb rc=$rc elapsed_s=$((t1 - t0))"
        echo "--- ready ---"; cat "$ready" 2>&1 || true
        echo "--- stdout ---"; cat "$sb/out"
        echo "--- stderr ---"; cat "$sb/err"
        echo "--- socket path exists after ---"; stat -c '%F %a %s' "$sock" 2>&1 || true
        echo "--- shot ---"; ls -l "$sb/shot.png" 2>&1 || true
        echo "--- fake server alive? ---"; ps -o pid=,ppid=,stat=,args= -p "$fake_pid" 2>/dev/null || echo "(fake exited)"
        echo "--- kerneld procs ---"; ps -eo pid=,ppid=,args= | grep -F "$sb" | grep -E 'wright-(ui|kerneld)' | grep -v grep || echo "(none)"
        echo "--- fake stderr ---"; cat "$sb/fake.err" 2>/dev/null | head -20
    } > "$K10_LOGS_DIR/${case_name}.meta"
    echo "=== $case_name mode=$mode autoSpawn=$autospawn rc=$rc elapsed=$((t1 - t0))s"
    cat "$K10_LOGS_DIR/${case_name}.meta"
    kill -TERM "$fake_pid" 2>/dev/null || true
    k10_kill_sandbox "$sb"
}

# Fake wire server with daemonAutoSpawn=false: UI stays offline, must not crash/hang.
run_fake_case f1_close false close 15
run_fake_case f2_hang false hang 20
run_fake_case f3_garbage false garbage 15
run_fake_case f4_badframe false badframe 15
run_fake_case f5_okshm_no_fd false okshm 15
run_fake_case f6_oldwire false oldwire 15

# Fake old-wire server with daemonAutoSpawn=true: UI spawns real kerneld which
# unlinks the live fake server's socket path and binds its own socket there.
run_fake_case f7_oldwire_autospawn true oldwire 25

# Stale socket inode (bound then closed, no listener) + autoSpawn=true.
sb=$(k10_new_sandbox f8-stale-socket-file)
sock="$sb/stale.sock"
/usr/bin/python3 - "$sock" <<'PY'
import os, socket, sys
p = sys.argv[1]
s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
s.bind(p)
s.close()
PY
t0=$(date +%s)
( cd "$sb/cwd" && exec /usr/bin/env -i \
    PATH=/usr/bin:/bin HOME="$sb/home" \
    XDG_CONFIG_HOME="$sb/cfg" XDG_RUNTIME_DIR="$sb/run" \
    XDG_DATA_HOME="$sb/datahome" WRIGHT_SDE_DATA_DIR="$sb/sde-data" \
    QT_QPA_PLATFORM=offscreen WRIGHT_CAPTURE_READY_PATH="$sb/shot.png" \
    /usr/bin/timeout -s TERM 20 "$K10_UI" --launcher --socket "$sock" ) \
    >"$sb/out" 2>"$sb/err"
rc=$?; t1=$(date +%s)
{
    echo "case=f8_stale_socket_file sandbox=$sb rc=$rc elapsed_s=$((t1 - t0))"
    echo "--- stdout ---"; cat "$sb/out"
    echo "--- stderr ---"; cat "$sb/err"
    echo "--- socket after ---"; stat -c '%F %a %s' "$sock" 2>&1 || true
    echo "--- data files created ---"; find "$sb/sde-data" -maxdepth 1 -name 'wright_caps.db*' -printf '%f %s\n' 2>/dev/null || true
    echo "--- shot ---"; ls -l "$sb/shot.png" 2>&1 || true
    echo "--- kerneld procs ---"; ps -eo pid=,ppid=,args= | grep -F "$sb" | grep -E 'wright-(ui|kerneld)' | grep -v grep || echo "(none)"
} > "$K10_LOGS_DIR/f8_stale_socket_file.meta"
echo '=== f8_stale_socket_file'; cat "$K10_LOGS_DIR/f8_stale_socket_file.meta"
k10_kill_sandbox "$sb"

echo 'ALL STALE WIRE PROBES DONE'
