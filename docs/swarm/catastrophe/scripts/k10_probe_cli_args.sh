#!/usr/bin/env bash
# K10 probe 5: CLI argument abuse and workspace/cwd edge cases.
set -uo pipefail
SCRIPT_DIR=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd -P)
source "$SCRIPT_DIR/k10_common.sh"

ON_JSON='{"_schemaVersion":2,"kernel.daemonAutoSpawn":true,"kernel.sanityCheckOnStartup":true,"kernel.auditLogEnabled":true,"layout.persistenceEnabled":true}'
OFF_JSON='{"_schemaVersion":2,"kernel.daemonAutoSpawn":false,"kernel.sanityCheckOnStartup":true,"kernel.auditLogEnabled":true,"layout.persistenceEnabled":true}'

# cli_launcher <case> <autospawn on|off> <timeout_s> [--trace] -- <ui args...>
cli_launcher() {
    local case_name="$1" autospawn="$2" timeout_s="$3"; shift 3
    local trace=0
    if [[ "${1:-}" == "--trace" ]]; then trace=1; shift; fi
    [[ "${1:-}" == "--" ]] && shift
    local sb; sb=$(k10_new_sandbox "$case_name")
    if [[ "$autospawn" == "off" ]]; then k10_write_settings "$sb" "$OFF_JSON"; else k10_write_settings "$sb" "$ON_JSON"; fi
    local -a wrap=()
    if ((trace)); then wrap=(/usr/bin/strace -f -e trace=connect -o "$sb/connect.log"); fi
    local t0 t1 rc
    t0=$(date +%s)
    ( cd "$sb/cwd" && exec /usr/bin/env -i \
        PATH=/usr/bin:/bin HOME="$sb/home" \
        XDG_CONFIG_HOME="$sb/cfg" XDG_RUNTIME_DIR="$sb/run" \
        XDG_DATA_HOME="$sb/datahome" WRIGHT_SDE_DATA_DIR="$sb/sde-data" \
        QT_QPA_PLATFORM=offscreen \
        WRIGHT_CAPTURE_READY_PATH="$sb/shot.png" \
        "${wrap[@]}" /usr/bin/timeout -s TERM "$timeout_s" "$K10_UI" --launcher "$@" ) \
        >"$sb/out" 2>"$sb/err"
    rc=$?
    t1=$(date +%s)
    {
        echo "case=$case_name sandbox=$sb autoSpawn=$autospawn rc=$rc elapsed_s=$((t1 - t0))"
        echo "--- stdout ---"; cat "$sb/out"
        echo "--- stderr ---"; cat "$sb/err"
        echo "--- shot ---"; ls -l "$sb/shot.png" 2>&1 || true
        echo "--- run dir ---"; ls -la "$sb/run" 2>&1 || true
        echo "--- cwd/ws leftovers ---"; find "$sb" -maxdepth 2 \( -name '*.sock' -o -name 'wright_caps.db*' \) -printf '%P %s\n' 2>/dev/null || true
        echo "--- procs ---"; ps -eo pid=,ppid=,args= | grep -F "$sb" | grep -E 'wright-(ui|kerneld)' | grep -v grep || echo "(none)"
        if ((trace)); then
            echo "--- connect() calls ---"
            grep -E 'connect\(' "$sb/connect.log" 2>/dev/null | head -8 || true
        fi
    } > "$K10_LOGS_DIR/${case_name}.meta"
    echo "=== $case_name rc=$rc elapsed=$((t1 - t0))s"
    cat "$K10_LOGS_DIR/${case_name}.meta"
    k10_kill_sandbox "$sb"
}

# C1: unknown flags and positional junk.
cli_launcher c1_unknown_flags off 15 -- --launcher --bogus-flag --another-junk /etc/passwd extra

# C2a-d: flags with missing trailing values (parser silently ignores).
cli_launcher c2a_missing_socket_value off 15 -- --socket
cli_launcher c2b_missing_workspace_value off 15 -- --workspace
cli_launcher c2c_missing_open_value off 15 -- --open
cli_launcher c2d_missing_kernel_pid_value off 15 -- --kernel-pid

# C3: --socket swallows the next flag token as its value.
cli_launcher c3_socket_swallows_flag off 15 -- --socket --workspace

# C4: repeated --socket: last wins (trace connect path).
cli_launcher c4_repeated_socket off 15 --trace -- --socket "$PWD/first-missing.sock" --socket /tmp/opencode/catsweep-k10-second-missing.sock

# C5: empty --socket "" with autoSpawn on.
cli_launcher c5_empty_socket on 20 -- --socket ""

# C6: overlong --socket (>108) with autoSpawn off.
long=/tmp/opencode/$(python3 -c 'print("l"*120)').sock
cli_launcher c6_overlong_socket off 15 -- --socket "$long"

# C7: relative --socket with cwd == workspace (works).
cli_launcher c7_relative_socket_ok on 20 -- --socket rel.sock

# C8: relative --socket plus --workspace different dir -> 30s timeout.
sb8=$(k10_new_sandbox c8-relative-socket-workspace)
k10_write_settings "$sb8" "$ON_JSON"
mkdir -p "$sb8/ws"
t0=$(date +%s)
( cd "$sb8/cwd" && exec /usr/bin/env -i \
    PATH=/usr/bin:/bin HOME="$sb8/home" \
    XDG_CONFIG_HOME="$sb8/cfg" XDG_RUNTIME_DIR="$sb8/run" \
    XDG_DATA_HOME="$sb8/datahome" WRIGHT_SDE_DATA_DIR="$sb8/sde-data" \
    QT_QPA_PLATFORM=offscreen \
    WRIGHT_CAPTURE_READY_PATH="$sb8/shot.png" \
    /usr/bin/timeout -s TERM 40 "$K10_UI" --launcher --socket rel.sock --workspace "$sb8/ws" ) \
    >"$sb8/out" 2>"$sb8/err"
rc=$?; t1=$(date +%s)
{
    echo "case=c8_relative_socket_workspace sandbox=$sb8 rc=$rc elapsed_s=$((t1 - t0))"
    echo "--- stdout ---"; cat "$sb8/out"
    echo "--- stderr ---"; cat "$sb8/err"
    echo "--- shot ---"; ls -l "$sb8/shot.png" 2>&1 || true
    echo "--- socket files in sb ---"; find "$sb8" -maxdepth 3 -name '*.sock' -printf '%P\n' 2>/dev/null || true
    echo "--- procs ---"; ps -eo pid=,ppid=,args= | grep -F "$sb8" | grep -E 'wright-(ui|kerneld)' | grep -v grep || echo "(none)"
} > "$K10_LOGS_DIR/c8_relative_socket_workspace.meta"
echo '=== c8_relative_socket_workspace'; cat "$K10_LOGS_DIR/c8_relative_socket_workspace.meta"
k10_kill_sandbox "$sb8"

# C9: invalid --kernel-pid values (normal launch ignores).
cli_launcher c9a_kernel_pid_alpha off 15 -- --kernel-pid abc
cli_launcher c9b_kernel_pid_negative off 15 -- --kernel-pid -1

# C10: --socket=<path> equals syntax silently ignored (connects default temp daemon).
sb10=$(k10_new_sandbox c10-equals-socket)
k10_write_settings "$sb10" "$OFF_JSON"
sock10="$sb10/run/wright-sde.sock"
( cd "$sb10/cwd" && exec /usr/bin/env -i PATH=/usr/bin:/bin HOME="$sb10/home" \
    XDG_CONFIG_HOME="$sb10/cfg" XDG_RUNTIME_DIR="$sb10/run" XDG_DATA_HOME="$sb10/datahome" \
    WRIGHT_SDE_DATA_DIR="$sb10/sde-data" "$K10_KERNELD" --socket "$sock10" --db "$sb10/sde-data/capabilities.db" ) \
    >"$sb10/d.out" 2>"$sb10/d.err" &
d10=$!
for i in $(seq 1 150); do [[ -S "$sock10" && -f "$sock10.token" ]] && break; sleep 0.1; done
t0=$(date +%s)
( cd "$sb10/cwd" && exec /usr/bin/env -i \
    PATH=/usr/bin:/bin HOME="$sb10/home" \
    XDG_CONFIG_HOME="$sb10/cfg" XDG_RUNTIME_DIR="$sb10/run" \
    XDG_DATA_HOME="$sb10/datahome" WRIGHT_SDE_DATA_DIR="$sb10/sde-data" \
    QT_QPA_PLATFORM=offscreen WRIGHT_CAPTURE_READY_PATH="$sb10/shot.png" \
    /usr/bin/timeout -s TERM 20 "$K10_UI" --launcher --socket="$sb10/nonexistent-flag.sock" ) \
    >"$sb10/out" 2>"$sb10/err"
rc=$?; t1=$(date +%s)
{
    echo "case=c10_equals_socket sandbox=$sb10 rc=$rc elapsed_s=$((t1 - t0))"
    echo "--- stdout ---"; cat "$sb10/out"
    echo "--- stderr ---"; cat "$sb10/err"
    echo "--- shot ---"; ls -l "$sb10/shot.png" 2>&1 || true
    echo "--- default sock exists? ---"; ls -l "$sock10" 2>&1 || true
} > "$K10_LOGS_DIR/c10_equals_socket.meta"
echo '=== c10_equals_socket'; cat "$K10_LOGS_DIR/c10_equals_socket.meta"
kill -TERM "$d10" 2>/dev/null || true; sleep 0.3; kill -KILL "$d10" 2>/dev/null || true
k10_kill_sandbox "$sb10"

# C11: --launcher without --socket and autoSpawn off (offline launcher exits 0 via capture).
cli_launcher c11_launcher_without_socket off 15 -- --launcher

# C12: --workspace nonexistent path and file path (debug probe).
for variant in nonexistent file; do
    sb12=$(k10_new_sandbox "c12-workspace-$variant")
    k10_write_settings "$sb12" "$ON_JSON"
    if [[ "$variant" == "file" ]]; then
        printf 'not a directory\n' > "$sb12/not-a-dir.txt"
        ws="$sb12/not-a-dir.txt"
    else
        ws="$sb12/does-not-exist-ws"
    fi
    t0=$(date +%s)
    ( cd "$sb12/cwd" && exec /usr/bin/env -i \
        PATH=/usr/bin:/bin HOME="$sb12/home" \
        XDG_CONFIG_HOME="$sb12/cfg" XDG_RUNTIME_DIR="$sb12/run" \
        XDG_DATA_HOME="$sb12/datahome" WRIGHT_SDE_DATA_DIR="$sb12/sde-data" \
        QT_QPA_PLATFORM=offscreen WRIGHT_DEBUG_TERMINAL=1 \
        /usr/bin/timeout -s TERM 25 "$K10_UI" --workspace "$ws" ) \
        >"$sb12/out" 2>"$sb12/err"
    rc=$?; t1=$(date +%s)
    {
        echo "case=c12_workspace_$variant sandbox=$sb12 ws=$ws rc=$rc elapsed_s=$((t1 - t0))"
        echo "--- stdout ---"; cat "$sb12/out"
        echo "--- stderr ---"; cat "$sb12/err"
        echo "--- procs ---"; ps -eo pid=,ppid=,args= | grep -F "$sb12" | grep -E 'wright-(ui|kerneld)' | grep -v grep || echo "(none)"
    } > "$K10_LOGS_DIR/c12_workspace_${variant}.meta"
    echo "=== c12_workspace_$variant"; cat "$K10_LOGS_DIR/c12_workspace_${variant}.meta"
    k10_kill_sandbox "$sb12"
done

# C13: --open nonexistent file and hugely long path.
cli_launcher c13a_open_missing on 20 -- --open missing-open-target.txt
huge_rel=$(python3 -c 'print("a"*5000 + ".txt")')
sb13=$(k10_new_sandbox c13b-open-huge)
k10_write_settings "$sb13" "$ON_JSON"
t0=$(date +%s)
( cd "$sb13/cwd" && exec /usr/bin/env -i \
    PATH=/usr/bin:/bin HOME="$sb13/home" \
    XDG_CONFIG_HOME="$sb13/cfg" XDG_RUNTIME_DIR="$sb13/run" \
    XDG_DATA_HOME="$sb13/datahome" WRIGHT_SDE_DATA_DIR="$sb13/sde-data" \
    QT_QPA_PLATFORM=offscreen WRIGHT_CAPTURE_READY_PATH="$sb13/shot.png" \
    /usr/bin/timeout -s TERM 25 "$K10_UI" --launcher --open "$sb13/$huge_rel" ) \
    >"$sb13/out" 2>"$sb13/err"
rc=$?; t1=$(date +%s)
{
    echo "case=c13b_open_huge sandbox=$sb13 open_len=${#huge_rel} rc=$rc elapsed_s=$((t1 - t0))"
    echo "--- stdout ---"; cat "$sb13/out"
    echo "--- stderr ---"; cat "$sb13/err"
    echo "--- shot ---"; ls -l "$sb13/shot.png" 2>&1 || true
    echo "--- procs ---"; ps -eo pid=,ppid=,args= | grep -F "$sb13" | grep -E 'wright-(ui|kerneld)' | grep -v grep || echo "(none)"
} > "$K10_LOGS_DIR/c13b_open_huge.meta"
echo '=== c13b_open_huge'; cat "$K10_LOGS_DIR/c13b_open_huge.meta"
k10_kill_sandbox "$sb13"

echo 'ALL CLI PROBES DONE'
