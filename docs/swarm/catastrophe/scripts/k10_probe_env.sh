#!/usr/bin/env bash
# K10 probe 2: environment failure matrix (missing/empty/RO HOME, XDG dirs,
# long socket path, PATH/locale/platform failures). Sandbox-only.
set -uo pipefail
SCRIPT_DIR=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd -P)
source "$SCRIPT_DIR/k10_common.sh"

run_case() {
    local case_name="$1" sb="$2" mode="$3" timeout_s="$4"; shift 4
    local -a envs=("$@")
    local -a cmd
    local out="$K10_LOGS_DIR/${case_name}.out"
    local err="$K10_LOGS_DIR/${case_name}.err"
    local meta="$K10_LOGS_DIR/${case_name}.meta"
    local t0 t1 rc
    case "$mode" in
        launcher)
            envs+=("WRIGHT_CAPTURE_READY_PATH=$sb/shot.png")
            cmd=(/usr/bin/timeout -s TERM "$timeout_s" "$K10_UI" --launcher)
            ;;
        debug)
            envs+=("WRIGHT_DEBUG_TERMINAL=1")
            cmd=(/usr/bin/timeout -s TERM "$timeout_s" "$K10_UI")
            ;;
        normal)
            cmd=(/usr/bin/timeout -s TERM "$timeout_s" "$K10_UI")
            ;;
    esac
    t0=$(date +%s)
    ( cd "$sb/cwd" && exec /usr/bin/env -i "${envs[@]}" "${cmd[@]}" ) >"$out" 2>"$err"
    rc=$?
    t1=$(date +%s)
    {
        echo "case=$case_name sandbox=$sb mode=$mode rc=$rc elapsed_s=$((t1 - t0))"
        echo "--- stdout ---"; cat "$out"
        echo "--- stderr ---"; cat "$err"
        echo "--- shot ---"; ls -l "$sb/shot.png" 2>&1 || true
        echo "--- run dir ---"; ls -la "$sb/run" 2>&1 || true
        echo "--- procs matching sb ---"; ps -eo pid=,ppid=,args= | grep -F "$sb" | grep -E 'wright-(ui|kerneld)' | grep -v grep || echo "(none)"
    } > "$meta"
    echo "=== $case_name rc=$rc elapsed=$((t1 - t0))s"
    cat "$meta"
    k10_kill_sandbox "$sb"
}

# E0: qtpaths fallback proof (HOME unset / empty / missing dir / XDG overrides).
{
    echo '=== HOME unset ==='; env -i PATH=/usr/bin:/bin /tmp/opencode/catsweep-k10-qtpaths
    echo '=== HOME empty ==='; env -i PATH=/usr/bin:/bin HOME= /tmp/opencode/catsweep-k10-qtpaths
    echo '=== HOME missing temp dir ==='; env -i PATH=/usr/bin:/bin HOME=/tmp/opencode/catsweep-k10-nohome /tmp/opencode/catsweep-k10-qtpaths
    echo '=== HOME unset + XDG temp ==='; env -i PATH=/usr/bin:/bin XDG_CONFIG_HOME=/tmp/opencode/catsweep-k10-x cfg XDG_RUNTIME_DIR=/tmp/opencode/catsweep-k10-x-run /tmp/opencode/catsweep-k10-qtpaths
} > "$K10_LOGS_DIR/e0_qtpaths.txt" 2>&1
cat "$K10_LOGS_DIR/e0_qtpaths.txt"

# E1: missing HOME (unset), all XDG + data dirs temp.
sb=$(k10_new_sandbox e1-missing-home)
run_case e1_missing_home "$sb" launcher 20 \
    PATH=/usr/bin:/bin \
    XDG_CONFIG_HOME="$sb/cfg" XDG_RUNTIME_DIR="$sb/run" XDG_DATA_HOME="$sb/datahome" \
    WRIGHT_SDE_DATA_DIR="$sb/sde-data" QT_QPA_PLATFORM=offscreen

# E2: empty HOME string.
sb=$(k10_new_sandbox e2-empty-home)
run_case e2_empty_home "$sb" launcher 20 \
    PATH=/usr/bin:/bin HOME= \
    XDG_CONFIG_HOME="$sb/cfg" XDG_RUNTIME_DIR="$sb/run" XDG_DATA_HOME="$sb/datahome" \
    WRIGHT_SDE_DATA_DIR="$sb/sde-data" QT_QPA_PLATFORM=offscreen

# E3: HOME points to a non-existent temp directory.
sb=$(k10_new_sandbox e3-missing-home-dir)
run_case e3_missing_home_dir "$sb" launcher 20 \
    PATH=/usr/bin:/bin HOME="$sb/does-not-exist-home" \
    XDG_CONFIG_HOME="$sb/cfg" XDG_RUNTIME_DIR="$sb/run" XDG_DATA_HOME="$sb/datahome" \
    WRIGHT_SDE_DATA_DIR="$sb/sde-data" QT_QPA_PLATFORM=offscreen

# E4: read-only HOME (settings readable, cannot persist).
sb=$(k10_new_sandbox e4-readonly-home)
mkdir -p "$sb/ro-home/.config/wright-sde"
cp "$sb/home/.config/wright-sde/settings.json" "$sb/ro-home/.config/wright-sde/settings.json"
chmod 444 "$sb/ro-home/.config/wright-sde/settings.json"
chmod 555 "$sb/ro-home/.config/wright-sde" "$sb/ro-home/.config" "$sb/ro-home"
run_case e4_readonly_home "$sb" launcher 20 \
    PATH=/usr/bin:/bin HOME="$sb/ro-home" \
    XDG_CONFIG_HOME="$sb/cfg" XDG_RUNTIME_DIR="$sb/run" XDG_DATA_HOME="$sb/datahome" \
    WRIGHT_SDE_DATA_DIR="$sb/sde-data" QT_QPA_PLATFORM=offscreen
chmod 755 "$sb/ro-home" "$sb/ro-home/.config" "$sb/ro-home/.config/wright-sde" 2>/dev/null || true

# E5: read-only XDG_CONFIG_HOME.
sb=$(k10_new_sandbox e5-readonly-xdg-config)
mkdir -p "$sb/ro-cfg"; chmod 500 "$sb/ro-cfg"
run_case e5_readonly_xdg_config "$sb" launcher 20 \
    PATH=/usr/bin:/bin HOME="$sb/home" \
    XDG_CONFIG_HOME="$sb/ro-cfg" XDG_RUNTIME_DIR="$sb/run" XDG_DATA_HOME="$sb/datahome" \
    WRIGHT_SDE_DATA_DIR="$sb/sde-data" QT_QPA_PLATFORM=offscreen
chmod 700 "$sb/ro-cfg" 2>/dev/null || true

# E6: read-only XDG_RUNTIME_DIR (daemon cannot bind socket).
sb=$(k10_new_sandbox e6-readonly-xdg-runtime)
mkdir -p "$sb/ro-run"; chmod 500 "$sb/ro-run"
run_case e6_readonly_xdg_runtime "$sb" debug 25 \
    PATH=/usr/bin:/bin HOME="$sb/home" \
    XDG_CONFIG_HOME="$sb/cfg" XDG_RUNTIME_DIR="$sb/ro-run" XDG_DATA_HOME="$sb/datahome" \
    WRIGHT_SDE_DATA_DIR="$sb/sde-data" QT_QPA_PLATFORM=offscreen
chmod 700 "$sb/ro-run" 2>/dev/null || true

# E7: XDG_RUNTIME_DIR points to a non-existent directory.
sb=$(k10_new_sandbox e7-missing-xdg-runtime)
run_case e7_missing_xdg_runtime_dir "$sb" launcher 20 \
    PATH=/usr/bin:/bin HOME="$sb/home" \
    XDG_CONFIG_HOME="$sb/cfg" XDG_RUNTIME_DIR="$sb/newrun-not-created" XDG_DATA_HOME="$sb/datahome" \
    WRIGHT_SDE_DATA_DIR="$sb/sde-data" QT_QPA_PLATFORM=offscreen
echo "--- E7 runtime dir mode ---" >> "$K10_LOGS_DIR/e7_missing_xdg_runtime_dir.meta"
stat -c '%a %U:%G %n' "$sb/newrun-not-created" 2>&1 >> "$K10_LOGS_DIR/e7_missing_xdg_runtime_dir.meta" || true
stat -c '%a %U:%G %n' "$sb/newrun-not-created/wright-sde.sock" 2>&1 >> "$K10_LOGS_DIR/e7_missing_xdg_runtime_dir.meta" || true
tail -4 "$K10_LOGS_DIR/e7_missing_xdg_runtime_dir.meta"

# E8: XDG_RUNTIME_DIR unset -> would target /run/user/$UID/wright-sde.sock.
# Deliberately NOT executed against the real runtime socket. Record source proof.
{
    echo 'case=e8_runtime_unset EXPERIMENTALLY_UNVERIFIED (safety: would target real /run/user/1000/wright-sde.sock)'
    echo '--- source: ui/src/kernel_client.cpp:1284-1290 ---'
    sed -n '1284,1290p' "$K10_REPO/ui/src/kernel_client.cpp"
    echo '--- source: crates/wright-kerneld/src/main.rs:144-157 ---'
    sed -n '144,157p' "$K10_REPO/crates/wright-kerneld/src/main.rs"
} > "$K10_LOGS_DIR/e8_runtime_unset.meta"
echo '=== e8_runtime_unset (NOT EXECUTED, source proof)'; cat "$K10_LOGS_DIR/e8_runtime_unset.meta"

# E9: over-long explicit --socket path (>108 sun_path bytes) with autoSpawn true.
sb=$(k10_new_sandbox e9-overlong-socket)
long_sock="$sb/$(python3 -c 'print("s"*120)').sock"
t0=$(date +%s)
( cd "$sb/cwd" && exec /usr/bin/env -i PATH=/usr/bin:/bin HOME="$sb/home" \
    XDG_CONFIG_HOME="$sb/cfg" XDG_RUNTIME_DIR="$sb/run" XDG_DATA_HOME="$sb/datahome" \
    WRIGHT_SDE_DATA_DIR="$sb/sde-data" QT_QPA_PLATFORM=offscreen \
    WRIGHT_DEBUG_TERMINAL=1 \
    /usr/bin/timeout -s TERM 25 "$K10_UI" --socket "$long_sock" ) \
    >"$K10_LOGS_DIR/e9_overlong_socket.out" 2>"$K10_LOGS_DIR/e9_overlong_socket.err"
rc=$?; t1=$(date +%s)
{
    echo "case=e9_overlong_socket sandbox=$sb rc=$rc elapsed_s=$((t1 - t0)) socket_len=${#long_sock}"
    echo "--- stdout ---"; cat "$K10_LOGS_DIR/e9_overlong_socket.out"
    echo "--- stderr ---"; cat "$K10_LOGS_DIR/e9_overlong_socket.err"
    echo "--- procs ---"; ps -eo pid=,ppid=,args= | grep -F "$sb" | grep -E 'wright-(ui|kerneld)' | grep -v grep || echo "(none)"
} > "$K10_LOGS_DIR/e9_overlong_socket.meta"
echo '=== e9_overlong_socket'; cat "$K10_LOGS_DIR/e9_overlong_socket.meta"
k10_kill_sandbox "$sb"

# E10: empty PATH (auto-spawn must use build-tree fallback; shell impact?).
sb=$(k10_new_sandbox e10-empty-path)
run_case e10_empty_path "$sb" debug 25 \
    PATH= HOME="$sb/home" \
    XDG_CONFIG_HOME="$sb/cfg" XDG_RUNTIME_DIR="$sb/run" XDG_DATA_HOME="$sb/datahome" \
    WRIGHT_SDE_DATA_DIR="$sb/sde-data" QT_QPA_PLATFORM=offscreen

# E11a/b: locale C and invalid locale.
sb=$(k10_new_sandbox e11a-locale-c)
run_case e11a_locale_c "$sb" launcher 20 \
    PATH=/usr/bin:/bin HOME="$sb/home" LC_ALL=C LANG=C \
    XDG_CONFIG_HOME="$sb/cfg" XDG_RUNTIME_DIR="$sb/run" XDG_DATA_HOME="$sb/datahome" \
    WRIGHT_SDE_DATA_DIR="$sb/sde-data" QT_QPA_PLATFORM=offscreen

sb=$(k10_new_sandbox e11b-locale-invalid)
run_case e11b_locale_invalid "$sb" launcher 20 \
    PATH=/usr/bin:/bin HOME="$sb/home" LC_ALL=xx_YY.INVALID LANG=xx_YY.INVALID \
    XDG_CONFIG_HOME="$sb/cfg" XDG_RUNTIME_DIR="$sb/run" XDG_DATA_HOME="$sb/datahome" \
    WRIGHT_SDE_DATA_DIR="$sb/sde-data" QT_QPA_PLATFORM=offscreen

# E12: invalid QT_QPA_PLATFORM.
sb=$(k10_new_sandbox e12-bad-qpa)
run_case e12_bad_qpa_platform "$sb" launcher 10 \
    PATH=/usr/bin:/bin HOME="$sb/home" \
    XDG_CONFIG_HOME="$sb/cfg" XDG_RUNTIME_DIR="$sb/run" XDG_DATA_HOME="$sb/datahome" \
    WRIGHT_SDE_DATA_DIR="$sb/sde-data" QT_QPA_PLATFORM=not-a-real-platform

# E13: bogus WAYLAND_DISPLAY, QT_QPA_PLATFORM unset (launcher auto-selects wayland).
sb=$(k10_new_sandbox e13-bogus-wayland)
run_case e13_bogus_wayland_display "$sb" launcher 10 \
    PATH=/usr/bin:/bin HOME="$sb/home" \
    XDG_CONFIG_HOME="$sb/cfg" XDG_RUNTIME_DIR="$sb/run" XDG_DATA_HOME="$sb/datahome" \
    WRIGHT_SDE_DATA_DIR="$sb/sde-data" QT_QPA_PLATFORM= WAYLAND_DISPLAY=wayland-k10-does-not-exist

# E14: no display env at all, normal launch (no --launcher): no offscreen auto-fallback.
sb=$(k10_new_sandbox e14-no-display-normal)
run_case e14_no_display_normal "$sb" normal 10 \
    PATH=/usr/bin:/bin HOME="$sb/home" \
    XDG_CONFIG_HOME="$sb/cfg" XDG_RUNTIME_DIR="$sb/run" XDG_DATA_HOME="$sb/datahome" \
    WRIGHT_SDE_DATA_DIR="$sb/sde-data" QT_QPA_PLATFORM= WAYLAND_DISPLAY= DISPLAY=

# E15: read-only XDG_DATA_HOME (anchor key/PQ key generation).
sb=$(k10_new_sandbox e15-readonly-xdg-data)
mkdir -p "$sb/ro-datahome"; chmod 500 "$sb/ro-datahome"
run_case e15_readonly_xdg_data "$sb" debug 25 \
    PATH=/usr/bin:/bin HOME="$sb/home" \
    XDG_CONFIG_HOME="$sb/cfg" XDG_RUNTIME_DIR="$sb/run" XDG_DATA_HOME="$sb/ro-datahome" \
    WRIGHT_SDE_DATA_DIR="$sb/sde-data" QT_QPA_PLATFORM=offscreen
chmod 700 "$sb/ro-datahome" 2>/dev/null || true

echo 'ALL ENV PROBES DONE'
