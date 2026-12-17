#!/usr/bin/env bash
# K10 probe 1: missing / broken / stale wright-kerneld variants.
# All runs use fresh /tmp/opencode/catsweep-k10-* sandboxes.
set -uo pipefail
SCRIPT_DIR=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd -P)
source "$SCRIPT_DIR/k10_common.sh"

run_ui() {
    local sb="$1" case_name="$2" timeout_s="$3"; shift 3
    local out="$K10_LOGS_DIR/${case_name}.out"
    local err="$K10_LOGS_DIR/${case_name}.err"
    local meta="$K10_LOGS_DIR/${case_name}.meta"
    local t0 t1 rc
    local -a cmd
    if [[ -n "${K10_TRACE_LOG:-}" ]]; then
        cmd=(/usr/bin/strace -f -e trace=execve -o "$K10_TRACE_LOG"
             /usr/bin/timeout -s TERM "$timeout_s" "$K10_UI" --launcher)
    else
        cmd=(/usr/bin/timeout -s TERM "$timeout_s" "$K10_UI" --launcher)
    fi
    t0=$(date +%s)
    K10_CWD="$sb/cwd" k10_run "$sb" "$@" -- "${cmd[@]}" \
        >"$out" 2>"$err"
    rc=$?
    t1=$(date +%s)
    {
        echo "case=$case_name"
        echo "sandbox=$sb"
        echo "rc=$rc elapsed_s=$((t1 - t0))"
        echo "--- stdout ---"
        cat "$out"
        echo "--- stderr ---"
        cat "$err"
        echo "--- sandbox sock/run ---"
        ls -la "$sb/run" 2>&1 || true
        echo "--- sandbox kerneld processes ---"
        ps -eo pid=,ppid=,args= | grep -F "$sb" | grep -E 'wright-(ui|kerneld)' | grep -v grep || echo "(none)"
        echo "--- shot ---"
        ls -l "$sb/shot.png" 2>&1 || true
        echo "--- strace execve ---"
        grep -F 'execve(' "$sb/strace.log" 2>/dev/null | grep -v ENOENT | head -25 || echo "(no strace)"
    } > "$meta"
    echo "=== $case_name rc=$rc elapsed=$((t1 - t0))s sb=$sb"
    cat "$meta"
    k10_kill_sandbox "$sb"
}

# B0: relocated UI alone, no kerneld beside it, no PATH kerneld.
sb=$(k10_new_sandbox b0-reloc-ui-only)
cp "$K10_UI" "$sb/bin/wright-ui"
K10_UI="$sb/bin/wright-ui" run_ui "$sb" b0_reloc_ui_only 15 \
    PATH=/nonexistent \
    WRIGHT_CAPTURE_READY_PATH="$sb/shot.png"

# B1: nonexistent WRIGHT_KERNELD override -> fallback to build-tree kerneld.
sb=$(k10_new_sandbox b1-missing-override)
K10_TRACE_LOG="$sb/strace.log" run_ui "$sb" b1_missing_override 20 \
    WRIGHT_KERNELD="$sb/does-not-exist-wright-kerneld" \
    WRIGHT_CAPTURE_READY_PATH="$sb/shot.png"

# B2: WRIGHT_KERNELD points at a directory.
sb=$(k10_new_sandbox b2-dir-override)
mkdir -p "$sb/fake-kerneld-dir"
K10_TRACE_LOG="$sb/strace.log" run_ui "$sb" b2_dir_override 20 \
    WRIGHT_KERNELD="$sb/fake-kerneld-dir" \
    WRIGHT_CAPTURE_READY_PATH="$sb/shot.png"

# B3: WRIGHT_KERNELD non-executable regular file.
sb=$(k10_new_sandbox b3-nonexec-override)
printf '#!/bin/sh\nexit 99\n' > "$sb/nonexec-kerneld"
chmod 644 "$sb/nonexec-kerneld"
K10_TRACE_LOG="$sb/strace.log" run_ui "$sb" b3_nonexec_override 20 \
    WRIGHT_KERNELD="$sb/nonexec-kerneld" \
    WRIGHT_CAPTURE_READY_PATH="$sb/shot.png"

# B4: truncated ELF copy of kerneld (executable bit set).
sb=$(k10_new_sandbox b4-truncated-elf)
head -c 4096 "$K10_KERNELD" > "$sb/truncated-wright-kerneld"
chmod 755 "$sb/truncated-wright-kerneld"
K10_TRACE_LOG="$sb/strace.log" run_ui "$sb" b4_truncated_elf 20 \
    WRIGHT_KERNELD="$sb/truncated-wright-kerneld" \
    WRIGHT_CAPTURE_READY_PATH="$sb/shot.png"

# B5: wrong ELF (/bin/true).
sb=$(k10_new_sandbox b5-wrong-elf)
K10_TRACE_LOG="$sb/strace.log" run_ui "$sb" b5_wrong_elf 20 \
    WRIGHT_KERNELD=/bin/true \
    WRIGHT_CAPTURE_READY_PATH="$sb/shot.png"

# B6: executable script that logs each spawn and exits 0 immediately.
sb=$(k10_new_sandbox b6-exit0-script)
cat > "$sb/fake-kerneld-exit0" <<EOF
#!/bin/sh
date +%s.%N >> "$sb/spawn.log"
exit 0
EOF
chmod 755 "$sb/fake-kerneld-exit0"
t0=$(date +%s)
K10_CWD="$sb/cwd" k10_run "$sb" \
    WRIGHT_KERNELD="$sb/fake-kerneld-exit0" \
    WRIGHT_CAPTURE_READY_PATH="$sb/shot.png" -- \
    timeout -s TERM 20 "$K10_UI" --launcher >"$K10_LOGS_DIR/b6_exit0_script.out" 2>"$K10_LOGS_DIR/b6_exit0_script.err"
rc=$?; t1=$(date +%s)
{
    echo "case=b6_exit0_script sandbox=$sb rc=$rc elapsed_s=$((t1 - t0))"
    echo "--- stdout ---"; cat "$K10_LOGS_DIR/b6_exit0_script.out"
    echo "--- stderr ---"; cat "$K10_LOGS_DIR/b6_exit0_script.err"
    echo "--- spawn.log ($(wc -l < "$sb/spawn.log" 2>/dev/null || echo 0) spawns) ---"; cat "$sb/spawn.log" 2>/dev/null || true
    echo "--- shot ---"; ls -l "$sb/shot.png" 2>&1 || true
    echo "--- kerneld procs ---"; ps -eo pid=,ppid=,args= | grep -F "$sb" | grep -E 'wright-(ui|kerneld)|fake-kerneld' | grep -v grep || echo "(none)"
} > "$K10_LOGS_DIR/b6_exit0_script.meta"
echo '=== b6_exit0_script'; cat "$K10_LOGS_DIR/b6_exit0_script.meta"
k10_kill_sandbox "$sb"

# B7a: script that prints stderr and exits 1 (launcher capture).
sb=$(k10_new_sandbox b7-exit1-script)
cat > "$sb/fake-kerneld-exit1" <<EOF
#!/bin/sh
date +%s.%N >> "$sb/spawn.log"
echo "FAKE_KERNEL_BOOT_FAILURE: no such device" >&2
exit 1
EOF
chmod 755 "$sb/fake-kerneld-exit1"
t0=$(date +%s)
K10_CWD="$sb/cwd" k10_run "$sb" \
    WRIGHT_KERNELD="$sb/fake-kerneld-exit1" \
    WRIGHT_CAPTURE_READY_PATH="$sb/shot.png" -- \
    timeout -s TERM 20 "$K10_UI" --launcher >"$K10_LOGS_DIR/b7a_exit1_script.out" 2>"$K10_LOGS_DIR/b7a_exit1_script.err"
rc=$?; t1=$(date +%s)
{
    echo "case=b7a_exit1_script sandbox=$sb rc=$rc elapsed_s=$((t1 - t0))"
    echo "--- stdout ---"; cat "$K10_LOGS_DIR/b7a_exit1_script.out"
    echo "--- stderr ---"; cat "$K10_LOGS_DIR/b7a_exit1_script.err"
    echo "--- spawn.log ($(wc -l < "$sb/spawn.log" 2>/dev/null || echo 0) spawns) ---"; cat "$sb/spawn.log" 2>/dev/null || true
    echo "--- shot ---"; ls -l "$sb/shot.png" 2>&1 || true
    echo "--- kerneld procs ---"; ps -eo pid=,ppid=,args= | grep -F "$sb" | grep -E 'wright-(ui|kerneld)|fake-kerneld' | grep -v grep || echo "(none)"
} > "$K10_LOGS_DIR/b7a_exit1_script.meta"
echo '=== b7a_exit1_script'; cat "$K10_LOGS_DIR/b7a_exit1_script.meta"
k10_kill_sandbox "$sb"

# B7b: same failing script under WRIGHT_DEBUG_TERMINAL=1 (offline UI console).
sb=$(k10_new_sandbox b7b-exit1-debug)
cat > "$sb/fake-kerneld-exit1" <<EOF
#!/bin/sh
date +%s.%N >> "$sb/spawn.log"
echo "FAKE_KERNEL_BOOT_FAILURE: no such device" >&2
exit 1
EOF
chmod 755 "$sb/fake-kerneld-exit1"
t0=$(date +%s)
K10_CWD="$sb/cwd" k10_run "$sb" \
    WRIGHT_KERNELD="$sb/fake-kerneld-exit1" \
    WRIGHT_DEBUG_TERMINAL=1 -- \
    timeout -s TERM 25 "$K10_UI" >"$K10_LOGS_DIR/b7b_exit1_debug.out" 2>"$K10_LOGS_DIR/b7b_exit1_debug.err"
rc=$?; t1=$(date +%s)
{
    echo "case=b7b_exit1_debug sandbox=$sb rc=$rc elapsed_s=$((t1 - t0))"
    echo "--- stdout ---"; cat "$K10_LOGS_DIR/b7b_exit1_debug.out"
    echo "--- stderr ---"; cat "$K10_LOGS_DIR/b7b_exit1_debug.err"
    echo "--- spawn.log ($(wc -l < "$sb/spawn.log" 2>/dev/null || echo 0) spawns) ---"; cat "$sb/spawn.log" 2>/dev/null || true
    echo "--- kerneld procs ---"; ps -eo pid=,ppid=,args= | grep -F "$sb" | grep -E 'wright-(ui|kerneld)|fake-kerneld' | grep -v grep || echo "(none)"
} > "$K10_LOGS_DIR/b7b_exit1_debug.meta"
echo '=== b7b_exit1_debug'; cat "$K10_LOGS_DIR/b7b_exit1_debug.meta"
k10_kill_sandbox "$sb"

# B8: executable script that never binds the socket (child sleep), 30s cold-start cap.
sb=$(k10_new_sandbox b8-hang-script)
cat > "$sb/fake-kerneld-hang" <<EOF
#!/bin/bash
date +%s.%N >> "$sb/spawn.log"
sleep 600 &
echo "child_sleep_pid=\$!" >> "$sb/spawn.log"
wait
EOF
chmod 755 "$sb/fake-kerneld-hang"
t0=$(date +%s)
K10_CWD="$sb/cwd" k10_run "$sb" \
    WRIGHT_KERNELD="$sb/fake-kerneld-hang" \
    WRIGHT_CAPTURE_READY_PATH="$sb/shot.png" -- \
    timeout -s TERM 40 "$K10_UI" --launcher >"$K10_LOGS_DIR/b8_hang_script.out" 2>"$K10_LOGS_DIR/b8_hang_script.err"
rc=$?; t1=$(date +%s)
sleep 0.3
{
    echo "case=b8_hang_script sandbox=$sb rc=$rc elapsed_s=$((t1 - t0))"
    echo "--- stdout ---"; cat "$K10_LOGS_DIR/b8_hang_script.out"
    echo "--- stderr ---"; cat "$K10_LOGS_DIR/b8_hang_script.err"
    echo "--- spawn.log ---"; cat "$sb/spawn.log" 2>/dev/null || true
    echo "--- shot ---"; ls -l "$sb/shot.png" 2>&1 || true
    echo "--- surviving processes matching sandbox or logged sleep pid ---"
    ps -eo pid=,ppid=,args= | grep -F "$sb" | grep -E 'wright-(ui|kerneld)|fake-kerneld|sleep 600' | grep -v grep || echo "(none matching sb)"
    sp=$(awk -F= '/child_sleep_pid=/{print $2}' "$sb/spawn.log" 2>/dev/null | tail -1)
    if [[ -n "${sp:-}" ]]; then ps -o pid=,ppid=,stat=,args= -p "$sp" 2>/dev/null || echo "(sleep pid $sp gone)"; fi
} > "$K10_LOGS_DIR/b8_hang_script.meta"
echo '=== b8_hang_script'; cat "$K10_LOGS_DIR/b8_hang_script.meta"
# clean any surviving sleep child belonging to this probe
sp=$(awk -F= '/child_sleep_pid=/{print $2}' "$sb/spawn.log" 2>/dev/null | tail -1)
[[ -n "${sp:-}" ]] && kill -KILL "$sp" 2>/dev/null || true
k10_kill_sandbox "$sb"

# B9: stale older kerneld v0.9.0-alpha from /mnt/kira1/build/cargo/release.
sb=$(k10_new_sandbox b9-old-kerneld)
cp /mnt/kira1/build/cargo/release/wright-kerneld "$sb/old-wright-kerneld"
chmod 755 "$sb/old-wright-kerneld"
run_ui "$sb" b9_old_kerneld_alpha 42 \
    WRIGHT_KERNELD="$sb/old-wright-kerneld" \
    WRIGHT_CAPTURE_READY_PATH="$sb/shot.png"

# B10: debug build kerneld from current repo (built 15:25, older than release 17:36).
sb=$(k10_new_sandbox b10-debug-kerneld)
run_ui "$sb" b10_debug_kerneld 25 \
    WRIGHT_KERNELD=/mnt/kira1/build/wright-sde/cargo/debug/wright-kerneld \
    WRIGHT_CAPTURE_READY_PATH="$sb/shot.png"

# B11: relocated pair (UI + kerneld copied into $sb/bin, empty PATH).
sb=$(k10_new_sandbox b11-reloc-pair)
cp "$K10_UI" "$sb/bin/wright-ui"
cp "$K10_KERNELD" "$sb/bin/wright-kerneld"
K10_UI_ALT="$sb/bin/wright-ui"
t0=$(date +%s)
K10_CWD="$sb/cwd" k10_run "$sb" PATH=/nonexistent WRIGHT_CAPTURE_READY_PATH="$sb/shot.png" -- \
    /usr/bin/timeout -s TERM 20 "$K10_UI_ALT" --launcher >"$K10_LOGS_DIR/b11_reloc_pair.out" 2>"$K10_LOGS_DIR/b11_reloc_pair.err"
rc=$?; t1=$(date +%s)
{
    echo "case=b11_reloc_pair sandbox=$sb rc=$rc elapsed_s=$((t1 - t0))"
    echo "--- stdout ---"; cat "$K10_LOGS_DIR/b11_reloc_pair.out"
    echo "--- stderr ---"; cat "$K10_LOGS_DIR/b11_reloc_pair.err"
    echo "--- shot ---"; ls -l "$sb/shot.png" 2>&1 || true
    echo "--- kerneld procs ---"; ps -eo pid=,ppid=,args= | grep -F "$sb" | grep -E 'wright-(ui|kerneld)' | grep -v grep || echo "(none)"
} > "$K10_LOGS_DIR/b11_reloc_pair.meta"
echo '=== b11_reloc_pair'; cat "$K10_LOGS_DIR/b11_reloc_pair.meta"
k10_kill_sandbox "$sb"

echo 'ALL BINARY PROBES DONE'
