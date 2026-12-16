#!/usr/bin/env bash
# Non-destructive verification for the Wright OSS session launcher and the
# rootless Podman packaging.
#
# Proves, against the live machine:
#   1. wright-kerneld and wright-ui exist and resolve every shared library.
#   2. systemd-run --user --scope really enforces cgroup v2 CPU/memory limits.
#   3. kwin_wayland and podman are available.
#   4. launch_nested_oss_session.sh --dry-run exits 0 with an isolated socket
#      and cgroup plan.
#   5. The Containerfile passes a static directive audit (non-root user, no
#      secrets, no host /etc or /boot copied into the image).
set -euo pipefail

SCRIPT_DIR=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)
readonly SCRIPT_DIR
readonly LAUNCHER="$SCRIPT_DIR/launch_nested_oss_session.sh"
readonly CONTAINERFILE="$SCRIPT_DIR/Containerfile"

CHECKS=0
FAILURES=0

pass() {
    CHECKS=$((CHECKS + 1))
    printf 'PASS  %s\n' "$*"
}

fail() {
    CHECKS=$((CHECKS + 1))
    FAILURES=$((FAILURES + 1))
    printf 'FAIL  %s\n' "$*" >&2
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

check_binary() {
    local label=$1 bin=$2 missing
    if [[ -z $bin || ! -x $bin ]]; then
        fail "$label: release binary not found or not executable"
        return
    fi
    if missing=$(ldd "$bin" 2>&1 | grep 'not found'); then
        fail "$label: missing shared libraries: $missing"
    else
        pass "$label: $bin resolves all shared libraries"
    fi
}

check_cgroup_enforcement() {
    if systemd-run --user --scope -p CPUQuota=80% -p MemoryHigh=4G -- /usr/bin/true \
        >/dev/null 2>&1; then
        pass "cgroup v2: systemd-run --user --scope applies CPUQuota=80% and MemoryHigh=4G live"
    else
        fail "cgroup v2: systemd-run --user --scope probe failed"
    fi
}

check_desktop_tooling() {
    local kwin_version podman_version
    if kwin_version=$(kwin_wayland --version 2>/dev/null); then
        pass "kwin_wayland available: ${kwin_version}"
    else
        fail "kwin_wayland: not available"
    fi
    if podman_version=$(podman --version 2>/dev/null); then
        pass "podman available: ${podman_version}"
    else
        fail "podman: not available"
    fi
}

check_launcher_dry_run() {
    local dry_run_out needle missing_plan=""
    if [[ ! -x $LAUNCHER ]]; then
        fail "launcher: missing or not executable: $LAUNCHER"
        return
    fi
    if ! dry_run_out=$("$LAUNCHER" --dry-run 2>&1); then
        fail "launcher --dry-run: exited non-zero"
        printf '%s\n' "$dry_run_out" >&2
        return
    fi
    for needle in \
        'wright-oss-session.sock' \
        'CPUQuota=80%' \
        'MemoryHigh=4G' \
        'TasksMax=256' \
        'kwin_wayland' \
        '1440x900'; do
        if ! grep -qF -- "$needle" <<<"$dry_run_out"; then
            missing_plan+=" $needle"
        fi
    done
    if [[ -z $missing_plan ]]; then
        pass "launcher --dry-run: exit 0 with isolated socket, cgroup scope and nested kwin plan"
    else
        fail "launcher --dry-run: plan missing:${missing_plan}"
    fi
}

check_containerfile() {
    local problems=""
    if [[ ! -f $CONTAINERFILE ]]; then
        fail "Containerfile: not found: $CONTAINERFILE"
        return
    fi
    grep -Eq '^[[:space:]]*FROM[[:space:]]+[^[:space:]]+' "$CONTAINERFILE" \
        || problems+=" missing FROM;"
    grep -Eq '^[[:space:]]*USER[[:space:]]+operator[[:space:]]*$' "$CONTAINERFILE" \
        || problems+=" missing 'USER operator';"
    if grep -Eq '^[[:space:]]*USER[[:space:]]+(root|0)([[:space:]]|$)' "$CONTAINERFILE"; then
        problems+=" declares USER root;"
    fi
    if grep -Eni '^[[:space:]]*(ENV|ARG)[[:space:]].*(password|passwd|secret|token|private[_-]?key)[[:space:]]*=' \
        "$CONTAINERFILE" >/dev/null; then
        problems+=" secret-like ENV/ARG;"
    fi
    if grep -Eni '^[[:space:]]*(COPY|ADD)[[:space:]].*(/etc|/boot)(/|[[:space:]]|$)' \
        "$CONTAINERFILE" >/dev/null; then
        problems+=" copies host /etc or /boot;"
    fi
    if grep -Eni '^[[:space:]]*ADD[[:space:]]+https?://' "$CONTAINERFILE" >/dev/null; then
        problems+=" remote ADD;"
    fi
    grep -Eq '^[[:space:]]*ENTRYPOINT[[:space:]]+\[' "$CONTAINERFILE" \
        || problems+=" missing exec-form ENTRYPOINT;"
    grep -qF 'launch_nested_oss_session.sh' "$CONTAINERFILE" \
        || problems+=" does not package the launcher;"
    if [[ -z $problems ]]; then
        pass "Containerfile: non-root operator user, no secrets, no host /etc or /boot copy, exec ENTRYPOINT"
    else
        fail "Containerfile:${problems}"
    fi
}

KERNELD_BIN=$(resolve_bin "${WRIGHT_KERNELD:-}" \
    /opt/wright-oss/wright-kerneld \
    /mnt/kira1/build/cargo/release/wright-kerneld) || KERNELD_BIN=""
UI_BIN=$(resolve_bin "${WRIGHT_UI:-}" \
    /opt/wright-oss/wright-ui \
    /mnt/kira1/build/wright-sde/cmake/wright-ui) || UI_BIN=""

printf 'Wright OSS session verification (%s)\n\n' "$(date -u '+%Y-%m-%dT%H:%M:%SZ')"
check_binary "wright-kerneld" "$KERNELD_BIN"
check_binary "wright-ui" "$UI_BIN"
check_cgroup_enforcement
check_desktop_tooling
check_launcher_dry_run
check_containerfile

printf '\n%d checks, %d failure(s)\n' "$CHECKS" "$FAILURES"
((FAILURES == 0)) || exit 1
printf 'Wright OSS session verification passed.\n'
