#!/usr/bin/env bash
# K10 (Pod K10) launch/packaging catastrophe probe helpers.
# Sandbox-only: every function creates a fresh directory under
# /tmp/opencode/catsweep-k10-*. Never writes the operator's real HOME,
# XDG runtime/config/data, repo data/, or repo .wright/.
set -uo pipefail

K10_TMP_ROOT="${K10_TMP_ROOT:-/tmp/opencode}"
K10_REPO="${K10_REPO:-/home/kira0/wright-sde}"
K10_UI="${K10_UI:-/mnt/kira1/build/wright-sde/cmake/wright-ui}"
K10_KERNELD="${K10_KERNELD:-/mnt/kira1/build/wright-sde/cargo/release/wright-kerneld}"
K10_LOGS_DIR="${K10_LOGS_DIR:-$K10_TMP_ROOT/catsweep-k10-logs}"
mkdir -p "$K10_LOGS_DIR"

# k10_new_sandbox <case> -> prints fresh sandbox path on stdout.
# Layout: home/.config/wright-sde/settings.json, run/ (0700), cfg/, datahome/,
# cwd/, sde-data/ (fresh copy of capabilities.db + premise + grammars), bin/.
k10_new_sandbox() {
    local case_name="${1:?case name required}"
    local sb
    sb=$(mktemp -d "$K10_TMP_ROOT/catsweep-k10-${case_name}-XXXXXX") || return 1
    mkdir -p "$sb/home/.config/wright-sde" "$sb/run" "$sb/cfg" "$sb/datahome" \
             "$sb/cwd" "$sb/sde-data" "$sb/bin"
    chmod 700 "$sb/run"
    cp "$K10_REPO/data/capabilities.db" "$sb/sde-data/capabilities.db"
    cp "$K10_REPO/data/default.premise.conf" "$sb/sde-data/default.premise.conf"
    cp -r "$K10_REPO/data/grammars" "$sb/sde-data/grammars"
    k10_write_settings "$sb" \
        '{"_schemaVersion":2,"kernel.daemonAutoSpawn":true,"kernel.sanityCheckOnStartup":true,"kernel.auditLogEnabled":true,"layout.persistenceEnabled":true}'
    printf '%s\n' "$sb"
}

# k10_write_settings <sandbox> <json>
k10_write_settings() {
    local sb="$1" json="$2"
    mkdir -p "$sb/home/.config/wright-sde"
    printf '%s\n' "$json" > "$sb/home/.config/wright-sde/settings.json"
}

# k10_env <sandbox> [VAR=VAL ...] -- <command...>
# Runs with a stripped environment isolated to the sandbox. Callers can add
# overrides before `--`; later values replace earlier ones via env semantics.
k10_run() {
    local sb="$1"; shift
    local -a extra=()
    while (($#)) && [[ "$1" != "--" ]]; do
        extra+=("$1")
        shift
    done
    [[ "${1:-}" == "--" ]] && shift
    (
        cd "${K10_CWD:-$sb/cwd}"
        exec env -i \
            PATH="${K10_PATH:-/usr/bin:/bin}" \
            HOME="$sb/home" \
            XDG_CONFIG_HOME="$sb/cfg" \
            XDG_RUNTIME_DIR="$sb/run" \
            XDG_DATA_HOME="$sb/datahome" \
            WRIGHT_SDE_DATA_DIR="$sb/sde-data" \
            QT_QPA_PLATFORM=offscreen \
            "${extra[@]}" \
            "$@"
    )
}

# k10_kill_sandbox <sandbox>: stop only processes whose argv contains that
# sandbox's unique path (owned wright-kerneld / fake server / UI).
k10_list_sandbox_procs() {
    local sb="$1"
    ps -eo pid=,ppid=,args= | grep -F "$sb" | grep -Ev 'grep -F|k10_common|\[bash\]' | grep -E 'wright-(ui|kerneld)|k10_fake_uds|python3' || true
}

k10_kill_sandbox() {
    local sb="$1" pid
    local -a pids=()
    mapfile -t pids < <(ps -eo pid=,args= | grep -F "$sb" | grep -E 'wright-(ui|kerneld)|k10_fake_uds' | grep -v 'grep -F' | awk '{print $1}')
    ((${#pids[@]} == 0)) && return 0
    for pid in "${pids[@]}"; do kill -TERM "$pid" 2>/dev/null || true; done
    sleep 0.5
    mapfile -t pids < <(ps -eo pid=,args= | grep -F "$sb" | grep -E 'wright-(ui|kerneld)|k10_fake_uds' | grep -v 'grep -F' | awk '{print $1}')
    for pid in "${pids[@]}"; do kill -KILL "$pid" 2>/dev/null || true; done
    wait 2>/dev/null || true
}

# k10_sha <file> -> short sha256 (never prints secrets; used for socket/token metadata only)
k10_sha() {
    sha256sum "$1" 2>/dev/null | awk '{print $1}'
}
