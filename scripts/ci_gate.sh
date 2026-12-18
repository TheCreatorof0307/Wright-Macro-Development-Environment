#!/usr/bin/env bash
# =============================================================================
# Wright SDE Frontier CI Gate - offline, capped, receipted.
#
# Stages (full mode):
#   version      VERSION == workspace Cargo.toml == crate Cargo.toml == CMake
#                + scripts/version_stage.py selftest (all four sources)
#   safety       python3 -m unittest discover -s tests/safety -v
#                (MCP bridge profiles/allowlist/redaction/denial log, autoconfig
#                 consent + hash pinning, backup/verify/restore)
#   rust-tests   cargo test --workspace -j 2   (no automatic retry)
#   clippy       cargo clippy --workspace --all-targets -j 2
#                (warnings are fatal only if the repo defines a clippy policy)
#   smoke-ui     wright-ui --smoke-test (F1-F23 + H3 + H5), if built & runnable
#   dogfood      wright-kerneld --ci-run <workspace>, if the .wright/ci.json
#                spec is runnable in this environment
#
# --fast runs the version, safety, and Rust test stages (the longest stages -
# clippy, Qt UI smoke and the dogfood DAG - are skipped).
#
# Receipts: ~/.local/share/wright-sde/ci_receipts/<UTC>.log (verbatim) and
#           ~/.local/share/wright-sde/ci_receipts/<UTC>.json (summary).
#
# Offline: CARGO_NET_OFFLINE=true unless --online or an explicit env override.
# Capped:  CARGO_BUILD_JOBS=2 and cargo test/clippy -j 2 (PolyARCH hardware
#          mandate; also honored by .cargo/config.toml).
# =============================================================================
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT"

MODE="full"
ONLINE=0
FLAKE_RETRY="${WRIGHT_CI_FLAKE_RETRY:-0}"

usage() {
    cat <<'EOF'
usage: scripts/ci_gate.sh [--fast] [--online] [--no-retry]

  --fast      run version + safety tests + Rust tests only (skip clippy, Qt UI smoke, dogfood)
  --online    allow cargo network access (default: offline gate)
  --no-retry  never retry a failed cargo test run (default; kept for compatibility)

env overrides:
  CARGO_JOBS / CARGO_BUILD_JOBS    parallelism cap (default 2)
  WRIGHT_TEST_THREADS             libtest threads per binary (default 2,
                                  matching the PolyARCH parallelism cap)
  WRIGHT_CI_RECEIPT_DIR           receipt directory
  WRIGHT_UI_BIN                   wright-ui binary for the smoke stage
  WRIGHT_KERNELD_BIN              wright-kerneld binary for the dogfood stage
  WRIGHT_CI_FLAKE_RETRY           0 disables the optional diagnostic retry (default 0)
  WRIGHT_CLIPPY_DENY_WARNINGS     1 forces -D warnings, 0 forces advisory
EOF
}

while (($#)); do
    case "$1" in
        --fast) MODE="fast" ;;
        --online) ONLINE=1 ;;
        --no-retry) FLAKE_RETRY=0 ;;
        -h | --help) usage; exit 0 ;;
        *)
            echo "ci_gate: unknown argument: $1" >&2
            usage >&2
            exit 2
            ;;
    esac
    shift
done

CARGO_JOBS="${CARGO_JOBS:-2}"
TEST_THREADS="${WRIGHT_TEST_THREADS:-2}"
export CARGO_BUILD_JOBS="${CARGO_BUILD_JOBS:-2}"
if ((ONLINE)); then
    export CARGO_NET_OFFLINE=false
elif [[ -z "${CARGO_NET_OFFLINE:-}" ]]; then
    export CARGO_NET_OFFLINE=true
fi

STAMP="$(date -u +%Y%m%dT%H%M%SZ)"
RECEIPT_DIR="${WRIGHT_CI_RECEIPT_DIR:-$HOME/.local/share/wright-sde/ci_receipts}"
mkdir -p "$RECEIPT_DIR"
LOG="$RECEIPT_DIR/$STAMP.log"
[[ -e "$LOG" ]] && LOG="$RECEIPT_DIR/$STAMP-$$.log"
SUMMARY="${LOG%.log}.json"

RC=0
say() { printf '%s\n' "$*" | tee -a "$LOG"; }
banner() {
    say ""
    say "==== $* ===="
}

json_escape() {
    printf '%s' "$1" | sed -e 's/\\/\\\\/g' -e 's/"/\\"/g' -e 's/	/\\t/g' | tr -d '\n'
}

declare -a S_JSON=()
add_stage() { # id status exit_code seconds detail
    S_JSON+=("$(printf '{"id":"%s","status":"%s","exit_code":%s,"seconds":%s,"detail":"%s"}' \
        "$(json_escape "$1")" "$2" "${3:-null}" "$4" "$(json_escape "$5")")")
}

run_logged() { # timeout_secs cmd...
    local t="$1"
    shift
    set +e
    timeout --signal=TERM --kill-after=30 "$t" "$@" 2>&1 | tee -a "$LOG"
    RC=${PIPESTATUS[0]}
    set -e
}

git_head() { git rev-parse --short=12 HEAD 2>/dev/null || echo unknown; }
git_dirty() {
    if [[ -n "$(git status --porcelain 2>/dev/null)" ]]; then echo true; else echo false; fi
}

aggregate_summary() { # reads "test result:" lines on stdin
    local input passed failed ignored targets
    input="$(cat)"
    passed="$(printf '%s\n' "$input" | grep -oE '[0-9]+ passed' | awk '{s += $1} END {print s + 0}' || true)"
    failed="$(printf '%s\n' "$input" | grep -oE '[0-9]+ failed' | awk '{s += $1} END {print s + 0}' || true)"
    ignored="$(printf '%s\n' "$input" | grep -oE '[0-9]+ ignored' | awk '{s += $1} END {print s + 0}' || true)"
    targets="$(printf '%s\n' "$input" | grep -c '^test result:' || true)"
    printf '%s passed; %s failed; %s ignored across %s test target(s)' \
        "${passed:-0}" "${failed:-0}" "${ignored:-0}" "${targets:-0}"
}

say "Wright SDE Frontier CI Gate"
say "  root:    $ROOT"
say "  mode:    $MODE"
say "  offline: ${CARGO_NET_OFFLINE}"
say "  caps:    CARGO_BUILD_JOBS=$CARGO_BUILD_JOBS cargo -j $CARGO_JOBS libtest --test-threads=$TEST_THREADS"
say "  head:    $(git_head) (dirty=$(git_dirty))"
say "  receipt: $LOG"

# -----------------------------------------------------------------------------
# Stage: version consistency
# -----------------------------------------------------------------------------
stage_version() {
    local start=$SECONDS
    banner "STAGE version: VERSION / Cargo.toml / crate Cargo.toml / CMakeLists.txt"
    local ok=1 vf="" ws="" cr="" cm="" detail=""
    if [[ -f VERSION ]]; then
        vf="$(tr -d '[:space:]' <VERSION)"
    fi
    ws="$(sed -n 's/^version = "\([^"]*\)"/\1/p' Cargo.toml | head -n1)"
    cr="$(sed -n 's/^version = "\([^"]*\)"/\1/p' crates/wright-kerneld/Cargo.toml | head -n1)"
    # A crate may inherit the workspace version (`version.workspace = true`).
    if [[ -z "$cr" ]] && grep -qE '^version\.workspace *= *true' crates/wright-kerneld/Cargo.toml; then
        cr="$ws"
    fi
    cm="$(sed -n 's/^project(wright_sde VERSION \([0-9][0-9.]*\).*/\1/p' CMakeLists.txt | head -n1)"
    say "  VERSION=$vf workspace=$ws crate=$cr cmake=$cm"
    if [[ -z "$vf" ]]; then
        ok=0
        detail="VERSION file missing or empty"
    else
        local v
        for v in "$ws" "$cr" "$cm"; do
            if [[ -z "$v" ]]; then
                ok=0
                detail="could not resolve all version sources: VERSION=$vf workspace=$ws crate=$cr cmake=$cm"
            elif [[ "$v" != "$vf" ]]; then
                ok=0
                detail="version mismatch: VERSION=$vf workspace=$ws crate=$cr cmake=$cm"
            fi
        done
    fi
    banner "STAGE version self-test: scripts/version_stage.py selftest"
    local selftest_ok=1
    if [[ ! -f "$ROOT/scripts/version_stage.py" ]]; then
        say "FAIL version self-test: scripts/version_stage.py missing"
        selftest_ok=0
    elif ! python3 "$ROOT/scripts/version_stage.py" selftest 2>&1 | tee -a "$LOG"; then
        say "FAIL version self-test"
        selftest_ok=0
    fi
    if ((selftest_ok == 0)); then
        ok=0
        if [[ -z "$detail" ]]; then
            detail="version stage self-test failed"
        fi
    fi
    if ((ok)); then
        say "PASS version $vf"
        add_stage version PASS 0 "$((SECONDS - start))" "VERSION=$vf matches Cargo.toml (workspace+crate) and CMakeLists.txt; stage self-test PASS"
    else
        say "FAIL version: $detail"
        add_stage version FAIL 1 "$((SECONDS - start))" "$detail"
    fi
}

# -----------------------------------------------------------------------------
# Rust system library preflight
# -----------------------------------------------------------------------------
# Mirrors the pkg-config minimums enforced by crates/wright-kerneld/build.rs.
# GitHub-hosted runners cannot satisfy several of these (e.g. OpenSSL 3.5);
# when unavailable the Rust stages SKIP with the exact reason instead of
# failing the gate. The self-hosted workflow verifies the same dependencies
# and fails hard before the gate ever runs, so a real workstation problem is
# never masked as a SKIP.
RUST_SYS_DEPS="liburing:2.0 tree-sitter:0.22 libblake3:1.5 libzstd:1.5 libgit2:1.7 openssl:3.5"

rust_deps_missing() {
    local missing="" entry pkg min
    for entry in $RUST_SYS_DEPS; do
        pkg="${entry%%:*}"
        min="${entry##*:}"
        if ! pkg-config --atleast-version="$min" "$pkg" 2>/dev/null; then
            missing+="${missing:+, }$pkg>=$min"
        fi
    done
    printf '%s' "$missing"
}

# -----------------------------------------------------------------------------
# Stage: safety regression suite (offline, stdlib-only Python)
# -----------------------------------------------------------------------------
stage_safety() {
    local start=$SECONDS
    banner "STAGE safety: python3 -m unittest discover -s tests/safety -v"
    if [[ ! -d "$ROOT/tests/safety" ]]; then
        say "SKIP safety (tests/safety not present)"
        add_stage safety SKIP null "$((SECONDS - start))" "tests/safety directory missing"
        return
    fi
    run_logged 300 python3 -m unittest discover -s tests/safety -v
    local rc=$RC
    if ((rc == 0)); then
        local ran
        ran="$(grep -E '^Ran [0-9]+ tests?' "$LOG" | tail -n1 || true)"
        say "PASS safety (${ran:-tests passed})"
        add_stage safety PASS 0 "$((SECONDS - start))" "${ran:-tests passed}"
    else
        say "FAIL safety (exit $rc)"
        add_stage safety FAIL "$rc" "$((SECONDS - start))" "safety unittest suite failed"
    fi
}

# -----------------------------------------------------------------------------
# Stage: Rust test suite (no automatic retry; retry only by explicit env opt-in)
# -----------------------------------------------------------------------------
stage_tests() {
    local start=$SECONDS summary=""
    local missing
    missing="$(rust_deps_missing)"
    if [[ -n "$missing" ]]; then
        say "SKIP rust-tests (missing system libraries: $missing)"
        add_stage rust-tests SKIP null "$((SECONDS - start))" "missing system libraries: $missing"
        return
    fi
    banner "STAGE rust-tests: cargo test --workspace -j $CARGO_JOBS -- --test-threads $TEST_THREADS"
    run_logged 3600 cargo test --workspace -j "$CARGO_JOBS" -- --test-threads "$TEST_THREADS"
    local rc=$RC
    if ((rc == 0)); then
        summary="$(grep -E '^test result:' "$LOG" | aggregate_summary)"
        say "PASS rust-tests ($summary)"
        add_stage rust-tests PASS 0 "$((SECONDS - start))" "$summary"
        return
    fi
    local first_summary
    first_summary="$(grep -E '^test result: FAILED' "$LOG" | tail -n1 || true)"
    if ((FLAKE_RETRY)); then
        local before
        before=$(wc -l <"$LOG")
        say ""
        say "FLAKE-RETRY: cargo test exited $rc; retrying once."
        say "The first-run failure above is preserved verbatim in this receipt."
        run_logged 3600 cargo test --workspace -j "$CARGO_JOBS" -- --test-threads "$TEST_THREADS"
        rc=$RC
        if ((rc == 0)); then
            summary="$(tail -n +"$((before + 1))" "$LOG" | grep -E '^test result:' | aggregate_summary)"
            say "PASS rust-tests after retry (flake: ${first_summary:-first run failed})"
            add_stage rust-tests PASS 0 "$((SECONDS - start))" \
                "FLAKED: first run failed [${first_summary:-see receipt}], retry passed [${summary}]"
            return
        fi
        say "FAIL rust-tests: retry also failed (exit $rc)"
        add_stage rust-tests FAIL "$rc" "$((SECONDS - start))" \
            "failed twice; first=[${first_summary:-?}] last=[$(grep -E '^test result: FAILED' "$LOG" | tail -n1 || true)]"
    else
        say "FAIL rust-tests (exit $rc, retry disabled)"
        add_stage rust-tests FAIL "$rc" "$((SECONDS - start))" "${first_summary:-cargo test failed}"
    fi
}

# -----------------------------------------------------------------------------
# Stage: clippy (warnings policy as the repo defines it)
# -----------------------------------------------------------------------------
stage_clippy() {
    local start=$SECONDS
    if [[ "$MODE" == "fast" ]]; then
        say "SKIP clippy (mode=fast)"
        add_stage clippy SKIP null "$((SECONDS - start))" "mode=fast"
        return
    fi
    local missing
    missing="$(rust_deps_missing)"
    if [[ -n "$missing" ]]; then
        say "SKIP clippy (missing system libraries: $missing)"
        add_stage clippy SKIP null "$((SECONDS - start))" "missing system libraries: $missing"
        return
    fi
    banner "STAGE clippy: cargo clippy --workspace --all-targets -j $CARGO_JOBS"
    if ! cargo clippy --version >/dev/null 2>&1; then
        say "SKIP clippy (cargo-clippy not installed)"
        add_stage clippy SKIP null "$((SECONDS - start))" "cargo-clippy not installed"
        return
    fi
    local strict=0 policy="advisory"
    if [[ -n "${WRIGHT_CLIPPY_DENY_WARNINGS:-}" ]]; then
        strict="$WRIGHT_CLIPPY_DENY_WARNINGS"
    elif [[ -f clippy.toml || -f .clippy.toml ]] ||
        grep -q '^\[lints' Cargo.toml crates/*/Cargo.toml 2>/dev/null ||
        grep -Rqs '#!\[deny' crates/*/src/lib.rs crates/*/src/main.rs 2>/dev/null; then
        strict=1
    fi
    local -a cmd=(cargo clippy --workspace --all-targets -j "$CARGO_JOBS")
    if ((strict)); then
        policy="deny"
        cmd+=(-- -D warnings)
    fi
    say "  warnings policy: $policy (repo lint config $( ((strict)) && echo present || echo absent ))"
    run_logged 1800 "${cmd[@]}"
    local rc=$RC
    if ((rc == 0)); then
        if [[ "$policy" == "advisory" ]]; then
            say "PASS clippy (advisory: warnings do not fail; see receipt)"
            add_stage clippy PASS 0 "$((SECONDS - start))" "advisory policy (no repo clippy config); warnings recorded in receipt"
        else
            say "PASS clippy (-D warnings)"
            add_stage clippy PASS 0 "$((SECONDS - start))" "deny policy (-D warnings)"
        fi
    else
        say "FAIL clippy (exit $rc)"
        add_stage clippy FAIL "$rc" "$((SECONDS - start))" "cargo clippy failed (policy=$policy)"
    fi
}

# -----------------------------------------------------------------------------
# Stage: Qt UI smoke harness (F1-F23 + H3 + H5)
# -----------------------------------------------------------------------------
find_ui_bin() {
    if [[ -n "${WRIGHT_UI_BIN:-}" && -x "$WRIGHT_UI_BIN" ]]; then
        printf '%s' "$WRIGHT_UI_BIN"
        return 0
    fi
    local c
    for c in "$ROOT/build/wright-ui" "/mnt/kira1/build/wright-sde/cmake/wright-ui" "$ROOT/target/release/wright-ui"; do
        if [[ -x "$c" ]]; then
            printf '%s' "$c"
            return 0
        fi
    done
    command -v wright-ui 2>/dev/null || true
}

ui_kernel_discoverable() { # ui_bin
    local dir
    dir="$(dirname "$1")"
    [[ -x "$dir/wright-kerneld" ]] && return 0
    [[ -x "$dir/../cargo/release/wright-kerneld" ]] && return 0
    [[ -x "$dir/../cargo/debug/wright-kerneld" ]] && return 0
    command -v wright-kerneld >/dev/null 2>&1
}

stage_smoke() {
    local start=$SECONDS
    if [[ "$MODE" == "fast" ]]; then
        say "SKIP smoke-ui (mode=fast)"
        add_stage smoke-ui SKIP null "$((SECONDS - start))" "mode=fast"
        return
    fi
    banner "STAGE smoke-ui: wright-ui --smoke-test (F1-F23 + H3 + H5)"
    local ui
    ui="$(find_ui_bin)"
    if [[ -z "$ui" ]]; then
        say "SKIP smoke-ui (wright-ui binary not built)"
        add_stage smoke-ui SKIP null "$((SECONDS - start))" "wright-ui binary not built"
        return
    fi
    if [[ ! -d "$ROOT/crates" || ! -d "$ROOT/ui" || ! -d "$ROOT/include" ]]; then
        say "SKIP smoke-ui (F11 needs a full checkout with crates/ ui/ include/; root is $ROOT)"
        add_stage smoke-ui SKIP null "$((SECONDS - start))" \
            "F11 requires crates/ ui/ include/ under $ROOT"
        return
    fi
    if ! ui_kernel_discoverable "$ui"; then
        say "SKIP smoke-ui (wright-kerneld not discoverable next to $ui)"
        add_stage smoke-ui SKIP null "$((SECONDS - start))" "wright-kerneld not discoverable by the UI"
        return
    fi
    say "  binary: $ui"
    export WRIGHT_REPO_ROOT="$ROOT"
    export QT_QPA_PLATFORM="${QT_QPA_PLATFORM:-offscreen}"
    run_logged 1800 "$ui" --smoke-test
    local rc=$RC
    if ((rc == 0)); then
        say "PASS smoke-ui"
        add_stage smoke-ui PASS 0 "$((SECONDS - start))" "F1-F23 + H3 + H5 passed"
    else
        say "FAIL smoke-ui (exit $rc)"
        add_stage smoke-ui FAIL "$rc" "$((SECONDS - start))" "wright-ui --smoke-test failed"
    fi
}

# -----------------------------------------------------------------------------
# Stage: dogfood - wright-kerneld --ci-run
# -----------------------------------------------------------------------------
find_kerneld_bin() {
    if [[ -n "${WRIGHT_KERNELD_BIN:-}" && -x "$WRIGHT_KERNELD_BIN" ]]; then
        printf '%s' "$WRIGHT_KERNELD_BIN"
        return 0
    fi
    local td="${CARGO_TARGET_DIR:-}"
    if [[ -z "$td" && -f .cargo/config.toml ]]; then
        td="$(sed -n 's/^target-dir *= *"\([^"]*\)"/\1/p' .cargo/config.toml | head -n1)"
    fi
    local -a cands=()
    if [[ -n "$td" ]]; then
        cands+=("$td/debug/wright-kerneld" "$td/release/wright-kerneld")
    fi
    cands+=(
        "/mnt/kira1/build/wright-sde/cargo/debug/wright-kerneld"
        "/mnt/kira1/build/wright-sde/cargo/release/wright-kerneld"
    )
    local c
    for c in "${cands[@]}"; do
        if [[ -x "$c" ]]; then
            printf '%s' "$c"
            return 0
        fi
    done
    command -v wright-kerneld 2>/dev/null || true
}

stage_dogfood() {
    local start=$SECONDS
    if [[ "$MODE" == "fast" ]]; then
        say "SKIP dogfood (mode=fast)"
        add_stage dogfood SKIP null "$((SECONDS - start))" "mode=fast"
        return
    fi
    local missing
    missing="$(rust_deps_missing)"
    if [[ -n "$missing" ]]; then
        say "SKIP dogfood (missing system libraries: $missing)"
        add_stage dogfood SKIP null "$((SECONDS - start))" "missing system libraries: $missing"
        return
    fi
    banner "STAGE dogfood: wright-kerneld --ci-run (writes .wright/ runtime state, no deploy)"
    local kernel
    kernel="$(find_kerneld_bin)"
    if [[ -z "$kernel" ]]; then
        say "SKIP dogfood (wright-kerneld binary not built)"
        add_stage dogfood SKIP null "$((SECONDS - start))" "wright-kerneld binary not built"
        return
    fi
    local spec="$ROOT/.wright/ci.json"
    if [[ -f "$spec" ]]; then
        local cmd
        while IFS= read -r cmd; do
            [[ -z "$cmd" ]] && continue
            if [[ "$cmd" == */* && ! -x "$cmd" ]]; then
                say "SKIP dogfood (ci.json command not available here: $cmd)"
                add_stage dogfood SKIP null "$((SECONDS - start))" \
                    "ci.json command not available: $cmd"
                return
            fi
        done < <(sed -n 's/.*"command"[[:space:]]*:[[:space:]]*"\([^"]*\)".*/\1/p' "$spec")
    fi
    say "  binary: $kernel"
    run_logged 900 "$kernel" --ci-run "$ROOT"
    local rc=$RC
    if ((rc == 0)); then
        say "PASS dogfood"
        add_stage dogfood PASS 0 "$((SECONDS - start))" "wright-kerneld --ci-run passed"
    else
        say "FAIL dogfood (exit $rc)"
        add_stage dogfood FAIL "$rc" "$((SECONDS - start))" "wright-kerneld --ci-run failed"
    fi
}

# -----------------------------------------------------------------------------
# Run
# -----------------------------------------------------------------------------
stage_version
stage_safety
stage_tests
stage_clippy
stage_smoke
stage_dogfood

RESULT="PASS"
for s in "${S_JSON[@]}"; do
    if [[ "$s" == *'"status":"FAIL"'* ]]; then
        RESULT="FAIL"
    fi
done

FINISHED="$(date -u +%Y-%m-%dT%H:%M:%SZ)"
{
    printf '{\n'
    printf '  "schema": "wright-sde-ci-receipt/v1",\n'
    printf '  "product": "wright-sde",\n'
    printf '  "version": "%s",\n' "$(tr -d '[:space:]' <VERSION 2>/dev/null || echo unknown)"
    printf '  "mode": "%s",\n' "$MODE"
    printf '  "finished_utc": "%s",\n' "$FINISHED"
    printf '  "host": "%s",\n' "$(uname -srm | sed 's/"/\\"/g')"
    printf '  "git_head": "%s",\n' "$(git_head)"
    printf '  "git_dirty": %s,\n' "$(git_dirty)"
    printf '  "result": "%s",\n' "$RESULT"
    printf '  "receipt_log": "%s",\n' "$(json_escape "$LOG")"
    printf '  "stages": [\n'
    local_first=1
    for s in "${S_JSON[@]}"; do
        if ((!local_first)); then
            printf ',\n'
        fi
        local_first=0
        printf '    %s' "$s"
    done
    printf '\n  ]\n}\n'
} >"$SUMMARY"

say ""
say "RESULT: $RESULT"
say "  receipt: $LOG"
say "  summary: $SUMMARY"
for s in "${S_JSON[@]}"; do
    say "  $s"
done

[[ "$RESULT" == "PASS" ]]
