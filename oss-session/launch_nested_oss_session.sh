#!/usr/bin/env bash
# Launch an isolated, cgroup-v2-governed Wright OSS Sovereign Desktop Session
# inside a nested kwin_wayland compositor.
#
# The session owns a private runtime directory and a dedicated wright-kerneld
# Unix domain socket. wright-kerneld runs inside a systemd user scope
# (CPUQuota=80%, MemoryHigh=4G, TasksMax=256) and wright-ui fills the nested
# kwin_wayland session, which exits when the UI closes (--exit-with-session).
set -euo pipefail

readonly SCRIPT_NAME="${0##*/}"
readonly DEFAULT_WIDTH=1440
readonly DEFAULT_HEIGHT=900
readonly SOCKET_NAME="wright-oss-session.sock"

WIDTH=$DEFAULT_WIDTH
HEIGHT=$DEFAULT_HEIGHT
HEADLESS=0
DRY_RUN=0
WORKSPACE="${WRIGHT_OSS_WORKSPACE:-$HOME}"

usage() {
    cat <<EOF
Usage: $SCRIPT_NAME [options]

Launch the Wright OSS Sovereign Desktop Session in an isolated nested
kwin_wayland session with a private wright-kerneld socket governed by a
systemd user scope (CPUQuota=80%, MemoryHigh=4G, TasksMax=256).

Options:
  --width <px>       Nested output width (default: $DEFAULT_WIDTH)
  --height <px>      Nested output height (default: $DEFAULT_HEIGHT)
  --workspace <dir>  Workspace root for wright-ui (default: \$WRIGHT_OSS_WORKSPACE or \$HOME)
  --headless         Render offscreen (kwin_wayland --virtual) for CI verification
  --dry-run          Print the exact commands without executing anything
  -h, --help         Show this help and exit

Environment:
  WRIGHT_KERNELD       Override the wright-kerneld binary path
  WRIGHT_UI            Override the wright-ui binary path
  WRIGHT_OSS_WORKSPACE Default workspace root
  WRIGHT_OSS_SKIP_CGROUP
                       Set to 1 only where no systemd user manager exists
                       (for example a plain rootless container); the kernel
                       daemon then runs inside the container's own cgroup.
EOF
}

die() {
    printf '%s: error: %s\n' "$SCRIPT_NAME" "$*" >&2
    exit 1
}

while (($#)); do
    case "$1" in
        --width)
            (($# >= 2)) || die "--width requires a value"
            WIDTH=$2
            shift 2
            ;;
        --height)
            (($# >= 2)) || die "--height requires a value"
            HEIGHT=$2
            shift 2
            ;;
        --workspace)
            (($# >= 2)) || die "--workspace requires a directory"
            WORKSPACE=$2
            shift 2
            ;;
        --headless)
            HEADLESS=1
            shift
            ;;
        --dry-run)
            DRY_RUN=1
            shift
            ;;
        -h|--help)
            usage
            exit 0
            ;;
        *)
            usage >&2
            die "unknown argument: $1"
            ;;
    esac
done

[[ $WIDTH =~ ^[1-9][0-9]*$ ]] || die "--width must be a positive integer, got: $WIDTH"
[[ $HEIGHT =~ ^[1-9][0-9]*$ ]] || die "--height must be a positive integer, got: $HEIGHT"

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

KERNELD_BIN=$(resolve_bin "${WRIGHT_KERNELD:-}" \
    /opt/wright-oss/wright-kerneld \
    /mnt/kira1/build/cargo/release/wright-kerneld) \
    || die "wright-kerneld not found (set WRIGHT_KERNELD or install it to /opt/wright-oss)"
UI_BIN=$(resolve_bin "${WRIGHT_UI:-}" \
    /opt/wright-oss/wright-ui \
    /mnt/kira1/build/wright-sde/cmake/wright-ui) \
    || die "wright-ui not found (set WRIGHT_UI or install it to /opt/wright-oss)"

# Per-session isolation: everything lives in one private directory owned by
# this launch, and the kernel socket name is unique to the session pid.
RUNTIME_DIR="${XDG_RUNTIME_DIR:-/tmp}/wright-oss-session-$$"
SOCK="$RUNTIME_DIR/$SOCKET_NAME"
KERNELD_DB="$RUNTIME_DIR/wright-kerneld.db"
KERNELD_LOG="$RUNTIME_DIR/wright-kerneld.log"
KERNELD_PID_FILE="$RUNTIME_DIR/wright-kerneld.pid"
SESSION_APP="$RUNTIME_DIR/session-app.sh"
KWIN_SOCKET="wright-oss-wayland-$$"

SCOPE_CMD=(systemd-run --user --scope -p CPUQuota=80% -p MemoryHigh=4G -p TasksMax=256 --)
KERNELD_CMD=("$KERNELD_BIN" --socket "$SOCK" --db "$KERNELD_DB")

KWIN_MODE=()
if ((HEADLESS)); then
    KWIN_MODE=(--virtual)
fi
KWIN_CMD=(kwin_wayland --socket "$KWIN_SOCKET" "${KWIN_MODE[@]}" \
    --width "$WIDTH" --height "$HEIGHT" --exit-with-session "$SESSION_APP")

print_cmd() {
    local arg
    printf '[dry-run]'
    for arg in "$@"; do
        printf ' %q' "$arg"
    done
    printf '\n'
}

if ((DRY_RUN)); then
    printf '[dry-run] Wright OSS Sovereign Desktop Session plan (nothing is executed)\n'
    printf '[dry-run] runtime dir (0700): %s\n' "$RUNTIME_DIR"
    printf '[dry-run] kernel socket: %s\n' "$SOCK"
    printf '[dry-run] kernel database: %s\n' "$KERNELD_DB"
    printf '[dry-run] workspace root: %s\n' "$WORKSPACE"
    if ((HEADLESS)); then
        printf '[dry-run] compositor: kwin_wayland --virtual (headless, %sx%s)\n' "$WIDTH" "$HEIGHT"
    else
        printf '[dry-run] compositor: kwin_wayland windowed %sx%s on %s\n' \
            "$WIDTH" "$HEIGHT" "${WAYLAND_DISPLAY:-${DISPLAY:-<no display>}}"
    fi
    print_cmd mkdir -p "$RUNTIME_DIR"
    print_cmd chmod 700 "$RUNTIME_DIR"
    printf '[dry-run] write %s:\n' "$SESSION_APP"
    printf '[dry-run]   #!/usr/bin/env bash\n'
    printf '[dry-run]   exec env QT_QPA_PLATFORM=wayland XDG_SESSION_TYPE=wayland XDG_CURRENT_DESKTOP=WrightOSS'
    printf ' %q --socket %q --workspace %q\n' "$UI_BIN" "$SOCK" "$WORKSPACE"
    if [[ ${WRIGHT_OSS_SKIP_CGROUP:-0} == 1 ]]; then
        printf '[dry-run] (cgroup scope skipped: WRIGHT_OSS_SKIP_CGROUP=1)\n'
        print_cmd "${KERNELD_CMD[@]}"
    else
        print_cmd "${SCOPE_CMD[@]}" "${KERNELD_CMD[@]}"
    fi
    printf '[dry-run] (wright-kerneld runs in the background; its pid is tracked in %s)\n' \
        "$KERNELD_PID_FILE"
    print_cmd "${KWIN_CMD[@]}"
    exit 0
fi

[[ -d $WORKSPACE ]] || die "workspace directory not found: $WORKSPACE"
command -v kwin_wayland >/dev/null 2>&1 || die "kwin_wayland not found in PATH"
if ((!HEADLESS)); then
    [[ -n ${WAYLAND_DISPLAY:-} || -n ${DISPLAY:-} ]] \
        || die "no Wayland or X11 display available; use --headless for offscreen operation"
fi

mkdir -p "$RUNTIME_DIR"
chmod 700 "$RUNTIME_DIR"
: >"$KERNELD_LOG"

# kwin_wayland --exit-with-session does not forward argv to the session
# application (verified on kwin 6.8.3: a bare path is executed without extra
# arguments), so the UI command line is generated as a small executable script
# with printf %q quoting to stay safe for workspace paths containing spaces.
{
    printf '#!/usr/bin/env bash\n'
    printf 'set -euo pipefail\n'
    printf 'exec env QT_QPA_PLATFORM=wayland XDG_SESSION_TYPE=wayland XDG_CURRENT_DESKTOP=WrightOSS'
    printf ' %q --socket %q --workspace %q\n' "$UI_BIN" "$SOCK" "$WORKSPACE"
} >"$SESSION_APP"
chmod 700 "$SESSION_APP"

KERNELD_SCOPE_PID=""

session_kerneld_pid() {
    if [[ -n $KERNELD_SCOPE_PID ]] && kill -0 "$KERNELD_SCOPE_PID" 2>/dev/null; then
        printf '%s\n' "$KERNELD_SCOPE_PID"
        return 0
    fi
    return 1
}

cleanup() {
    local rc=$? pid attempt=0
    trap - EXIT INT TERM
    if pid=$(session_kerneld_pid); then
        kill -TERM "$pid" 2>/dev/null || true
        while ((attempt < 10)); do
            if ! kill -0 "$pid" 2>/dev/null; then
                break
            fi
            sleep 0.2
            attempt=$((attempt + 1))
        done
        kill -KILL "$pid" 2>/dev/null || true
    fi
    rm -f "$SOCK" "$SOCK.token" "$SOCK.audit.jsonl" "$KERNELD_PID_FILE" "$SESSION_APP"
    if ((rc != 0)) && [[ -s $KERNELD_LOG ]]; then
        printf '%s: session exited with status %d; kernel log preserved: %s\n' \
            "$SCRIPT_NAME" "$rc" "$KERNELD_LOG" >&2
    else
        rm -f "$KERNELD_DB" "$KERNELD_DB-wal" "$KERNELD_DB-shm" \
            "$RUNTIME_DIR/principals.db" "$RUNTIME_DIR/principals.db-wal" \
            "$RUNTIME_DIR/principals.db-shm" "$KERNELD_LOG"
        if ! rmdir "$RUNTIME_DIR" 2>/dev/null; then
            printf '%s: runtime directory preserved (unexpected files): %s\n' \
                "$SCRIPT_NAME" "$RUNTIME_DIR" >&2
        fi
    fi
    exit "$rc"
}

trap cleanup EXIT INT TERM

if [[ ${WRIGHT_OSS_SKIP_CGROUP:-0} == 1 ]]; then
    printf '%s: warning: cgroup scope disabled via WRIGHT_OSS_SKIP_CGROUP=1\n' "$SCRIPT_NAME" >&2
    "${KERNELD_CMD[@]}" >>"$KERNELD_LOG" 2>&1 &
    KERNELD_SCOPE_PID=$!
else
    # systemd-run --scope execs the payload (verified live on PolyARCH with
    # systemd 262), so $! is the wright-kerneld pid itself.
    "${SCOPE_CMD[@]}" "${KERNELD_CMD[@]}" >>"$KERNELD_LOG" 2>&1 &
    KERNELD_SCOPE_PID=$!
fi
printf '%s\n' "$KERNELD_SCOPE_PID" >"$KERNELD_PID_FILE"

for _ in {1..300}; do
    if [[ -S $SOCK ]]; then
        break
    fi
    kill -0 "$KERNELD_SCOPE_PID" 2>/dev/null \
        || die "wright-kerneld exited before creating its socket (see $KERNELD_LOG)"
    sleep 0.1
done
[[ -S $SOCK ]] || die "timed out waiting for wright-kerneld socket: $SOCK"

printf '%s: Wright OSS session ready (kernel socket: %s)\n' "$SCRIPT_NAME" "$SOCK"
printf '%s: launching %s\n' "$SCRIPT_NAME" "${KWIN_CMD[*]}"

"${KWIN_CMD[@]}"
