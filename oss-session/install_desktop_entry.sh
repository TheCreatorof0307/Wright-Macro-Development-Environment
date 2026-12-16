#!/usr/bin/env bash
# Render and install the Wright OSS v5.0 (Frontier) XDG desktop entries.
#
# Default mode is --dry-run: both templates are rendered and printed together
# with their destination paths, and nothing is written anywhere. Pass --apply
# to install the rendered entries atomically into --target-dir.
set -euo pipefail

# Bash >= 5.2 rewrites "&" in ${var//pattern/replacement} to the matched text.
# Paths may legitimately contain "&", so keep every replacement literal.
if shopt -q patsub_replacement 2>/dev/null; then
    shopt -u patsub_replacement
fi

readonly SCRIPT_NAME="${0##*/}"
SCRIPT_DIR=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd -P)
readonly SCRIPT_DIR

readonly DEFAULT_TARGET_DIR="$HOME/.local/share/applications"
readonly DEFAULT_WORKSPACE="$(cd -- "$SCRIPT_DIR/.." && pwd -P)"

readonly TEMPLATE_LIVE="$SCRIPT_DIR/wright-oss-v5.desktop.in"
readonly TEMPLATE_NESTED="$SCRIPT_DIR/wright-oss-v5-nested.desktop.in"
readonly NESTED_LAUNCHER="$SCRIPT_DIR/launch_nested_oss_session.sh"

# Binary defaults match the verified PolyARCH build tree. The WRIGHT_UI and
# WRIGHT_KERNELD overrides mirror the environment variables documented by
# launch_nested_oss_session.sh.
UI_BIN="${WRIGHT_UI:-/mnt/kira1/build/wright-sde/cmake/wright-ui}"
KERNEL_BIN="${WRIGHT_KERNELD:-/mnt/kira1/build/cargo/release/wright-kerneld}"

APPLY=0
TARGET_DIR=$DEFAULT_TARGET_DIR
WORKSPACE=$DEFAULT_WORKSPACE
declare -a TMP_FILES=()

usage() {
    cat <<EOF
Usage: $SCRIPT_NAME [--dry-run | --apply] [--target-dir <dir>] [--workspace <dir>]

Render the Wright OSS v5.0 (Frontier) desktop entry templates and, only with
--apply, install them atomically into the target directory.

Modes:
  --dry-run            (default) Render and print both entries plus their
                       destination paths. Nothing is written.
  --apply              Install both entries (mode 0644).

Options:
  --target-dir <dir>   Destination directory (default: ~/.local/share/applications).
  --workspace <dir>    Workspace root passed to wright-ui and to the nested
                       session launcher (default: $DEFAULT_WORKSPACE).
  -h, --help           Show this help and exit.

Environment:
  WRIGHT_UI            Override the wright-ui binary path.
  WRIGHT_KERNELD       Override the wright-kerneld binary path.

Entries installed: wright-oss-v5.desktop, wright-oss-v5-nested.desktop
EOF
}

die() {
    printf '%s: error: %s\n' "$SCRIPT_NAME" "$*" >&2
    exit 1
}

cleanup() {
    local f
    for f in "${TMP_FILES[@]}"; do
        rm -f -- "$f" || true
    done
    return 0
}
trap cleanup EXIT

while (($#)); do
    case $1 in
        --dry-run)
            APPLY=0
            shift
            ;;
        --apply)
            APPLY=1
            shift
            ;;
        --target-dir)
            (($# >= 2)) || die "--target-dir requires a directory"
            TARGET_DIR=$2
            shift 2
            ;;
        --workspace)
            (($# >= 2)) || die "--workspace requires a directory"
            WORKSPACE=$2
            shift 2
            ;;
        -h | --help)
            usage
            exit 0
            ;;
        *)
            usage >&2
            die "unknown argument: $1"
            ;;
    esac
done

# --- Preconditions ---------------------------------------------------------

[[ -f $TEMPLATE_LIVE ]] || die "template not found: $TEMPLATE_LIVE"
[[ -f $TEMPLATE_NESTED ]] || die "template not found: $TEMPLATE_NESTED"
[[ -x $NESTED_LAUNCHER ]] \
    || die "nested session launcher missing or not executable: $NESTED_LAUNCHER"
[[ -x $UI_BIN ]] \
    || die "wright-ui binary missing or not executable: $UI_BIN (set WRIGHT_UI)"
[[ -x $KERNEL_BIN ]] \
    || die "wright-kerneld binary missing or not executable: $KERNEL_BIN (set WRIGHT_KERNELD)"
[[ -d $WORKSPACE ]] || die "workspace directory not found: $WORKSPACE"
WORKSPACE=$(cd -- "$WORKSPACE" && pwd -P)

ICON=applications-development
if [[ -f "$HOME/.local/share/icons/hicolor/512x512/apps/wright-sde.png" ]]; then
    ICON=wright-sde
fi

# Quote one Exec argument per the XDG Desktop Entry Specification: every
# argument is double-quoted, "%" is doubled so it is never read as a field
# code, and backslash, double quote, backtick and dollar sign are escaped
# because they are special inside double quotes.
desktop_exec_quote() {
    local arg=$1
    arg=${arg//%/%%}
    arg=${arg//\\/\\\\}
    arg=${arg//\"/\\\"}
    arg=${arg//\`/\\\`}
    arg=${arg//\$/\\\$}
    printf '"%s"' "$arg"
}

# Render one template. Exec-facing placeholders are Exec-quoted; *_RAW
# placeholders stay unquoted for keys that take a bare path (TryExec, Path).
render_template() {
    local template=$1 content
    local exec_kernel exec_ui exec_nested exec_workspace

    exec_kernel=$(desktop_exec_quote "$KERNEL_BIN")
    exec_ui=$(desktop_exec_quote "$UI_BIN")
    exec_nested=$(desktop_exec_quote "$NESTED_LAUNCHER")
    exec_workspace=$(desktop_exec_quote "$WORKSPACE")

    content=$(grep -v '^#|' "$template" || true)
    content=${content//@KERNEL_BIN@/$exec_kernel}
    content=${content//@UI_BIN@/$exec_ui}
    content=${content//@NESTED_LAUNCHER@/$exec_nested}
    content=${content//@WORKSPACE@/$exec_workspace}
    content=${content//@UI_BIN_RAW@/$UI_BIN}
    content=${content//@NESTED_LAUNCHER_RAW@/$NESTED_LAUNCHER}
    content=${content//@WORKSPACE_RAW@/$WORKSPACE}
    content=${content//@ICON@/$ICON}

    if grep -Eq '@[A-Z][A-Z0-9_]*@' <<<"$content"; then
        die "unrendered placeholder(s) in ${template##*/}: $(grep -Eo '@[A-Z][A-Z0-9_]*@' <<<"$content" | sort -u | tr '\n' ' ')"
    fi
    printf '%s' "$content"
}

# Minimal built-in XDG key check, used only when desktop-file-validate is not
# installed: [Desktop Entry] must define Type, Name and Exec, and every action
# listed in Actions must have a [Desktop Action <name>] group.
structural_check() {
    local file=$1 key action rc=0
    grep -qx '\[Desktop Entry\]' "$file" \
        || { printf 'structural: missing [Desktop Entry] group\n' >&2; rc=1; }
    for key in Type Name Exec; do
        grep -q "^${key}=." "$file" \
            || { printf 'structural: missing %s key\n' "$key" >&2; rc=1; }
    done
    while IFS= read -r action; do
        grep -qx "\[Desktop Action ${action}\]" "$file" \
            || { printf 'structural: missing [Desktop Action %s]\n' "$action" >&2; rc=1; }
    done < <(sed -n 's/^Actions=//p' "$file" | tr ';' '\n' | grep -v '^$' || true)
    return "$rc"
}

validate_entry() {
    local file=$1
    if command -v desktop-file-validate >/dev/null 2>&1; then
        desktop-file-validate "$file" \
            || die "desktop-file-validate rejected $file"
        printf '%s: desktop-file-validate: OK (%s)\n' "$SCRIPT_NAME" "$file"
    else
        printf '%s: desktop-file-validate not installed, using built-in structural check\n' \
            "$SCRIPT_NAME"
        structural_check "$file" || die "built-in structural check rejected $file"
        printf '%s: built-in structural check: OK (%s)\n' "$SCRIPT_NAME" "$file"
    fi
}

file_sha256() {
    local sum
    sum=$(sha256sum -- "$1")
    printf '%s' "${sum%% *}"
}

# --- Dry run (default) -----------------------------------------------------

print_entry() {
    local template=$1 entry_name=$2 content sha
    content=$(render_template "$template")
    sha=$(printf '%s\n' "$content" | sha256sum)
    sha=${sha%% *}
    printf '%s: rendered %s (sha256 %s)\n' "$SCRIPT_NAME" "$entry_name" "$sha"
    printf '%s\n' "$content"
    printf '%s: would install to %s\n\n' "$SCRIPT_NAME" "$TARGET_DIR/$entry_name"
}

if ((!APPLY)); then
    printf '%s: dry run (default mode), nothing is written\n' "$SCRIPT_NAME"
    printf '  workspace: %s\n' "$WORKSPACE"
    printf '  target:    %s\n\n' "$TARGET_DIR"
    print_entry "$TEMPLATE_LIVE" wright-oss-v5.desktop
    print_entry "$TEMPLATE_NESTED" wright-oss-v5-nested.desktop
    printf '%s: pass --apply to install both entries\n' "$SCRIPT_NAME"
    exit 0
fi

# --- Apply -----------------------------------------------------------------

mkdir -p -- "$TARGET_DIR"
TARGET_DIR=$(cd -- "$TARGET_DIR" && pwd -P)

install_entry() {
    local template=$1 entry_name=$2 content tmp dest
    content=$(render_template "$template")
    # Hidden .tmp render in the destination directory; it keeps the .desktop
    # extension because desktop-file-validate rejects any other suffix.
    tmp="$TARGET_DIR/.tmp.$entry_name"
    dest="$TARGET_DIR/$entry_name"

    TMP_FILES+=("$tmp")
    printf '%s\n' "$content" >"$tmp"
    chmod 0644 "$tmp"
    validate_entry "$tmp"
    mv -f -- "$tmp" "$dest"

    printf '%s: installed %s\n' "$SCRIPT_NAME" "$dest"
    printf '  sha256: %s\n' "$(file_sha256 "$dest")"
    printf '  mode:   %s\n' "$(stat -c '%a' "$dest")"
}

install_entry "$TEMPLATE_LIVE" wright-oss-v5.desktop
install_entry "$TEMPLATE_NESTED" wright-oss-v5-nested.desktop
