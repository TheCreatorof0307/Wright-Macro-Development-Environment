#!/usr/bin/env bash
# Stage the Wright OSS release artifacts into a private build context and
# either verify the staging safely (--dry-run, the default) or build the
# rootless Podman image (--build).
#
# Staged into the temporary context (never the repository itself):
#   staging/wright-kerneld            /mnt/kira1/build/cargo/release/wright-kerneld
#   staging/wright-ui                /mnt/kira1/build/wright-sde/cmake/wright-ui
#   staging/wright-oss.elf           /home/kira0/wright-oss/build/wright-oss.elf
#   launch_nested_oss_session.sh     oss-session/launch_nested_oss_session.sh
# plus a SHA-256 manifest. The context is audited to contain exactly those
# entries, so no host /etc or /boot content can ever reach the image.
#
# Options:
#   --dry-run       Verify the staging, the Containerfile wiring and podman
#                   rootless readiness; print the build command (default)
#   --build         Build wright-oss:v5.0-frontier with podman
#   --keep-context  Keep the temporary build context for inspection
#   -h, --help      Show this help
set -euo pipefail

readonly SCRIPT_NAME="${0##*/}"
SCRIPT_DIR=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)
readonly SCRIPT_DIR
readonly CONTAINERFILE="$SCRIPT_DIR/Containerfile"
readonly LAUNCHER="$SCRIPT_DIR/launch_nested_oss_session.sh"
readonly IMAGE_TAG="wright-oss:v5.0-frontier"
readonly KERNELD_SRC="/mnt/kira1/build/cargo/release/wright-kerneld"
readonly UI_SRC="/mnt/kira1/build/wright-sde/cmake/wright-ui"
readonly ELF_SRC="/home/kira0/wright-oss/build/wright-oss.elf"

declare -a SRC_PATHS=("$KERNELD_SRC" "$UI_SRC" "$ELF_SRC" "$LAUNCHER")
declare -a DEST_RELS=(
    "staging/wright-kerneld"
    "staging/wright-ui"
    "staging/wright-oss.elf"
    "launch_nested_oss_session.sh"
)
declare -a DEST_MODES=(0755 0755 0644 0755)

MODE=dry-run
KEEP_CONTEXT=0
CTX=""

usage() {
    cat <<EOF
Usage: $SCRIPT_NAME [--dry-run | --build] [--keep-context]

Stage the Wright OSS release artifacts into a temporary Podman build context
(SHA-256 manifest, zero host /etc or /boot content) and
  --dry-run        verify the staging, Containerfile wiring and podman rootless
                   readiness, then print the build command (default)
  --build          build the image: podman build -t $IMAGE_TAG -f Containerfile <ctx>
  --keep-context   keep the temporary build context after the run
EOF
}

pass() {
    printf 'PASS  %s\n' "$*"
}

fail() {
    printf 'FAIL  %s\n' "$*" >&2
    exit 1
}

cleanup() {
    local rc=$?
    trap - EXIT INT TERM
    if [[ -n $CTX && -d $CTX ]]; then
        if ((KEEP_CONTEXT)) || ((rc != 0)); then
            printf '%s: build context preserved: %s\n' "$SCRIPT_NAME" "$CTX" >&2
        else
            rm -f "$CTX/staging/wright-kerneld" "$CTX/staging/wright-ui" \
                "$CTX/staging/wright-oss.elf" "$CTX/launch_nested_oss_session.sh" \
                "$CTX/SHA256SUMS"
            rmdir "$CTX/staging" 2>/dev/null || true
            if ! rmdir "$CTX" 2>/dev/null; then
                printf '%s: build context preserved (unexpected files): %s\n' \
                    "$SCRIPT_NAME" "$CTX" >&2
            fi
        fi
    fi
    exit "$rc"
}
trap cleanup EXIT INT TERM

check_elf() {
    local file=$1 magic
    magic=$(head -c 4 "$file")
    [[ $magic == $'\x7fELF' ]] || fail "not an ELF binary: $file"
}

while (($#)); do
    case "$1" in
        --dry-run)
            MODE=dry-run
            shift
            ;;
        --build)
            MODE=build
            shift
            ;;
        --keep-context)
            KEEP_CONTEXT=1
            shift
            ;;
        -h|--help)
            usage
            exit 0
            ;;
        *)
            usage >&2
            fail "unknown argument: $1"
            ;;
    esac
done

[[ -f $CONTAINERFILE ]] || fail "Containerfile not found: $CONTAINERFILE"
[[ -x $LAUNCHER ]] || fail "launcher not executable: $LAUNCHER"

printf 'Wright OSS Podman build context (%s mode)\n' "$MODE"

CTX=$(mktemp -d "${TMPDIR:-/tmp}/wright-oss-podman-ctx.XXXXXX")
printf '  context: %s\n\n' "$CTX"

# Stage the four artifacts with deterministic modes.
mkdir -p "$CTX/staging"
for i in "${!SRC_PATHS[@]}"; do
    src=${SRC_PATHS[$i]}
    rel=${DEST_RELS[$i]}
    mode=${DEST_MODES[$i]}
    [[ -f $src ]] || fail "missing release artifact: $src"
    [[ -s $src ]] || fail "empty release artifact: $src"
    install -m "$mode" "$src" "$CTX/$rel"
done
check_elf "$CTX/staging/wright-kerneld"
check_elf "$CTX/staging/wright-ui"
check_elf "$CTX/staging/wright-oss.elf"
pass "staged 3 ELF artifacts and the nested session launcher"

# SHA-256 manifest over the staged context, verified immediately.
(
    cd "$CTX"
    sha256sum "${DEST_RELS[@]}"
) >"$CTX/SHA256SUMS"
MANIFEST_CHECK=$(cd "$CTX" && sha256sum -c SHA256SUMS)
[[ $(grep -c ': OK$' <<<"$MANIFEST_CHECK") -eq ${#DEST_RELS[@]} ]] \
    || fail "SHA-256 manifest verification failed:
$MANIFEST_CHECK"
pass "SHA-256 manifest written and verified ($(wc -l <"$CTX/SHA256SUMS") entries):"
while IFS= read -r line; do
    printf '      %s\n' "$line"
done <"$CTX/SHA256SUMS"

# Allowlist audit: the context must contain exactly what we staged. This is
# the proof that no host /etc or /boot content (or anything else) leaks in.
[[ ! -e $CTX/etc && ! -e $CTX/boot ]] || fail "host /etc or /boot content found in the context"
ALLOWED=(
    "$CTX/SHA256SUMS"
    "$CTX/staging"
    "$CTX/staging/wright-kerneld"
    "$CTX/staging/wright-ui"
    "$CTX/staging/wright-oss.elf"
    "$CTX/launch_nested_oss_session.sh"
)
while IFS= read -r -d '' entry; do
    allowed=0
    for candidate in "${ALLOWED[@]}"; do
        if [[ $entry == "$candidate" ]]; then
            allowed=1
            break
        fi
    done
    ((allowed == 1)) || fail "unexpected entry in the build context: $entry"
done < <(find "$CTX" -mindepth 1 -print0)
pass "build context contains exactly the 4 staged artifacts + manifest (zero host /etc or /boot copies)"

# The Containerfile must consume exactly the staged paths and never the host
# configuration trees.
for rel in "${DEST_RELS[@]}"; do
    grep -qF -- "$rel" "$CONTAINERFILE" \
        || fail "Containerfile does not reference staged path: $rel"
done
if grep -Eni '^[[:space:]]*(COPY|ADD)[[:space:]].*(/etc|/boot)(/|[[:space:]]|$)' \
    "$CONTAINERFILE" >/dev/null; then
    fail "Containerfile copies host /etc or /boot"
fi
pass "Containerfile consumes the staged paths and copies no host /etc or /boot"

# Podman rootless readiness.
command -v podman >/dev/null 2>&1 || fail "podman not found in PATH"
PODMAN_VERSION=$(podman --version)
[[ $(id -u) -ne 0 ]] || fail "podman must run rootless, but the current uid is 0"
READINESS=ready
READINESS_DETAIL=""
if ! ROOTLESS_INFO=$(podman info --format '{{.Host.Security.Rootless}}' 2>&1); then
    READINESS=not-ready
    READINESS_DETAIL=$ROOTLESS_INFO
elif [[ $ROOTLESS_INFO != true ]]; then
    READINESS=not-ready
    READINESS_DETAIL="podman reports rootless=$ROOTLESS_INFO"
fi
if [[ $READINESS == ready ]]; then
    if ! UNSHARE_OUT=$(podman unshare /usr/bin/true 2>&1); then
        READINESS=not-ready
        READINESS_DETAIL=$UNSHARE_OUT
    fi
fi

if [[ $READINESS == ready ]]; then
    pass "podman rootless readiness: $PODMAN_VERSION, user namespace probe OK"
else
    printf 'WARN  podman rootless readiness: NOT READY\n'
    while IFS= read -r line; do
        printf '      %s\n' "$line"
    done <<<"$READINESS_DETAIL"
    printf '      enable user namespaces (sysctl user.max_user_namespaces) before --build\n'
fi

if [[ $MODE == build ]]; then
    [[ $READINESS == ready ]] \
        || fail "podman rootless is not ready; refusing to build"
    printf '\nBuilding %s ...\n' "$IMAGE_TAG"
    podman build -t "$IMAGE_TAG" -f "$CONTAINERFILE" "$CTX"
    podman image inspect --format 'image {{.RepoTags}} id={{.Id}} size={{.Size}}' "$IMAGE_TAG"
    exit 0
fi

printf '\nDry run verified; nothing was built.\n'
printf 'Build command:\n  podman build -t %s -f %s %s\n' \
    "$IMAGE_TAG" "$CONTAINERFILE" "$CTX"
printf '(the temporary context is removed unless --keep-context is given)\n'
