---
title: "Wright OSS Isolated Desktop Session and Container Packaging"
status: active
---

# Wright OSS Isolated Desktop Session and Container Packaging

This directory boots a real, isolated Wright OSS Sovereign Desktop Session
inside a nested `kwin_wayland` compositor, governed by a systemd user cgroup
scope, and packages the same session as a rootless Podman image.

## Contents

| File | Purpose |
| --- | --- |
| `launch_nested_oss_session.sh` | Launches the isolated session: private runtime directory, dedicated `wright-kerneld` socket, cgroup scope, nested KWin. |
| `Containerfile` | Rootless Podman image on a clean Arch Linux base with a non-root `operator` user. |
| `verify_oss_session.sh` | Non-destructive proof of binaries, cgroup enforcement, tooling, dry-run plan and Containerfile audit. |
| `README.md` | This guide. |

## Prerequisites

Verified on the PolyARCH host:

- `/usr/bin/kwin_wayland` (KDE Plasma Wayland host).
- `/usr/bin/podman` (rootless).
- `systemd-run --user --scope` with delegated `cpu memory pids` controllers
  (cgroup v2).
- Built Wright OSS binaries:
  - `/mnt/kira1/build/cargo/release/wright-kerneld`
  - `/mnt/kira1/build/wright-sde/cmake/wright-ui`
  - `/home/kira0/wright-oss/build/wright-oss.elf` (optional Ring-2 firmware)

The launcher resolves binaries from `WRIGHT_KERNELD` / `WRIGHT_UI` first, then
`/opt/wright-oss/`, then the build paths above.

## Booting the nested session

Windowed session at the default 1440x900 inside a nested KWin window:

```bash
./launch_nested_oss_session.sh
```

Custom size and workspace root:

```bash
./launch_nested_oss_session.sh --width 1920 --height 1080 --workspace "$HOME/projects"
```

Headless offscreen session (CI verification, `kwin_wayland --virtual`):

```bash
./launch_nested_oss_session.sh --headless
```

Print the exact commands without launching anything:

```bash
./launch_nested_oss_session.sh --dry-run
```

Useful flags: `--width`, `--height`, `--workspace`, `--headless`, `--dry-run`,
`--help`.

## What the launcher does

1. Creates `${XDG_RUNTIME_DIR:-/tmp}/wright-oss-session-<pid>` with mode `0700`.
2. Starts `wright-kerneld --socket <dir>/wright-oss-session.sock --db <dir>/wright-kerneld.db`
   inside `systemd-run --user --scope -p CPUQuota=80% -p MemoryHigh=4G -p TasksMax=256`.
3. Waits for the Unix socket, then runs `kwin_wayland` (nested on the host
   display, or `--virtual` when headless) with `--exit-with-session` pointing at
   a generated `session-app.sh` that execs `wright-ui --socket <sock> --workspace <ws>`.
4. On exit, interrupt or termination, the trap terminates only this session's
   `wright-kerneld`, removes the socket, token, audit log, pid and database
   files individually with `rm -f`, and removes the runtime directory with
   `rmdir`. No recursive deletion is ever used. On failure the kernel log is
   preserved for inspection.

## Verification

```bash
./verify_oss_session.sh
```

The script checks:

1. `wright-kerneld` and `wright-ui` exist and pass `ldd` with no missing
   shared libraries.
2. `systemd-run --user --scope -p CPUQuota=80% -p MemoryHigh=4G -- /usr/bin/true`
   succeeds live, proving cgroup v2 enforcement.
3. `kwin_wayland --version` and `podman --version` are available.
4. `launch_nested_oss_session.sh --dry-run` exits `0` and prints the isolated
   socket, cgroup scope and nested compositor plan.
5. `Containerfile` declares `USER operator` (never root), contains no secrets,
   and copies nothing from the host `/etc` or `/boot`.

## Building and running the container

Stage the release artifacts next to this file, then build:

```bash
mkdir -p staging
cp /mnt/kira1/build/cargo/release/wright-kerneld staging/
cp /mnt/kira1/build/wright-sde/cmake/wright-ui staging/
cp /home/kira0/wright-oss/build/wright-oss.elf staging/
podman build -t wright-oss:latest -f Containerfile .
```

Run the isolated headless session:

```bash
podman run --rm --userns=keep-id wright-oss:latest
```

Run the nested Wayland window by sharing only the host Wayland socket:

```bash
podman run --rm --userns=keep-id \
  -e XDG_RUNTIME_DIR=/run/user/1000 \
  -e WAYLAND_DISPLAY="$WAYLAND_DISPLAY" \
  -v "/run/user/1000/$WAYLAND_DISPLAY:/run/user/1000/$WAYLAND_DISPLAY" \
  wright-oss:latest --width 1440 --height 900
```

The image entrypoint uses the real systemd user scope when a user manager is
present (for example with `podman run --systemd=always`). Otherwise it sets
`WRIGHT_OSS_SKIP_CGROUP=1`, and `wright-kerneld` runs inside the container's own
cgroup. The container never sees the host `/etc`, `/boot` or home directory
unless one is mounted explicitly.

## Environment variables

| Variable | Meaning |
| --- | --- |
| `WRIGHT_KERNELD` | Override the kernel daemon binary path. |
| `WRIGHT_UI` | Override the UI binary path. |
| `WRIGHT_OSS_WORKSPACE` | Default workspace root for `wright-ui`. |
| `WRIGHT_OSS_SKIP_CGROUP` | `1` runs the kernel daemon without a systemd scope (container fallback only). |
