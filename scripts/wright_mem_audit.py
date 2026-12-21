#!/usr/bin/env python3
"""Wright MDE full-stack memory audit (UI + kernel).

Starts a wright-ui instance against a workspace on an isolated socket, lets
it connect, index and settle, then reports the complete memory account for
BOTH processes: VmRSS/VmHWM/threads, mapping-category breakdown, and the
largest single mappings. Optionally enforces RSS ceilings (--check).

This is the reproducible "full story" companion to the smoke-test trace:

    python3 scripts/wright_mem_audit.py --workspace /home/kira0/wright-sde --check

Exit status: 0 on success, 1 on threshold failure or startup failure.
"""

from __future__ import annotations

import argparse
import json
import os
import shutil
import signal
import socket
import subprocess
import sys
import tempfile
import time
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
DEFAULT_UI = Path("/mnt/kira1/build/wright-sde/cmake/wright-ui")


def read_status(pid: int) -> dict[str, int]:
    out: dict[str, int] = {}
    try:
        with open(f"/proc/{pid}/status", "r", encoding="utf-8", errors="replace") as f:
            for line in f:
                if ":" not in line:
                    continue
                key, val = line.split(":", 1)
                if key in ("VmRSS", "VmHWM", "VmSize", "Threads"):
                    out[key] = int(val.strip().split()[0])
    except OSError:
        pass
    return out


def classify(path: str) -> str:
    if path == "[heap]":
        return "heap"
    if path.startswith("[stack") or path == "[anon]" or path == "":
        return "anon_unmapped"
    if "wayland-shm" in path or "memfd" in path or "wright-sde-shm" in path:
        return "shm"
    if "libQt6" in path:
        return "qt6"
    if "KF6" in path or "KDEPlasma" in path or "oxygen" in path or "plasma" in path.lower():
        return "kde_theme_stack"
    if "tree_sitter" in path:
        return "tree_sitter_grammars"
    base = os.path.basename(path)
    if base in ("wright-ui", "wright-kerneld") or "/wright-sde/cmake/" in path or "/wright-sde/cargo/" in path:
        return "binary"
    if path.endswith((".ttc", ".ttf", ".otf")) or "/fonts/" in path:
        return "fonts"
    if "icu" in path or "locale" in path or "fontconfig" in path:
        return "locale_icu_fontconfig"
    if "libcrypto" in path or "libssl" in path:
        return "crypto"
    if ".so" in base:
        return "system_libs"
    return "other"


def smaps_breakdown(pid: int) -> dict:
    cats: dict[str, int] = {}
    top: list[tuple[int, str, str]] = []
    total_kb = 0
    cur: str | None = None
    try:
        with open(f"/proc/{pid}/smaps", "r", encoding="utf-8", errors="replace") as f:
            for line in f:
                if "-" in line.split(" ", 1)[0] and len(line.split()) >= 5:
                    cur = line.rstrip("\n")
                elif line.startswith("Rss:") and cur:
                    kb = int(line.split()[1])
                    total_kb += kb
                    parts = cur.split(None, 5)
                    path = parts[5].strip() if len(parts) > 5 else ""
                    cats[classify(path)] = cats.get(classify(path), 0) + kb
                    top.append((kb, parts[0], path[:96]))
    except OSError:
        pass
    top.sort(key=lambda t: -t[0])
    return {
        "total_kb": total_kb,
        "categories_kb": dict(sorted(cats.items(), key=lambda kv: -kv[1])),
        "top_mappings": [
            {"rss_kb": kb, "range": rng, "path": p} for kb, rng, p in top[:12]
        ],
    }


def find_kernel(sock: Path, ui_pid: int) -> int | None:
    sock_s = str(sock)
    for entry in os.listdir("/proc"):
        if not entry.isdigit():
            continue
        pid = int(entry)
        try:
            with open(f"/proc/{pid}/cmdline", "rb") as f:
                raw = f.read().replace(b"\0", b" ").decode("utf-8", "replace")
        except OSError:
            continue
        if "wright-kerneld" in raw and sock_s in raw:
            return pid
    return None


def kill_pid(pid: int) -> None:
    try:
        os.kill(pid, signal.SIGTERM)
    except OSError:
        pass


def wait_pid_gone(pid: int, timeout: float = 5.0) -> None:
    end = time.monotonic() + timeout
    while time.monotonic() < end:
        if not Path(f"/proc/{pid}").exists():
            return
        time.sleep(0.1)


def snapshot(pid: int) -> dict:
    st = read_status(pid)
    return {
        "pid": pid,
        "vmrss_kb": st.get("VmRSS", 0),
        "vmhwm_kb": st.get("VmHWM", 0),
        "vm_size_kb": st.get("VmSize", 0),
        "threads": st.get("Threads", 0),
    }


def main() -> int:
    ap = argparse.ArgumentParser(description="Wright MDE full-stack memory audit")
    ap.add_argument("--workspace", default=str(REPO_ROOT))
    ap.add_argument("--ui", default=str(DEFAULT_UI))
    ap.add_argument("--duration", type=float, default=12.0, help="seconds to sample after start")
    ap.add_argument("--json", default="", help="write JSON report to this path")
    ap.add_argument("--ui-rss-max-mib", type=float, default=160.0)
    ap.add_argument("--kernel-rss-max-mib", type=float, default=0.0, help="0 disables kernel check")
    ap.add_argument("--check", action="store_true", help="enforce thresholds (exit 1 on failure)")
    args = ap.parse_args()

    ui_bin = Path(args.ui)
    if not ui_bin.is_file():
        print(f"wright_mem_audit: UI binary not found: {ui_bin}", file=sys.stderr)
        return 1

    tmp = Path(tempfile.mkdtemp(prefix="wright-mem-audit-"))
    cfg = tmp / "cfg"
    cfg.mkdir(parents=True, exist_ok=True)
    sock = tmp / "wright.sock"
    log_path = tmp / "ui.log"

    env = dict(os.environ)
    env.setdefault("XDG_RUNTIME_DIR", env.get("XDG_RUNTIME_DIR", "/run/user/1000"))
    cmd = [str(ui_bin), "--config", str(cfg), "--workspace", args.workspace, "--socket", str(sock)]

    ui_proc: subprocess.Popen | None = None
    kernel_pid: int | None = None
    result: dict = {"workspace": args.workspace, "ui_bin": str(ui_bin)}
    try:
        with open(log_path, "wb") as logf:
            ui_proc = subprocess.Popen(cmd, stdout=logf, stderr=logf, env=env)
        ui_pid = ui_proc.pid
        result["ui_startup_pid"] = ui_pid

        # Wait for the isolated socket + kernel to come up (UI spawns the kernel).
        deadline = time.monotonic() + 30.0
        while time.monotonic() < deadline:
            if ui_proc.poll() is not None:
                break
            kernel_pid = find_kernel(sock, ui_pid)
            if sock.exists() and kernel_pid:
                break
            time.sleep(0.25)

        if ui_proc.poll() is not None or not kernel_pid:
            result["error"] = "UI/kernel failed to start"
            result["ui_exit_code"] = ui_proc.poll()
            print(json.dumps(result, indent=2), file=sys.stderr)
            tail = log_path.read_text(errors="replace")[-2000:] if log_path.exists() else ""
            if tail:
                print(tail, file=sys.stderr)
            return 1

        result["ui_pid"] = ui_pid
        result["kernel_pid"] = kernel_pid

        samples = []
        t0 = time.monotonic()
        while True:
            elapsed = time.monotonic() - t0
            ui_snap = snapshot(ui_pid)
            k_snap = snapshot(kernel_pid)
            samples.append({"t": round(elapsed, 2), "ui": ui_snap, "kernel": k_snap})
            if elapsed >= args.duration or ui_proc.poll() is not None:
                break
            time.sleep(1.0)

        result["samples"] = samples
        result["ui"] = {
            "last": samples[-1]["ui"],
            "smaps": smaps_breakdown(ui_pid) if ui_proc.poll() is None else {},
        }
        result["kernel"] = {
            "last": samples[-1]["kernel"],
            "smaps": smaps_breakdown(kernel_pid),
        }
    finally:
        if ui_proc is not None and ui_proc.poll() is None:
            ui_proc.send_signal(signal.SIGTERM)
            try:
                ui_proc.wait(timeout=6)
            except subprocess.TimeoutExpired:
                ui_proc.kill()
        if kernel_pid:
            kill_pid(kernel_pid)
            wait_pid_gone(kernel_pid, 3.0)

    def mib(kb: int) -> float:
        return kb / 1024.0

    print("== Wright MDE full-stack memory audit ==")
    print(f"workspace: {args.workspace}")
    for name in ("ui", "kernel"):
        info = result[name]
        last = info["last"]
        print(f"\n[{name}] pid={last['pid']} VmRSS={mib(last['vmrss_kb']):.2f} MiB "
              f"VmHWM={mib(last['vmhwm_kb']):.2f} MiB threads={last['threads']}")
        sm = info["smaps"]
        if sm:
            print(f"  categorized RSS total={mib(sm['total_kb']):.2f} MiB")
            for cat, kb in sm["categories_kb"].items():
                print(f"    {mib(kb):8.2f} MiB  {cat}")
            print("  top mappings:")
            for item in sm["top_mappings"][:8]:
                print(f"    {mib(item['rss_kb']):8.2f} MiB  {item['path'] or item['range']}")

    ui_mib = mib(result["ui"]["last"]["vmrss_kb"])
    k_mib = mib(result["kernel"]["last"]["vmrss_kb"])
    failures = []
    if args.check:
        if ui_mib > args.ui_rss_max_mib:
            failures.append(f"ui VmRSS {ui_mib:.2f} MiB > limit {args.ui_rss_max_mib:.1f} MiB")
        if args.kernel_rss_max_mib > 0 and k_mib > args.kernel_rss_max_mib:
            failures.append(f"kernel VmRSS {k_mib:.2f} MiB > limit {args.kernel_rss_max_mib:.1f} MiB")
    result["check"] = {
        "ui_rss_mib": ui_mib,
        "kernel_rss_mib": k_mib,
        "ui_limit_mib": args.ui_rss_max_mib,
        "kernel_limit_mib": args.kernel_rss_max_mib,
        "failures": failures,
    }
    if args.json:
        Path(args.json).write_text(json.dumps(result, indent=2), encoding="utf-8")
    print("\n== result ==")
    print(f"ui_rss={ui_mib:.2f} MiB kernel_rss={k_mib:.2f} MiB")
    if args.check:
        if failures:
            for f in failures:
                print(f"FAIL: {f}", file=sys.stderr)
            return 1
        print("CHECK OK")
    shutil.rmtree(tmp, ignore_errors=True)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
