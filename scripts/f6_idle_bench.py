#!/usr/bin/env python3
"""F6 SHM ping SLA idle benchmark protocol for Wright MDE.

Protocol (fixed, documented, receipted):
  1. Load check: sample /proc/loadavg and /proc/stat over 0.75s, and refuse to
     run if compiler/build processes are active or the CPU is saturated
     (busy fraction > 0.65 or load1 > 2x logical CPUs; values recorded).
  2. Warmup: the UI bench runs at least W pings and at least T milliseconds of
     unmeasured pings before recording samples (defaults 2,000 pings / 250ms).
  3. Measurement: N >= 10,000 consecutive ping RPCs over the attached SHM
     transport; reports RTT p50/mean/p90/p95/p99/max plus kernel-side timing.
  4. Post-bench load check and receipt written to --out-dir.
  SLA default is 10,000 ns p50 per ADR docs/adr/2026-12-18-f6-shm-latency-sla.md
  (5,000 ns target showed 4.7-5.4 us run-to-run medians on the live desktop).

Exit codes: 0 PASS (p50 < SLA and load checks passed), 1 failure, 2 usage.
"""

from __future__ import annotations

import argparse
import json
import os
import re
import subprocess
import sys
import time
from datetime import datetime, timezone
from pathlib import Path

EXIT_OK = 0
EXIT_ERROR = 1
EXIT_USAGE = 2

BUILD_PROCS = {
    "cargo",
    "rustc",
    "rustdoc",
    "cc1",
    "cc1plus",
    "clang",
    "clang++",
    "gcc",
    "g++",
    "cmake",
    "ninja",
    "make",
    "ld",
    "ld.lld",
    "lld",
    "sccache",
}

RESULT_PREFIX = "F6_IDLE_BENCH_RESULT "


def read_loadavg() -> dict:
    parts = Path("/proc/loadavg").read_text(encoding="utf-8").split()
    return {"load1": float(parts[0]), "load5": float(parts[1]), "load15": float(parts[2])}


def read_cpu() -> tuple[int, int]:
    fields = Path("/proc/stat").read_text(encoding="utf-8").splitlines()[0].split()[1:]
    values = [int(v) for v in fields]
    idle = values[3] + (values[4] if len(values) > 4 else 0)
    total = sum(values[:8]) if len(values) >= 8 else sum(values)
    return idle, total


def cpu_busy_fraction(sample_seconds: float) -> dict:
    idle0, total0 = read_cpu()
    time.sleep(sample_seconds)
    idle1, total1 = read_cpu()
    d_idle = idle1 - idle0
    d_total = total1 - total0
    busy = 1.0 - (d_idle / d_total) if d_total > 0 else 1.0
    return {"busy_fraction": round(busy, 4), "idle_ticks": d_idle, "total_ticks": d_total}


def active_build_processes() -> list[dict]:
    found = []
    for entry in sorted(Path("/proc").iterdir(), key=lambda p: p.name):
        if not entry.name.isdigit():
            continue
        pid = int(entry.name)
        if pid == os.getpid():
            continue
        try:
            comm = (entry / "comm").read_text(encoding="utf-8", errors="replace").strip()
            cmdline = (entry / "cmdline").read_bytes().replace(b"\0", b" ").decode("utf-8", "replace").strip()
        except OSError:
            continue
        base = Path(comm).name
        if comm in BUILD_PROCS or base in BUILD_PROCS or cmdline.startswith("cargo ") or " rustc " in f" {cmdline} ":
            # Ignore any shell command line that merely mentions a build tool
            # unless the executable/comm itself is the build tool.
            if comm in BUILD_PROCS or base in BUILD_PROCS:
                found.append({"pid": pid, "comm": comm, "cmdline": cmdline[:240]})
    return found


def load_check(sample_seconds: float) -> dict:
    before_cpu = read_loadavg()
    cpu = cpu_busy_fraction(sample_seconds)
    after_cpu = read_loadavg()
    procs = active_build_processes()
    return {
        "loadavg_before": before_cpu,
        "loadavg_after": after_cpu,
        "cpu_sample_seconds": sample_seconds,
        "cpu": cpu,
        "build_processes": procs,
    }


def load_check_ok(check: dict, max_busy: float, max_load1: float) -> tuple[bool, list[str]]:
    reasons: list[str] = []
    if check["build_processes"]:
        reasons.append(
            "active build process(es): "
            + ", ".join(f"{p['pid']}:{p['comm']}" for p in check["build_processes"][:6])
        )
    if check["cpu"]["busy_fraction"] > max_busy:
        reasons.append(
            f"cpu busy fraction {check['cpu']['busy_fraction']} > max {max_busy}"
        )
    for key in ("loadavg_before", "loadavg_after"):
        if check[key]["load1"] > max_load1:
            reasons.append(f"{key}.load1 {check[key]['load1']} > max {max_load1}")
    return (not reasons, reasons)


def find_ui_bin(explicit: str | None, root: Path) -> Path | None:
    candidates: list[Path] = []
    if explicit:
        candidates.append(Path(explicit))
    env = os.environ.get("WRIGHT_UI_BIN")
    if env:
        candidates.append(Path(env))
    candidates.append(root / "build" / "wright-ui")
    for c in candidates:
        if c.is_file() and os.access(c, os.X_OK):
            return c.resolve()
    which = subprocess.run(["which", "wright-ui"], capture_output=True, text=True, check=False)
    if which.returncode == 0 and which.stdout.strip():
        return Path(which.stdout.strip()).resolve()
    return None


def main(argv: list[str] | None = None) -> int:
    root = Path(__file__).resolve().parent.parent
    parser = argparse.ArgumentParser(description="F6 SHM ping idle benchmark protocol")
    parser.add_argument("--ui-bin", default=None, help="wright-ui binary (must have --f6-bench)")
    parser.add_argument("--kernel-bin", default=None, help="wright-kerneld binary (sets WRIGHT_KERNELD)")
    parser.add_argument("--samples", type=int, default=10000, help="measured ping samples (>=10000)")
    parser.add_argument("--warmup", type=int, default=2000, help="minimum unmeasured warmup pings")
    parser.add_argument("--warmup-ms", type=int, default=250, help="minimum warmup wall time (>=100ms)")
    parser.add_argument("--sla-ns", type=int, default=10000, help="p50 RTT SLA in nanoseconds")
    parser.add_argument("--out-dir", type=Path, default=Path("/tmp/wright-sde-f6-bench"))
    parser.add_argument("--max-busy-frac", type=float, default=0.65)
    parser.add_argument("--max-load1", type=float, default=float((os.cpu_count() or 4) * 2))
    parser.add_argument("--timeout-sec", type=int, default=180)
    args = parser.parse_args(argv)

    if args.samples < 10000:
        print("F6_IDLE_BENCH_USAGE: --samples must be >= 10000", file=sys.stderr)
        return EXIT_USAGE
    if args.warmup < 1 or args.warmup_ms < 100:
        print("F6_IDLE_BENCH_USAGE: --warmup >= 1 and --warmup-ms >= 100", file=sys.stderr)
        return EXIT_USAGE
    if args.sla_ns <= 0:
        print("F6_IDLE_BENCH_USAGE: --sla-ns must be positive", file=sys.stderr)
        return EXIT_USAGE

    ui_bin = find_ui_bin(args.ui_bin, root)
    if ui_bin is None:
        print("F6_IDLE_BENCH_FAILED: wright-ui binary not found (pass --ui-bin)", file=sys.stderr)
        return EXIT_ERROR

    args.out_dir.mkdir(parents=True, exist_ok=True)
    stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    log_path = args.out_dir / f"f6-idle-bench-{stamp}.log"
    receipt_path = args.out_dir / f"f6-idle-bench-{stamp}.json"

    pre_check = load_check(0.75)
    pre_ok, pre_reasons = load_check_ok(pre_check, args.max_busy_frac, args.max_load1)
    cmd = [
        str(ui_bin),
        "--f6-bench",
        "--f6-samples",
        str(args.samples),
        "--f6-warmup",
        str(args.warmup),
        "--f6-warmup-ms",
        str(args.warmup_ms),
        "--f6-sla-ns",
        str(args.sla_ns),
    ]
    env = dict(os.environ)
    env["QT_QPA_PLATFORM"] = "offscreen"
    if args.kernel_bin:
        env["WRIGHT_KERNELD"] = str(Path(args.kernel_bin).resolve())
    elif not env.get("WRIGHT_KERNELD"):
        sibling = ui_bin.parent / "wright-kerneld"
        if sibling.is_file() and os.access(sibling, os.X_OK):
            env["WRIGHT_KERNELD"] = str(sibling)

    proc_rc = -1
    stdout = ""
    stderr = ""
    result: dict | None = None
    if pre_ok:
        started = time.monotonic()
        try:
            completed = subprocess.run(
                cmd,
                capture_output=True,
                text=True,
                env=env,
                timeout=args.timeout_sec,
                check=False,
            )
            proc_rc = completed.returncode
            stdout = completed.stdout
            stderr = completed.stderr
        except subprocess.TimeoutExpired as exc:
            proc_rc = 124
            stdout = exc.stdout.decode("utf-8", "replace") if isinstance(exc.stdout, bytes) else (exc.stdout or "")
            stderr = (
                f"timeout after {args.timeout_sec}s\n"
                + (exc.stderr.decode("utf-8", "replace") if isinstance(exc.stderr, bytes) else (exc.stderr or ""))
            )
        elapsed = time.monotonic() - started
        for line in stdout.splitlines():
            if line.startswith(RESULT_PREFIX):
                try:
                    result = json.loads(line[len(RESULT_PREFIX):])
                except json.JSONDecodeError as exc:
                    stderr += f"\ninvalid F6_IDLE_BENCH_RESULT JSON: {exc}\n"
        log_path.write_text(
            f"$ {' '.join(cmd)}\n--- stdout ---\n{stdout}\n--- stderr ---\n{stderr}\n",
            encoding="utf-8",
        )
    else:
        elapsed = 0.0
        log_path.write_text(
            f"load check failed before bench: {'; '.join(pre_reasons)}\n",
            encoding="utf-8",
        )

    post_check = load_check(0.75)
    post_ok, post_reasons = load_check_ok(post_check, args.max_busy_frac, args.max_load1)
    bench_pass = bool(result and result.get("pass") is True and proc_rc == 0)
    ok = bool(pre_ok and post_ok and bench_pass)

    receipt = {
        "schema": "wright-sde-f6-idle-bench-receipt/v1",
        "utc": stamp,
        "command": cmd,
        "ui_bin": str(ui_bin),
        "kernel_bin": env.get("WRIGHT_KERNELD"),
        "elapsed_sec": round(elapsed, 3),
        "exit_code": proc_rc,
        "protocol": {
            "samples": args.samples,
            "warmup_pings_min": args.warmup,
            "warmup_ms_min": args.warmup_ms,
            "sla_ns": args.sla_ns,
            "max_busy_frac": args.max_busy_frac,
            "max_load1": args.max_load1,
        },
        "pre_load_check": pre_check,
        "pre_load_ok": pre_ok,
        "pre_load_failures": pre_reasons,
        "post_load_check": post_check,
        "post_load_ok": post_ok,
        "post_load_failures": post_reasons,
        "result": result,
        "bench_pass": bench_pass,
        "pass": ok,
        "stdout_log": str(log_path),
    }
    receipt_path.write_text(json.dumps(receipt, indent=2, sort_keys=True) + "\n", encoding="utf-8")

    print(f"F6_IDLE_BENCH_RECEIPT: {receipt_path}")
    print(f"F6_IDLE_BENCH_LOG: {log_path}")
    for label, check in (("pre", pre_check), ("post", post_check)):
        print(
            f"  {label}_load: load1={check['loadavg_before']['load1']}"
            f"->{check['loadavg_after']['load1']} busy={check['cpu']['busy_fraction']}"
            f" build_procs={len(check['build_processes'])}"
        )
    if not pre_ok:
        print(f"F6_IDLE_BENCH_FAILED: pre load check: {'; '.join(pre_reasons)}", file=sys.stderr)
        return EXIT_ERROR
    if not post_ok:
        print(f"F6_IDLE_BENCH_FAILED: post load check: {'; '.join(post_reasons)}", file=sys.stderr)
        return EXIT_ERROR
    if not result:
        print(f"F6_IDLE_BENCH_FAILED: no result line (exit {proc_rc}); see {log_path}", file=sys.stderr)
        return EXIT_ERROR
    rtt = result.get("ping_rtt_ns", {})
    print(
        f"F6_IDLE_BENCH_RESULT: samples={result.get('samples')} warmup_samples={result.get('warmup_samples')}"
        f" p50={rtt.get('p50')}ns p90={rtt.get('p90')}ns p99={rtt.get('p99')}ns"
        f" kernel_p50={result.get('ping_kernel_ns', {}).get('p50')}ns"
        f" transport={result.get('transport')} sla={args.sla_ns}ns"
    )
    if not ok:
        print("F6_IDLE_BENCH_FAILED", file=sys.stderr)
        return EXIT_ERROR
    print("F6_IDLE_BENCH_PASS")
    return EXIT_OK


if __name__ == "__main__":
    raise SystemExit(main())
