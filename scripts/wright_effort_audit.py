#!/usr/bin/env python3
"""Measure kernel resource allocation for every Effort Profile.

Starts one fresh, isolated `wright-kerneld` per Effort Profile, opens a real
workspace, and records startup RSS, workspace-open time, RSS after warm-up,
peak VmHWM, and the first semantic-graph query latency. Each daemon gets its
own XDG directories, socket, audit journal, capability database copy and
socket-adjacent `<socket>.effort-profile` file; nothing in the operator's live
configuration is touched.

Usage:
    python3 scripts/wright_effort_audit.py \
        --workspace /home/kira0/wright-sde \
        --json /tmp/opencode/effort-profile-audit.json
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
sys.path.insert(0, str(REPO_ROOT / "oss-session"))
from wright_oss_bench import (  # type: ignore  # noqa: E402
    MsgMap,
    encode_frame,
    read_session_token,
    recv_frame,
)

PROFILES = ("micro", "meso", "macro", "hyper", "frontier", "extreme", "titan")
DEFAULT_KERNEL = Path("/mnt/kira1/build/wright-sde/cargo/release/wright-kerneld")
DEFAULT_WORKSPACE = REPO_ROOT
GRAPH_QUERY_REL = "crates/wright-kerneld/src/main.rs"


def read_proc_status(pid: int) -> dict[str, int]:
    wanted = {"VmRSS", "VmHWM", "Threads"}
    out: dict[str, int] = {}
    try:
        for line in Path(f"/proc/{pid}/status").read_text(encoding="utf-8", errors="replace").splitlines():
            if ":" not in line:
                continue
            key, value = line.split(":", 1)
            if key in wanted:
                out[key] = int(value.strip().split()[0])
    except OSError:
        pass
    return out


def rss_mib(status: dict[str, int], key: str = "VmRSS") -> float | None:
    if key not in status:
        return None
    return round(status[key] / 1024.0, 2)


def rpc(sock: Path, token: str, method: str, params: dict | None = None,
        timeout: float = 240.0) -> tuple[MsgMap, float]:
    entries: list[tuple[str, object]] = [("method", method)]
    if params is not None:
        entries.append(("params", MsgMap(list(params.items()))))
    entries.append(("session_token", token))
    framed = encode_frame(MsgMap(entries))
    client = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    started = time.perf_counter()
    try:
        client.settimeout(timeout)
        client.connect(str(sock))
        client.sendall(framed)
        response = recv_frame(client)
    finally:
        client.close()
    elapsed = time.perf_counter() - started
    if not isinstance(response, MsgMap):
        raise RuntimeError(f"{method}: expected MsgMap response")
    return response, elapsed


def wait_ready(sock: Path, token_path: Path, daemon: subprocess.Popen,
               timeout_s: float = 30.0) -> None:
    deadline = time.monotonic() + timeout_s
    while time.monotonic() < deadline:
        if daemon.poll() is not None:
            raise RuntimeError(f"kerneld exited early with {daemon.returncode}")
        if sock.exists() and token_path.exists():
            try:
                token = read_session_token(sock)
                resp, _ = rpc(sock, token, "ping", timeout=2.0)
                if resp.get("ok") is True:
                    return
            except Exception:
                pass
        time.sleep(0.1)
    raise RuntimeError("kerneld did not become ready in time")


def stop_daemon(proc: subprocess.Popen | None) -> None:
    if proc is None or proc.poll() is not None:
        return
    proc.send_signal(signal.SIGTERM)
    try:
        proc.wait(timeout=5)
    except subprocess.TimeoutExpired:
        proc.kill()
        proc.wait(timeout=3)


def percentile_value(samples: list[float], pct: float) -> float:
    if not samples:
        return 0.0
    ordered = sorted(samples)
    idx = int(round((len(ordered) - 1) * pct))
    return ordered[idx]


def ping_bench(sock: Path, token: str, iterations: int = 200) -> dict:
    """Measure inline ping kernel time and UDS RTT over one persistent socket."""
    client = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    client.settimeout(5.0)
    try:
        client.connect(str(sock))
        kernel_us: list[float] = []
        rtt_us: list[float] = []
        for _ in range(iterations):
            framed = encode_frame(MsgMap([
                ("method", "ping"),
                ("session_token", token),
            ]))
            started = time.perf_counter_ns()
            client.sendall(framed)
            resp = recv_frame(client)
            rtt_ns = time.perf_counter_ns() - started
            if not isinstance(resp, MsgMap) or resp.get("ok") is not True:
                raise RuntimeError("ping failed during microsecond benchmark")
            kernel_ns = resp.get("kernel_ns")
            if not isinstance(kernel_ns, int):
                raise RuntimeError("ping response missing integer kernel_ns")
            kernel_us.append(kernel_ns / 1000.0)
            rtt_us.append(rtt_ns / 1000.0)
        return {
            "ping_kernel_p50_us": round(percentile_value(kernel_us, 0.50), 3),
            "ping_kernel_p99_us": round(percentile_value(kernel_us, 0.99), 3),
            "ping_rtt_p50_us": round(percentile_value(rtt_us, 0.50), 3),
            "ping_rtt_p99_us": round(percentile_value(rtt_us, 0.99), 3),
        }
    finally:
        client.close()


def msgmap_to_dict(value) -> dict | None:
    if not isinstance(value, MsgMap):
        return None
    return {str(k): v for k, v in value.entries}


def measure_profile(kernel: Path, workspace: Path, profile: str,
                    caps_db_source: Path | None, keep_tmp: bool) -> dict:
    tmp_parent = "/tmp/opencode" if Path("/tmp/opencode").is_dir() else None
    tmp = Path(tempfile.mkdtemp(prefix=f"wright-effort-audit-{profile}-", dir=tmp_parent))
    os.chmod(tmp, 0o700)
    cfg = tmp / "config"
    state = tmp / "state"
    data = tmp / "data"
    for directory in (cfg, state, data):
        directory.mkdir(mode=0o700)
    sock = tmp / "wright.sock"
    token_path = Path(str(sock) + ".token")
    profile_path = Path(str(sock) + ".effort-profile")
    profile_path.write_text(profile + "\n", encoding="utf-8")
    os.chmod(profile_path, 0o600)

    env = dict(os.environ)
    env["XDG_CONFIG_HOME"] = str(cfg)
    env["XDG_STATE_HOME"] = str(state)
    # Keep XDG_DATA_HOME unset so the daemon uses the operator's real machine
    # anchor key; the workspace's sealed stores were provisioned with it. The
    # operator's data directory is only read (provision_machine_anchor_key
    # verifies/loads it); all mutable test state lives under tmp.

    provision = subprocess.run(
        [str(kernel), "--socket", str(sock), "--provision-machine-anchor", "--provision-audit-log"],
        cwd=str(REPO_ROOT), env=env, capture_output=True, text=True, timeout=60,
    )
    if provision.returncode != 0:
        raise RuntimeError(f"{profile}: provisioning failed: {provision.stderr.strip()}")

    db_path = tmp / "caps.db"
    if caps_db_source and caps_db_source.is_file():
        shutil.copyfile(caps_db_source, db_path)

    log_path = tmp / "kerneld.log"
    proc: subprocess.Popen | None = None
    try:
        with open(log_path, "wb") as log_file:
            proc = subprocess.Popen(
                [str(kernel), "--socket", str(sock), "--db", str(db_path),
                 "--shm", f"/wright_effort_audit_{os.getpid()}_{profile}_{int(time.time() * 1000)}"],
                cwd=str(REPO_ROOT), env=env, stdout=log_file, stderr=subprocess.STDOUT,
            )
            wait_ready(sock, token_path, proc)
            time.sleep(0.3)
            token = read_session_token(sock)
            status, _ = rpc(sock, token, "effort_status")
            if status.get("ok") is not True or status.get("profile") != profile:
                raise RuntimeError(f"{profile}: effort_status mismatch: {status!r}")
            knobs = status.get("knobs")
            startup = read_proc_status(proc.pid)
            ping_stats = ping_bench(sock, token)

            open_resp, open_secs = rpc(
                sock, token, "set_workspace_root",
                {"workspace_root": str(workspace)}, timeout=240.0,
            )
            if open_resp.get("ok") is not True:
                raise RuntimeError(f"{profile}: set_workspace_root failed: {open_resp!r}")
            time.sleep(0.15)
            after_open = read_proc_status(proc.pid)

            query_resp, query_secs = rpc(
                sock, token, "query_nhop_proximity",
                {"workspace_root": str(workspace), "path": GRAPH_QUERY_REL,
                 "byte_offset": 0, "max_hops": 2},
                timeout=240.0,
            )
            time.sleep(0.1)
            after_query = read_proc_status(proc.pid)
            second_resp, second_secs = rpc(
                sock, token, "query_nhop_proximity",
                {"workspace_root": str(workspace), "path": GRAPH_QUERY_REL,
                 "byte_offset": 0, "max_hops": 2},
                timeout=240.0,
            )
            time.sleep(0.1)
            after_second_query = read_proc_status(proc.pid)
            result = {
                "profile": profile,
                "label": status.get("label"),
                "description": status.get("description"),
                "boot_profile": status.get("boot_profile"),
                "worker_layout": msgmap_to_dict(status.get("worker_layout")),
                "restart_required": status.get("worker_topology_restart_required"),
                "knobs": {k: knobs.get(k) for k in (
                    "fast_worker_threads", "heavy_worker_threads",
                    "fast_queue_depth", "heavy_queue_depth",
                    "semantic_graph_cache_slots", "buffer_cache_slots",
                    "auto_watch_workspace", "eager_engine_init",
                    "eager_graph_index_on_open", "preload_all_grammars",
                )} if isinstance(knobs, MsgMap) else None,
                "startup_rss_mib": rss_mib(startup),
                "startup_threads": startup.get("Threads"),
                **ping_stats,
                "workspace_open_ms": round(open_secs * 1000.0, 2),
                "rss_after_open_mib": rss_mib(after_open),
                "peak_rss_after_open_mib": rss_mib(after_open, "VmHWM"),
                "first_graph_query_ms": round(query_secs * 1000.0, 2),
                "graph_query_ok": query_resp.get("ok") is True,
                "graph_query_error": query_resp.get("error"),
                "rss_after_query_mib": rss_mib(after_query),
                "peak_rss_after_query_mib": rss_mib(after_query, "VmHWM"),
                "second_graph_query_ms": round(second_secs * 1000.0, 2),
                "second_graph_query_ok": second_resp.get("ok") is True,
                "rss_after_second_query_mib": rss_mib(after_second_query),
                "peak_rss_after_second_query_mib": rss_mib(after_second_query, "VmHWM"),
                "threads_after_query": after_second_query.get("Threads"),
                "tmp_dir": str(tmp),
            }
            if not keep_tmp:
                shutil.rmtree(tmp, ignore_errors=True)
            return result
    finally:
        stop_daemon(proc)


def main() -> int:
    parser = argparse.ArgumentParser(description="Effort Profile resource allocation audit")
    parser.add_argument("--kernel", default=str(DEFAULT_KERNEL))
    parser.add_argument("--workspace", default=str(DEFAULT_WORKSPACE))
    parser.add_argument("--profiles", default=",".join(PROFILES))
    parser.add_argument("--json", default="")
    parser.add_argument("--keep-tmp", action="store_true")
    args = parser.parse_args()

    kernel = Path(args.kernel)
    if not kernel.is_file():
        print(f"wright_effort_audit: kernel binary not found: {kernel}", file=sys.stderr)
        return 1
    workspace = Path(args.workspace).resolve()
    profiles = [p.strip().lower() for p in args.profiles.split(",") if p.strip()]
    if not profiles:
        print("wright_effort_audit: no profiles selected", file=sys.stderr)
        return 2

    caps_source = None
    for candidate in (Path.home() / ".local/share/wright-sde/capabilities.db",
                      REPO_ROOT / "data/capabilities.db"):
        if candidate.is_file():
            caps_source = candidate
            break

    report: dict = {
        "tool": "wright_effort_audit",
        "timestamp": time.strftime("%Y-%m-%dT%H:%M:%S%z"),
        "kernel": str(kernel),
        "workspace": str(workspace),
        "graph_query_path": GRAPH_QUERY_REL,
        "profiles": [],
    }
    try:
        for profile in profiles:
            row = measure_profile(kernel, workspace, profile, caps_source, args.keep_tmp)
            report["profiles"].append(row)
            print(
                f"{row['profile']:8s} threads={row['startup_threads']} "
                f"ping_p50={row['ping_kernel_p50_us']} us "
                f"startup_rss={row['startup_rss_mib']} MiB "
                f"open={row['workspace_open_ms']} ms "
                f"open_rss={row['rss_after_open_mib']} MiB "
                f"open_peak={row['peak_rss_after_open_mib']} MiB "
                f"first_query={row['first_graph_query_ms']} ms "
                f"query_ok={row['graph_query_ok']} "
                f"query_rss={row['rss_after_query_mib']} MiB "
                f"query_peak={row['peak_rss_after_query_mib']} MiB "
                f"second_query={row['second_graph_query_ms']} ms "
                f"second_rss={row['rss_after_second_query_mib']} MiB "
                f"second_peak={row['peak_rss_after_second_query_mib']} MiB"
            )
            sys.stdout.flush()
    finally:
        if args.json:
            Path(args.json).write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
