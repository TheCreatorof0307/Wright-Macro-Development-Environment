#!/usr/bin/env python3
"""Pod K5 pressure-governance probe harness for a temp Wright kerneld.

This script targets an already-running temp daemon and never touches the real runtime
socket/config/data. It reproduces the K5-02, K5-03, K5-04, K5-08 and kill-switch probes.

Examples (daemon already started under /tmp/opencode/catsweep-k5-01):
  python3 k5_pressure_probe.py --sock /tmp/opencode/catsweep-k5-01/runtime/wright-sde.sock \
      --ws /tmp/opencode/catsweep-k5-01/ws --probe shm-stale
  python3 k5_pressure_probe.py --sock ... --ws ... --probe kill-switch
  python3 k5_pressure_probe.py --sock ... --ws ... --probe fast-flood
  python3 k5_pressure_probe.py --sock ... --ws ... --probe lane-a
  python3 k5_pressure_probe.py --sock ... --ws ... --probe write-queue
"""
import argparse
import json
import os
import signal
import socket
import subprocess
import sys
import threading
import time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from k5_client import (  # noqa: E402
    connect,
    encode_frame,
    rpc,
    rpc_fd,
    read_token,
    recv_obj,
    send_obj,
)


def probe_shm_stale(sock, token, ws):
    c = connect(sock, timeout=20)
    sessions = []
    for i in range(16):
        r = rpc(
            c,
            "rde_session_open",
            {
                "actor_id": f"k5-leak-{i}",
                "role": "VerifierNode",
                "requested_tier": 2,
                "label": "leak",
                "request_shm": True,
            },
            token,
            timeout=20,
        )
        sessions.append(r)
    slots = rpc(c, "rde_shm_slots", None, token)
    c.close()  # abrupt close without rde_session_close
    time.sleep(0.8)
    c2 = connect(sock, timeout=20)
    after = rpc(c2, "rde_shm_slots", None, token)
    r17 = rpc(
        c2,
        "rde_session_open",
        {
            "actor_id": "k5-leak-17",
            "role": "VerifierNode",
            "requested_tier": 2,
            "label": "leak17",
            "request_shm": True,
        },
        token,
        timeout=20,
    )
    print(
        json.dumps(
            {
                "opened_shm": sum(1 for s in sessions if s.get("shm_attached")),
                "active_while_open": slots.get("active"),
                "active_after_abrupt_disconnect": after.get("active"),
                "r17": {
                    k: r17.get(k)
                    for k in ("ok", "shm_attached", "slot_id", "shm_transport", "error")
                },
            },
            sort_keys=True,
        )
    )
    for s in sessions + [r17]:
        if s.get("session_id"):
            rpc(c2, "rde_session_close", {"session_id": s["session_id"]}, token, timeout=10)
    final = rpc(c2, "rde_shm_slots", None, token)
    print(json.dumps({"active_after_cleanup": final.get("active")}, sort_keys=True))
    c2.close()


def probe_kill_switch(sock, token, ws):
    c = connect(sock, timeout=20)
    ws = os.path.abspath(ws)
    arm = rpc(
        c,
        "mde_policy_kill_switch",
        {"workspace_root": ws, "active": True, "reason": "k5 probe"},
        token,
    )
    status = rpc(c, "mde_policy_status", {"workspace_root": ws}, token)
    tx = rpc(
        c,
        "apply_verified_transaction",
        {
            "repo_root": ws,
            "files": [{"path": "k5_kill_wrote.txt", "new_content": "wrote while halted\n"}],
            "message": "k5 kill switch probe",
        },
        token,
        timeout=30,
    )
    job = rpc(
        c,
        "job_spawn",
        {"name_or_path": "/bin/true", "args": [], "cwd": ws},
        token,
        timeout=15,
    )
    if job.get("ok"):
        rpc(c, "job_cancel", {"job_id": job["job_id"], "force": True}, token)
    idx = rpc(
        c,
        "index_workspace_graph",
        {"workspace_root": ws, "timeout_ms": 5000},
        token,
        timeout=30,
    )
    rpc(
        c,
        "mde_policy_kill_switch",
        {"workspace_root": ws, "active": False, "reason": "k5 probe complete"},
        token,
    )
    print(
        json.dumps(
            {
                "armed": arm.get("kill_switch_active"),
                "status_armed": status.get("kill_switch_active"),
                "apply_ok": tx.get("ok"),
                "apply_status": tx.get("status"),
                "spawn_ok": job.get("ok"),
                "index_ok": idx.get("ok"),
                "file_created": os.path.exists(os.path.join(ws, "k5_kill_wrote.txt")),
            },
            sort_keys=True,
        )
    )
    c.close()


def probe_fast_flood(sock, token, ws):
    n_conn, per_conn = 16, 32
    payload_parts = []
    for k in range(per_conn):
        payload_parts.append(
            encode_frame(
                {
                    "method": "rde_session_open",
                    "params": {
                        "actor_id": f"k5-f-{k}",
                        "role": "ReadOnlyObserver",
                        "requested_tier": 0,
                        "label": "flood",
                    },
                    "session_token": token,
                    "request_id": f"k5-f-{k}",
                }
            )
        )
    payload = b"".join(payload_parts)
    results = []
    lock = threading.Lock()

    def worker(i):
        c = connect(sock, timeout=30)
        try:
            c.sendall(payload)
            got = []
            for _ in range(per_conn):
                r = recv_obj(c)
                got.append(r)
            with lock:
                results.append(got)
        except Exception as e:  # noqa: BLE001
            with lock:
                results.append([{"exception": repr(e)}])
        finally:
            c.close()

    threads = [threading.Thread(target=worker, args=(i,)) for i in range(n_conn)]
    t0 = time.perf_counter()
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    flat = [r for conn in results for r in conn]
    order_ok = sum(
        1
        for conn in results
        if [r.get("request_id") for r in conn]
        == [f"k5-f-{k}" for k in range(per_conn)]
    )
    print(
        json.dumps(
            {
                "requests": n_conn * per_conn,
                "responses": len(flat),
                "wall_ms": round((time.perf_counter() - t0) * 1000, 1),
                "ok": sum(1 for r in flat if r.get("ok")),
                "busy": sum(1 for r in flat if r.get("code") == "BUSY_BACKPRESSURE"),
                "exceptions": sum(1 for r in flat if "exception" in r),
                "connections_in_order": order_ok,
            },
            sort_keys=True,
        )
    )


def probe_lane_a(sock, token, ws):
    ctl = connect(sock, timeout=30)
    rb = rpc(
        ctl,
        "job_spawn",
        {
            "name_or_path": "/bin/sleep",
            "args": ["30"],
            "use_pty": True,
            "cwd": os.path.abspath(ws),
            "cols": 80,
            "rows": 24,
        },
        token,
        timeout=15,
    )
    ra = rpc(
        ctl,
        "job_spawn",
        {
            "name_or_path": "/bin/cat",
            "args": [],
            "use_pty": True,
            "cwd": os.path.abspath(ws),
            "cols": 80,
            "rows": 24,
        },
        token,
        timeout=15,
    )
    if not (rb.get("ok") and ra.get("ok")):
        print(json.dumps({"spawn_b": rb, "spawn_a": ra}, sort_keys=True))
        return
    jb, ja = rb["job_id"], ra["job_id"]
    ca = connect(sock, timeout=15)

    def measure_cycle():
        rpc(ca, "job_write", {"job_id": ja, "data": b"O\n"}, token, timeout=5)
        rpc(ca, "job_read", {"job_id": ja, "since_offset": 0, "max_bytes": 4096}, token, timeout=5)

    base = []
    for _ in range(5):
        t = time.perf_counter()
        measure_cycle()
        base.append((time.perf_counter() - t) * 1000)
    stop = time.time() + 1.2
    big = b"X" * 65536

    def flood(k):
        c = connect(sock, timeout=15)
        while time.time() < stop:
            try:
                rpc(c, "job_write", {"job_id": jb, "data": big}, token, timeout=15)
            except Exception:  # noqa: BLE001
                break
        c.close()

    fts = [threading.Thread(target=flood, args=(k,)) for k in range(8)]
    for t in fts:
        t.start()
    time.sleep(0.05)
    loaded = []
    while time.time() < stop:
        t = time.perf_counter()
        try:
            measure_cycle()
            loaded.append((time.perf_counter() - t) * 1000)
        except Exception:  # noqa: BLE001
            pass
        time.sleep(0.01)
    for t in fts:
        t.join()
    for jid in (ja, jb):
        rpc(ctl, "job_cancel", {"job_id": jid, "force": True}, token)
    print(
        json.dumps(
            {
                "baseline_p50_ms": round(sorted(base)[len(base) // 2], 3),
                "loaded_n": len(loaded),
                "loaded_p50_ms": round(sorted(loaded)[len(loaded) // 2], 1) if loaded else None,
                "loaded_max_ms": round(max(loaded), 1) if loaded else None,
            },
            sort_keys=True,
        )
    )
    ctl.close()
    ca.close()


def probe_write_queue(sock, token, ws, n=60000):
    pid_file = os.path.join(os.path.dirname(sock), "..", "daemon.pid")

    def rss_kib():
        try:
            with open(pid_file, encoding="utf-8") as f:
                pid = int(f.read().strip())
            with open(f"/proc/{pid}/status", encoding="utf-8") as f:
                for line in f:
                    if line.startswith("VmRSS:"):
                        return int(line.split()[1])
        except OSError:
            return None
        return None

    before = rss_kib()
    frame = encode_frame({"method": "ping", "session_token": token})
    c = connect(sock, timeout=30)
    t0 = time.perf_counter()
    c.sendall(frame * n)
    send_ms = round((time.perf_counter() - t0) * 1000, 1)
    time.sleep(2.5)
    after = rss_kib()
    c.close()
    print(
        json.dumps(
            {
                "n": n,
                "send_ms": send_ms,
                "rss_before_kib": before,
                "rss_after_unread_kib": after,
                "rss_delta_kib": (after - before) if (before is not None and after is not None) else None,
            },
            sort_keys=True,
        )
    )


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--sock", required=True)
    ap.add_argument("--ws", required=True)
    ap.add_argument(
        "--probe",
        required=True,
        choices=["shm-stale", "kill-switch", "fast-flood", "lane-a", "write-queue"],
    )
    args = ap.parse_args()
    token = read_token(args.sock)
    if args.probe == "shm-stale":
        probe_shm_stale(args.sock, token, args.ws)
    elif args.probe == "kill-switch":
        probe_kill_switch(args.sock, token, args.ws)
    elif args.probe == "fast-flood":
        probe_fast_flood(args.sock, token, args.ws)
    elif args.probe == "lane-a":
        probe_lane_a(args.sock, token, args.ws)
    elif args.probe == "write-queue":
        probe_write_queue(args.sock, token, args.ws)


if __name__ == "__main__":
    main()
