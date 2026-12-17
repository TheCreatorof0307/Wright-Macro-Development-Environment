#!/usr/bin/env python3
"""P5: Workspace watch payload contract + concurrent index/reindex_cancel races."""
from __future__ import annotations

import json
import os
import sys
import threading
import time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from k6_common import KernelSandbox, RpcClient


def make_files(root: str, prefix: str, n: int):
    os.makedirs(os.path.join(root, prefix + "_top"), exist_ok=True)
    for i in range(n):
        d = prefix + "_top" if i % 2 == 0 else "src"
        os.makedirs(os.path.join(root, d), exist_ok=True)
        with open(os.path.join(root, d, f"{prefix}_{i:04d}.py"), "w") as f:
            f.write(f"def {prefix}_f{i}(x):\n    return x + {i}\n\nclass C{i}:\n    pass\n")


def main():
    sb = KernelSandbox("p5ws").start()
    ws_big = os.path.join(sb.base, "wsbig")
    ws_small = os.path.join(sb.base, "wssmall")
    os.makedirs(ws_big); os.makedirs(ws_small)
    make_files(ws_big, "big", 1800)
    make_files(ws_small, "sm", 30)
    rep = {"sandbox": sb.base}
    try:
        c = RpcClient(sb.sock, timeout=10.0)
        c.call("set_workspace_root", {"workspace_root": ws_small})
        # Exact UI payload shape from WorkspacePanel::startAsyncGraphIndex (sde_docks.cpp)
        ui_watch = c.call("watch_workspace", {"workspace_root": ws_small}, timeout=4.0)
        good_watch = c.call("watch_workspace", {"repo_root": ws_small}, timeout=4.0)
        rep["watch_workspace_contract"] = {
            "ui_payload_workspace_root": {k: ui_watch.get(k) for k in ("ok", "error", "code")},
            "client_payload_repo_root": {k: good_watch.get(k) for k in ("ok", "watched_dirs", "ignore_rules", "error")},
        }

        # index + cancel race against larger workspace
        results = []
        for rnd in range(3):
            cli = RpcClient(sb.sock, timeout=15.0)
            rid = cli.send("index_workspace_graph", {"workspace_root": ws_big})
            time.sleep(0.03)
            cancel = c.call("reindex_cancel", {"workspace_root": ws_big}, timeout=3.0)
            try:
                resp = cli.recv(timeout=15.0)
            except Exception as e:  # noqa: BLE001
                resp = {"error": f"{type(e).__name__}:{e}"}
            results.append({
                "round": rnd,
                "cancel_ok": cancel.get("ok"),
                "cancel_cancelled_count": cancel.get("cancelled"),
                "index_ok": resp.get("ok"),
                "index_code": resp.get("code"),
                "index_error": (resp.get("error") or "")[:80],
                "index_files": resp.get("files_indexed"),
                "request_id_match": resp.get("request_id") == rid,
            })
            cli.close()
        rep["index_cancel_race"] = results

        # 4 concurrent index requests on same root: single-flight expectation
        threads = []
        outcomes = []
        barrier = threading.Barrier(4)
        def worker(i: int):
            try:
                cli = RpcClient(sb.sock, timeout=20.0)
                barrier.wait(timeout=5)
                r = cli.call("index_workspace_graph", {"workspace_root": ws_big}, timeout=20.0)
                outcomes.append({"client": i, "ok": r.get("ok"), "code": r.get("code"),
                                 "files_indexed": r.get("files_indexed"),
                                 "error": (r.get("error") or "")[:60]})
                cli.close()
            except Exception as e:  # noqa: BLE001
                outcomes.append({"client": i, "exception": f"{type(e).__name__}:{e}"})
        for i in range(4):
            t = threading.Thread(target=worker, args=(i,))
            t.start(); threads.append(t)
        for t in threads:
            t.join(timeout=25)
        rep["same_root_index_singleflight"] = sorted(outcomes, key=lambda x: x.get("client", -1))

        # daemon health / graph query after cancellation storm
        ping = c.call("ping", timeout=3.0)
        nhop = c.call("query_nhop_proximity", {"workspace_root": ws_big, "path": "big_top/big_0000.py", "byte_offset": 0, "max_hops": 1}, timeout=15.0)
        rep["post_health"] = {
            "ping_ok": ping.get("ok"),
            "nhop_ok": nhop.get("ok"),
            "nhop_code": nhop.get("code"),
            "nhop_error": (nhop.get("error") or "")[:80],
        }
        rep["daemon_alive"] = bool(sb.proc and sb.proc.poll() is None)
        rep["daemon_stderr_bytes"] = len(sb.read_err())
        c.close()
    finally:
        sb.stop()
    print(json.dumps(rep, indent=2, sort_keys=True))


if __name__ == "__main__":
    main()
