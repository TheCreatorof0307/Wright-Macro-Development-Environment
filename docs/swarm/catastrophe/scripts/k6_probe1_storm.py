#!/usr/bin/env python3
"""P1: Concurrent/pipelined RPC storm against an isolated temp wright-kerneld."""
from __future__ import annotations

import hashlib
import json
import os
import random
import sys
import threading
import time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from k6_common import KernelSandbox, RpcClient


def digest(tag: str) -> str:
    return hashlib.blake2b(tag.encode(), digest_size=32).hexdigest()


def classify_response(method: str, resp: dict) -> str:
    if not isinstance(resp, dict):
        return "non_dict"
    if resp.get("ok") is True:
        if method == "ping":
            return "ping_ok" if resp.get("status") == "ok" and resp.get("version") == "4.0.0" else "ping_bad"
        return f"{method}_ok"
    if resp.get("code") == "BUSY_BACKPRESSURE":
        return f"{method}_busy"
    if resp.get("code") == "CANCELLED":
        return f"{method}_cancelled"
    return f"{method}_err:{resp.get('code') or resp.get('error','')[:40]}"


def run():
    sb = KernelSandbox("p1storm").start()
    sb.make_workspace_files()
    ws = sb.ws
    report = {"sandbox": sb.base, "same_socket": {}, "multisocket": {}, "daemon_stderr_bytes": 0}
    try:
        # ---- A. Single socket pipelined mixed fast/heavy storm ----
        c = RpcClient(sb.sock, timeout=10.0)
        methods = []
        sent = {}
        for i in range(180):
            sel = i % 6
            if sel == 0:
                method = "ping"
                params = None
            elif sel == 1:
                method = "compliance_status"
                params = None
            elif sel == 2:
                method = "flight_record_event"
                params = {
                    "workspace_root": ws,
                    "run_id": f"run{i%5}",
                    "stage": "compile",
                    "input_blake3": digest(f"in{i}"),
                    "output_blake3": digest(f"out{i}"),
                    "exit_code": 0,
                }
            elif sel == 3:
                method = "oss_kinematic_ledger_list"
                params = {"workspace_root": ws, "limit": 16}
            elif sel == 4:
                method = "rde_list_sessions"
                params = None
            else:
                method = "index_workspace_graph"
                params = {"workspace_root": ws}
            rid = c.next_id()
            sent[rid] = method
            obj = {"method": method, "session_token": c.token, "request_id": rid}
            if params:
                obj.update(params)
            c.send_raw_obj(obj)
            methods.append(method)
        got = {}
        mismatches = []
        deadline = time.time() + 30.0
        while len(got) < len(sent):
            rem = deadline - time.time()
            if rem <= 0:
                break
            try:
                resp = c.recv(timeout=min(rem, 5.0))
            except Exception as e:  # noqa: BLE001
                mismatches.append(f"recv_error:{type(e).__name__}:{e}")
                break
            rid = resp.get("request_id") if isinstance(resp, dict) else None
            if rid not in sent:
                mismatches.append(f"foreign_response_rid={rid}")
                continue
            if rid in got:
                mismatches.append(f"duplicate_response_rid={rid}")
                continue
            got[rid] = classify_response(sent[rid], resp)
        missing = sorted(set(sent) - set(got))
        counts = {}
        for v in got.values():
            counts[v] = counts.get(v, 0) + 1
        # Probe basic control after storm
        post_ping = c.call("ping", timeout=3.0)
        c.close()
        report["same_socket"] = {
            "sent": len(sent),
            "received": len(got),
            "missing": len(missing),
            "mismatches": mismatches[:10],
            "response_classes": dict(sorted(counts.items())),
            "post_ping_ok": bool(post_ping.get("ok")),
        }
        # second same-socket check: short timeout followed by reuse on raw client (document framing contract)
        # ---- B. 4 threads / 4 sockets concurrent storm ----
        def worker(wid: int, results: list, barrier: threading.Barrier):
            try:
                cli = RpcClient(sb.sock, timeout=8.0)
                mine = {}
                barrier.wait(timeout=5)
                for j in range(60):
                    kind = (wid + j) % 5
                    if kind == 0:
                        m, p = "ping", None
                    elif kind == 1:
                        m, p = "rde_list_sessions", None
                    elif kind == 2:
                        m, p = "flight_record_event", {
                            "workspace_root": ws, "run_id": f"w{wid}r{j%3}", "stage": "test",
                            "input_blake3": digest(f"wi{wid}{j}"), "output_blake3": digest(f"wo{wid}{j}"),
                            "exit_code": 0,
                        }
                    elif kind == 3:
                        m, p = "index_workspace_graph", {"workspace_root": ws}
                    else:
                        m, p = "job_list", None
                    rid = cli.next_id()
                    mine[rid] = m
                    obj = {"method": m, "session_token": cli.token, "request_id": rid}
                    if p:
                        obj.update(p)
                    cli.send_raw_obj(obj)
                gotc = {}
                misses = []
                end = time.time() + 25.0
                while len(gotc) < len(mine) and time.time() < end:
                    try:
                        resp = cli.recv(timeout=max(0.1, min(5.0, end - time.time())))
                    except Exception as e:  # noqa: BLE001
                        misses.append(f"recv:{type(e).__name__}:{e}")
                        break
                    rid = resp.get("request_id") if isinstance(resp, dict) else None
                    if rid not in mine:
                        misses.append(f"foreign_rid={rid}")
                        continue
                    if rid in gotc:
                        misses.append(f"dup_rid={rid}")
                        continue
                    gotc[rid] = classify_response(mine[rid], resp)
                # post-storm ping on each client
                try:
                    pp = cli.call("ping", timeout=3.0)
                    pok = bool(pp.get("ok"))
                except Exception as e:  # noqa: BLE001
                    pok = False
                    misses.append(f"post_ping:{type(e).__name__}:{e}")
                cli.close()
                results.append({"worker": wid, "sent": len(mine), "got": len(gotc), "missing": len(mine) - len(gotc),
                                "issues": misses[:8], "post_ping_ok": pok, "classes": sorted(set(gotc.values()))})
            except Exception as e:  # noqa: BLE001
                results.append({"worker": wid, "fatal": f"{type(e).__name__}: {e}"})

        results: list = []
        barrier = threading.Barrier(4)
        threads = [threading.Thread(target=worker, args=(i, results, barrier)) for i in range(4)]
        for t in threads:
            t.start()
        for t in threads:
            t.join(timeout=45)
        report["multisocket"] = {"workers": sorted(results, key=lambda r: r.get("worker", -1))}
        time.sleep(0.2)
        report["daemon_alive_after"] = bool(sb.proc and sb.proc.poll() is None)
        # Probe ledger after concurrent flight events: verify chain/integrity of flight logs
        c2 = RpcClient(sb.sock, timeout=5.0)
        ledger = c2.call("oss_kinematic_ledger_list", {"workspace_root": ws, "limit": 32}, timeout=8.0)
        c2.close()
        report["ledger_after"] = {"ok": ledger.get("ok"), "code": ledger.get("code"), "total": ledger.get("total_executions")}
        report["daemon_stderr_bytes"] = len(sb.read_err())
        if sb.read_err():
            report["daemon_stderr_tail"] = sb.read_err()[-600:]
    finally:
        sb.stop()
    print(json.dumps(report, indent=2, sort_keys=True))


if __name__ == "__main__":
    run()
