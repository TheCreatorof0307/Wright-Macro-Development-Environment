#!/usr/bin/env python3
"""Pod K2 probe: SIGKILL mid-write and RLIMIT_FSIZE write-exhaustion."""
from __future__ import annotations

import json
import os
import random
import resource
import threading
import time
from pathlib import Path

from k2_rpc import TempKernel, make_workspace

TIMING = {"kernel_us", "kernel_ns", "queue_wait_ns", "exec_ns"}


def compact(resp):
    return {k: v for k, v in resp.items() if k not in TIMING} if isinstance(resp, dict) else resp


def clear_stale_sock_token(k: TempKernel):
    """Record stale runtime artifacts after SIGKILL, then move them aside for a clean test restart."""
    stale_sock = k.sock.exists()
    stale_tok = k.token_path.exists()
    tdir = k.root / "stale-runtime"
    tdir.mkdir(exist_ok=True)
    if stale_sock:
        os.rename(k.sock, tdir / f"sock-{os.urandom(2).hex()}")
    if stale_tok:
        os.rename(k.token_path, tdir / f"token-{os.urandom(2).hex()}")
    return {"stale_sock_exists_after_kill": stale_sock, "stale_token_exists_after_kill": stale_tok}


def brief_artifact_list(resp):
    r = compact(resp)
    if not isinstance(r, dict):
        return r
    arts = r.get("artifacts", [])
    return {"ok": r.get("ok"), "error": r.get("error"), "code": r.get("code"),
            "count": len(arts), "revs": [a.get("revision") for a in arts],
            "anchor_mac": r.get("anchor_mac")}


def main():
    print("META kernel=/mnt/kira1/build/wright-sde/cargo/release/wright-kerneld")

    # -------------------- SIGKILL mid-write --------------------
    for attempt in range(1, 5):
        k = TempKernel(f"kill9-{attempt}")
        try:
            k.start()
            ws = make_workspace(k.root, "ws")
            base = compact(k.call("oss_kinematic_rebalance", workspace_root=str(ws)))
            base_art = compact(k.call("artifact_upsert", workspace_root=str(ws), artifact_id="base", kind="plan",
                                      title="base", content_md="base", request_review=False))
            print(f"KILL9_{attempt}_BASELINE: " + json.dumps({
                "kin_ok": base.get("ok"), "artifact_ok": base_art.get("ok")}, sort_keys=True))
            content = "K" * 200_000
            results = {"ok": 0, "err": []}
            stop = threading.Event()

            def writer():
                while not stop.is_set() and results["ok"] < 200:
                    try:
                        r = k.call("artifact_upsert", workspace_root=str(ws), artifact_id="a1",
                                   kind="plan", title="big", content_md=content, request_review=False)
                        if r.get("ok"):
                            results["ok"] += 1
                        else:
                            results["err"].append(str(r)[:120])
                            break
                    except Exception as e:
                        results["err"].append(f"{type(e).__name__}: {e}"[:160])
                        break

            t = threading.Thread(target=writer, daemon=True)
            t.start()
            time.sleep(random.uniform(0.004, 0.02))
            kill_ts = time.time()
            k.kill9()
            stop.set()
            t.join(timeout=3)
            stale = clear_stale_sock_token(k)
            # restart same temp root/socket/db; no state deletion.
            k.start()
            ar = brief_artifact_list(k.call("artifact_list", workspace_root=str(ws)))
            kin = compact(k.call("oss_kinematic_ledger_list", workspace_root=str(ws), limit=5))
            wp = list((ws / ".wright").iterdir())
            temps = [p.name for p in wp if ".tmp" in p.name or p.name.startswith(".m25")]
            print(f"KILL9_{attempt}_RESULT: " + json.dumps({
                "client_ok_writes": results["ok"], "client_errors": results["err"][-2:],
                "restart_alive": k.alive(), "artifact_list": ar,
                "kin_list": {"ok": kin.get("ok"), "error": kin.get("error"), "records": len(kin.get("records", []))},
                "leftover_temp_files": temps,
                "wright_files": sorted(p.name for p in wp),
                **stale,
            }, sort_keys=True))
            k.stop()
        finally:
            if k.alive():
                k.kill9()

    # -------------------- RLIMIT_FSIZE on journal write --------------------
    for lim in (4096, 100):
        k = TempKernel(f"fsize-{lim}")
        try:
            k.start()
            ws = make_workspace(k.root, "ws")
            show_pre = compact(k.call("oss_kinematic_rebalance", workspace_root=str(ws)))
            print(f"FSIZE_{lim}_BASELINE: " + json.dumps({"ok": show_pre.get("ok")}, sort_keys=True))
            cur = resource.prlimit(k.proc.pid, resource.RLIMIT_FSIZE)
            resource.prlimit(k.proc.pid, resource.RLIMIT_FSIZE, (lim, lim))
            got = resource.prlimit(k.proc.pid, resource.RLIMIT_FSIZE)
            print(f"FSIZE_{lim}_SET: " + json.dumps({"before": cur, "after": got, "pid": k.proc.pid}))
            exc = None
            resp = None
            try:
                resp = k.call("oss_kinematic_rebalance", workspace_root=str(ws), active_background_jobs=1)
            except Exception as e:
                exc = f"{type(e).__name__}: {e}"[:300]
            time.sleep(0.1)
            rc = k.proc.poll()
            stderr = k.stderr_text()[-600:]
            print(f"FSIZE_{lim}_WRITE: " + json.dumps({
                "response": compact(resp) if resp else None, "exception": exc,
                "daemon_poll_rc": rc, "daemon_alive": k.alive(), "stderr": stderr,
            }, sort_keys=True))
            # restart without limit on same state
            if k.alive():
                k.stop()
            else:
                clear_stale_sock_token(k)
            k.start()
            rec = compact(k.call("oss_kinematic_ledger_list", workspace_root=str(ws), limit=5))
            print(f"FSIZE_{lim}_RESTART_READ: " + json.dumps({
                "ok": rec.get("ok"), "error": rec.get("error"), "code": rec.get("code"),
                "total_executions": rec.get("total_executions"),
                "records": [{"status": r.get("status"), "detail": r.get("detail", "")[:40]} for r in rec.get("records", [])],
            }, sort_keys=True))
            k.stop()
        finally:
            if k.alive():
                k.kill9()

    # -------------------- RLIMIT_FSIZE on audit append --------------------
    k = TempKernel("fsize-audit")
    try:
        k.start()
        r0 = compact(k.call("rde_audit_log", limit=2))
        s0 = k.audit_log.stat().st_size
        lim = s0 + 10
        cur = resource.prlimit(k.proc.pid, resource.RLIMIT_FSIZE)
        resource.prlimit(k.proc.pid, resource.RLIMIT_FSIZE, (lim, lim))
        print("FSIZE_AUDIT_BEFORE:", json.dumps({
            "audit_size": s0, "limit": lim, "rlimit_before": cur, "chain_valid": r0.get("chain_valid"),
            "last_seqs": [e.get("seq") for e in r0.get("events", [])],
        }, sort_keys=True))
        exc = None
        r1 = None
        try:
            r1 = compact(k.call("rde_audit_log", limit=2))
        except Exception as e:
            exc = f"{type(e).__name__}: {e}"[:300]
        time.sleep(0.1)
        after_size = k.audit_log.stat().st_size
        print("FSIZE_AUDIT_AFTER_WRITE:", json.dumps({
            "response": r1, "exception": exc, "daemon_poll_rc": k.proc.poll(),
            "daemon_alive": k.alive(), "audit_size": after_size,
            "stderr": k.stderr_text()[-600:],
        }, sort_keys=True))
        if k.alive():
            k.stop()
        else:
            clear_stale_sock_token(k)
        k.start()
        r2 = compact(k.call("rde_audit_log", limit=4))
        print("FSIZE_AUDIT_RESTART:", json.dumps({
            "alive": k.alive(), "chain_valid": r2.get("chain_valid"),
            "event_seqs": [e.get("seq") for e in r2.get("events", [])],
            "audit_size": k.audit_log.stat().st_size,
        }, sort_keys=True))
        k.stop()
    finally:
        if k.alive():
            k.kill9()


if __name__ == "__main__":
    main()
