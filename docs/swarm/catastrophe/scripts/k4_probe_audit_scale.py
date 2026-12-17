#!/usr/bin/env python3
"""K4 Probe 3g: 100k-entry valid audit journal growth + first-RPC readiness latency after replay."""
import os
import shutil
import sys
import time

sys.path.insert(0, os.path.dirname(__file__))
from k4_common import *  # noqa: F401,F403


def main():
    paths = make_sandbox("audit100k")
    proc, token = start_kerneld(paths)
    ap = paths["sock"] + ".audit.jsonl"
    ctl = connect(paths["sock"], timeout=10)
    t0 = time.time()
    for i in range(100000):
        rpc(ctl, "invalid-token", "ping", {}, request_id=i, timeout=10)
    dt = time.time() - t0
    size = os.path.getsize(ap)
    print(f"generated=100000 dt={dt:.2f}s audit_bytes={size} MiB={size/1048576:.2f} bytes_per_event={size/100000:.1f}", flush=True)
    rl = rpc(ctl, token, "rde_audit_log", {"limit": 4096}, timeout=20)
    evs = rl.get("events", [])
    print(f"live ok={rl.get('ok')} events={len(evs)} chain_valid={rl.get('chain_valid')} policy_blocked_total={rl.get('policy_blocked_total')} first_seq={evs[0].get('seq') if evs else None} last_seq={evs[-1].get('seq') if evs else None}", flush=True)
    ctl.close()
    stop_proc(proc)

    p2 = dict(paths)
    p2["sock"] = os.path.join(paths["run"], "restart.sock")
    p2["token"] = p2["sock"] + ".token"
    p2["stdout"] = os.path.join(paths["base"], "k2.out")
    p2["stderr"] = os.path.join(paths["base"], "k2.err")
    shutil.copyfile(ap, p2["sock"] + ".audit.jsonl")
    # Measure from spawn to token availability and to first successful RPC.
    t0 = time.time()
    proc2, tok2 = start_kerneld(p2, ready_timeout=30.0)
    t_token = time.time() - t0
    print(f"restart spawn->token={t_token:.3f}s ready={bool(tok2)} stats={proc_stats(proc2)}", flush=True)
    if tok2:
        c2 = connect(p2["sock"], timeout=30)
        r = rpc(c2, tok2, "ping", timeout=30)
        t_ping = time.time() - t0
        print(f"restart spawn->first_ping={t_ping:.3f}s ping_ok={r.get('ok')}", flush=True)
        rl2 = rpc(c2, tok2, "rde_audit_log", {"limit": 1}, timeout=30)
        evs2 = rl2.get("events", [])
        print(f"restart_audit ok={rl2.get('ok')} chain_valid={rl2.get('chain_valid')} last_seq={evs2[-1].get('seq') if evs2 else None} policy_blocked_total={rl2.get('policy_blocked_total')}", flush=True)
        c2.close()
    print("restart_stderr", repr(tail_file(p2["stderr"], 500)), flush=True)
    stop_proc(proc2)
    return 0


if __name__ == "__main__":
    sys.exit(main())
