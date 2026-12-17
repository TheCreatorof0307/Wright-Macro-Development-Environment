#!/usr/bin/env python3
"""K4 Probe 5b: RPC lane backpressure saturation (heavy lane cap 32, fast lane cap 256)."""
import os
import sys
import time

sys.path.insert(0, os.path.dirname(__file__))
from k4_common import *  # noqa: F401,F403


def main():
    paths = make_sandbox("backpressure")
    wd = os.path.join(paths["ws"], "small.txt")
    with open(wd, "w") as f:
        f.write("hello world\n" * 50)
    proc, token = start_kerneld(paths)
    print("ready", bool(token), proc_stats(proc), flush=True)
    s = connect(paths["sock"], timeout=30)
    batch = b"".join(pack_frame({"method": "open_buffer", "session_token": token, "request_id": i, "params": {"path": "small.txt", "workspace_root": paths["ws"]}}) for i in range(100))
    t0 = time.time()
    s.sendall(batch)
    ok = busy = 0
    other = {}
    for i in range(100):
        try:
            r = recv_frame(s)
        except Exception as e:  # noqa: BLE001
            print("recv_exc at", i, type(e).__name__, e, flush=True)
            break
        if r.get("ok") is True:
            ok += 1
        elif r.get("code") == "BUSY_BACKPRESSURE":
            busy += 1
        else:
            k = r.get("code") or str(r.get("error"))
            other[k] = other.get(k, 0) + 1
    print(f"heavy_batch_100 dt={time.time()-t0:.3f}s ok={ok} busy={busy} other={other} alive={proc_stats(proc)}", flush=True)
    s.close()
    s = connect(paths["sock"], timeout=30)
    batch = b"".join(pack_frame({"method": "rde_audit_log", "session_token": token, "request_id": i, "params": {"limit": 1}}) for i in range(400))
    t0 = time.time()
    s.sendall(batch)
    ok = busy = 0
    other = {}
    for i in range(400):
        try:
            r = recv_frame(s)
        except Exception as e:  # noqa: BLE001
            print("fast recv_exc at", i, type(e).__name__, e, flush=True)
            break
        if r.get("ok") is True:
            ok += 1
        elif r.get("code") == "BUSY_BACKPRESSURE":
            busy += 1
        else:
            k = r.get("code") or str(r.get("error"))
            other[k] = other.get(k, 0) + 1
    print(f"fast_batch_400 dt={time.time()-t0:.3f}s ok={ok} busy={busy} other={other} alive={proc_stats(proc)}", flush=True)
    print("post_ping", short(rpc(s, token, "ping", timeout=3.0), 160), flush=True)
    s.close()
    print("stderr", repr(tail_file(paths["stderr"], 500)), flush=True)
    stop_proc(proc)
    return 0


if __name__ == "__main__":
    sys.exit(main())
