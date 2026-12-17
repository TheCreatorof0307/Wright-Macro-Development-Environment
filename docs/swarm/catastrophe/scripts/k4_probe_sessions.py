#!/usr/bin/env python3
"""K4 Probe 2d: unbounded session registry via rde_session_open + rde_list_sessions growth."""
import os
import sys
import time

sys.path.insert(0, os.path.dirname(__file__))
from k4_common import *  # noqa: F401,F403


def main():
    paths = make_sandbox("sessions")
    proc, token = start_kerneld(paths)
    print("ready", bool(token), proc_stats(proc), flush=True)
    ctl = connect(paths["sock"], timeout=15)
    ap = paths["sock"] + ".audit.jsonl"
    t0 = time.time()
    ok = fails = 0
    for i in range(5000):
        r = rpc(ctl, token, "rde_session_open", {"actor_id": "obs", "role": "ReadOnlyObserver", "requested_tier": 0, "label": "spam"}, timeout=10)
        if r.get("ok"):
            ok += 1
        else:
            fails += 1
        if i == 0 or i == 99 or i == 999 or i == 4999:
            st = proc_stats(proc)
            print(f"progress i={i+1} ok={ok} fails={fails} dt={time.time()-t0:.2f}s RSS={st.get('VmRSS')} VmSize={st.get('VmSize')} audit_bytes={os.path.getsize(ap) if os.path.exists(ap) else -1}", flush=True)
    st = proc_stats(proc)
    print(f"session_open_5000 dt={time.time()-t0:.2f}s ok={ok} fails={fails} stats={st} audit_bytes={os.path.getsize(ap)}", flush=True)
    rl = rpc(ctl, token, "rde_list_sessions", {}, timeout=20)
    print("list_sessions ok=", rl.get("ok"), "count=", len(rl.get("sessions", [])), flush=True)
    ctl.close()
    print("stderr", repr(tail_file(paths["stderr"], 400)), flush=True)
    stop_proc(proc)
    return 0


if __name__ == "__main__":
    sys.exit(main())
