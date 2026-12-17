#!/usr/bin/env python3
"""P3: Same-socket pipelined job_write ordering under 2 fast-lane workers."""
from __future__ import annotations

import json
import os
import re
import sys
import time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from k6_common import KernelSandbox, RpcClient


def main():
    sb = KernelSandbox("p3order").start()
    sb.make_workspace_files()
    rep = {"sandbox": sb.base, "rounds": []}
    try:
        c = RpcClient(sb.sock, timeout=6.0)
        c.call("set_workspace_root", {"workspace_root": sb.ws})
        N = 120
        for rnd in range(5):
            sp = c.call("job_spawn", {"name_or_path": "/usr/bin/cat", "args": [], "cwd": sb.ws,
                                      "use_pty": False, "cols": 80, "rows": 24}, timeout=5.0)
            if not sp.get("ok"):
                rep["rounds"].append({"round": rnd, "spawn_error": sp.get("error")})
                break
            jid = sp["job_id"]
            rids = []
            for i in range(N):
                rids.append(c.send("job_write", {"job_id": jid, "data": f"T{i:03d}\n"}))
            acks = {}
            end = time.time() + 10.0
            while len(acks) < N and time.time() < end:
                r = c.recv(timeout=3.0)
                rid = r.get("request_id")
                if rid in rids:
                    acks[rid] = (r.get("ok"), r.get("bytes_written"))
            time.sleep(0.15)
            rd = c.call("job_read", {"job_id": jid, "since_offset": 0, "max_bytes": 262144}, timeout=4.0)
            raw = rd.get("raw_data") or b""
            if isinstance(raw, str):
                raw = raw.encode()
            text = raw.decode(errors="replace")
            toks = re.findall(r"T(\d{3})", text)
            exp = [f"{i:03d}" for i in range(N)]
            inversions = [(i, toks[i], exp[i]) for i in range(min(len(toks), len(exp))) if toks[i] != exp[i]]
            rep["rounds"].append({
                "round": rnd,
                "job_id": jid,
                "acks": len(acks),
                "acks_all_ok": all(v[0] for v in acks.values()),
                "written_sum": sum(v[1] or 0 for v in acks.values()),
                "read_bytes": len(raw),
                "tokens_seen": len(toks),
                "ordered": toks == exp,
                "first_inversion": inversions[0] if inversions else None,
                "inversions_count": len(inversions),
                "sample_tokens": "".join(toks[:12]),
            })
            c.call("job_cancel", {"job_id": jid, "force": True}, timeout=3.0)
        rep["daemon_alive"] = bool(sb.proc and sb.proc.poll() is None)
        rep["daemon_stderr_bytes"] = len(sb.read_err())
        c.close()
    finally:
        sb.stop()
    print(json.dumps(rep, indent=2, sort_keys=True))


if __name__ == "__main__":
    main()
