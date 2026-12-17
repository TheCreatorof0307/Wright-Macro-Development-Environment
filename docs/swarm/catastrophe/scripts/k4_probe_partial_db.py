#!/usr/bin/env python3
"""K4 Probe 3f: disk-full/EFBIG during first sealed-store creation leaves orphan DB + permanent lockout."""
import os
import sqlite3
import sys
import time

sys.path.insert(0, os.path.dirname(__file__))
from k4_common import *  # noqa: F401,F403


def files(ws):
    out = []
    root = os.path.join(ws, ".wright")
    if not os.path.isdir(root):
        return out
    for d, _dirs, fs in os.walk(root):
        for f in sorted(fs):
            p = os.path.join(d, f)
            out.append(f"{os.path.relpath(p, ws)}:{os.path.getsize(p)}")
    return out


def main():
    for fsize in (128, 1024, 4096):
        p = make_sandbox(f"fsize-p128-{fsize}")
        # Use DELETE journal on temp capabilities copy so startup does not need a 32 KiB WAL shm file.
        c = sqlite3.connect(p["db"])
        c.execute("PRAGMA journal_mode=DELETE")
        c.execute("UPDATE meta SET value=? WHERE key='last_indexed_epoch'", (str(int(time.time())),))
        c.commit()
        c.close()
        proc, token = start_kerneld(p, fsize=fsize, ignore_xfsz=True)
        print(f"=== fsize={fsize} ready={bool(token)} alive={proc_stats(proc)['alive']} rc={proc_stats(proc)['rc']} stderr={tail_file(p['stderr'], 400).strip()!r} ===", flush=True)
        if token:
            ctl = connect(p["sock"], timeout=3)
            try:
                r = rpc(ctl, token, "artifact_upsert", {"workspace_root": p["ws"], "artifact_id": "art-1", "kind": "PLAN", "title": "Plan", "content_md": "hello"}, timeout=8)
                print("  first_upsert", short(r, 300), "files=", files(p["ws"]), flush=True)
            except Exception as e:  # noqa: BLE001
                print("  first_upsert EXC", type(e).__name__, e, "files=", files(p["ws"]), flush=True)
            try:
                rl = rpc(ctl, token, "artifact_list", {"workspace_root": p["ws"]}, timeout=8)
                print("  live_list", short(rl, 300), "files=", files(p["ws"]), flush=True)
            except Exception as e:  # noqa: BLE001
                print("  live_list EXC", type(e).__name__, e, "files=", files(p["ws"]), flush=True)
            ctl.close()
            stop_proc(proc)
            p2 = dict(p)
            p2["sock"] = os.path.join(p["run"], "r.sock")
            p2["token"] = p2["sock"] + ".token"
            p2["stdout"] = os.path.join(p["base"], "k2.out")
            p2["stderr"] = os.path.join(p["base"], "k2.err")
            proc2, tok2 = start_kerneld(p2)
            print("  restart_ready", bool(tok2), "files_before=", files(p["ws"]), flush=True)
            if tok2:
                c2 = connect(p2["sock"], timeout=3)
                for m, params in [("artifact_list", {"workspace_root": p["ws"]}), ("artifact_upsert", {"workspace_root": p["ws"], "artifact_id": "art-2", "kind": "PLAN", "title": "Plan2", "content_md": "hi"})]:
                    rr = rpc(c2, tok2, m, params, timeout=8)
                    print(f"  restart_{m}", short(rr, 300), "files=", files(p["ws"]), flush=True)
                c2.close()
            stop_proc(proc2)
        else:
            stop_proc(proc)
    return 0


if __name__ == "__main__":
    sys.exit(main())
