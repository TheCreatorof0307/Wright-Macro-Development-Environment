#!/usr/bin/env python3
"""K4 Probe 1b: characterize completed-job eventfd retention and low-NOFILE job starvation."""
import os
import sys
import time

sys.path.insert(0, os.path.dirname(__file__))
from k4_common import *  # noqa: F401,F403


def fd_kinds(pid: int):
    kinds = {}
    for name in os.listdir(f"/proc/{pid}/fd"):
        try:
            tgt = os.readlink(f"/proc/{pid}/fd/{name}")
        except OSError:
            continue
        key = "eventfd" if "eventfd" in tgt else ("socket" if "socket" in tgt else ("pipe" if "pipe" in tgt else ("pty" if "/dev/pts" in tgt else tgt.split("/")[-1])))
        kinds[key] = kinds.get(key, 0) + 1
    return kinds


def main():
    paths = make_sandbox("fdret")
    proc, token = start_kerneld(paths, nofile=1024)
    print(f"ready={bool(token)} base_stats={proc_stats(proc)} fd_kinds={fd_kinds(proc.pid)}", flush=True)
    ctl = connect(paths["sock"], timeout=2.0)
    base = proc_stats(proc)["fds"]
    print(f"baseline_with_ctl_conn={base}", flush=True)
    counts = []
    for i in range(70):
        r = rpc(ctl, token, "shell_spawn", {"cols": 80, "rows": 24, "cwd": paths["ws"]}, timeout=4.0)
        if not r.get("ok"):
            print(f"spawn#{i} failed: {short(r, 300)}", flush=True)
            break
        jid = r["job_id"]
        c = rpc(ctl, token, "job_cancel", {"job_id": jid, "force": True}, timeout=4.0)
        if not c.get("ok"):
            print(f"cancel#{i} failed: {short(c, 300)}", flush=True)
            break
        fds = proc_stats(proc)["fds"]
        counts.append(fds)
        if i < 12 or i % 10 == 9 or i >= 60:
            fk = fd_kinds(proc.pid)
            print(f"after_job#{i+1} fds={fds} eventfd={fk.get('eventfd',0)} sched_fd={fk.get('sched',0)} delta_vs_baseline={fds - base}", flush=True)
    print(f"fd_series_first12={counts[:12]} last10={counts[-10:]} max={max(counts) if counts else None}", flush=True)
    # List jobs states
    lj = rpc(ctl, token, "job_list", {}, timeout=4.0)
    jobs = lj.get("jobs", []) if isinstance(lj, dict) else []
    print(f"job_list_count={len(jobs)} states={sorted(set(j.get('state') for j in jobs))}", flush=True)
    # Now spawn a new job; should still work at nofile=1024.
    r = rpc(ctl, token, "shell_spawn", {"cols": 80, "rows": 24, "cwd": paths["ws"]}, timeout=4.0)
    print(f"post_retention_spawn ok={r.get('ok')} code={r.get('code')}", flush=True)
    if r.get("ok"):
        rpc(ctl, token, "job_cancel", {"job_id": r["job_id"], "force": True}, timeout=4.0)
    ctl.close()
    print(f"final_stats={proc_stats(proc)}", flush=True)
    rc = stop_proc(proc)
    print(f"kerneld_exit={rc} sandbox={paths['base']}", flush=True)


if __name__ == "__main__":
    sys.exit(main())
