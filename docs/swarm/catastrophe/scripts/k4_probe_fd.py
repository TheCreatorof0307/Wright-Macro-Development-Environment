#!/usr/bin/env python3
"""K4 Probe 1: FD exhaustion against temp kerneld with low RLIMIT_NOFILE + fd-leak checks."""
import os
import socket
import sys
import time

sys.path.insert(0, os.path.dirname(__file__))
from k4_common import *  # noqa: F401,F403


def cpu_ticks(pid: int):
    try:
        with open(f"/proc/{pid}/stat", "r") as f:
            parts = f.read().split()
        # fields 14/15 (1-based) are utime/stime -> indices 13/14 after comm split handling
        # comm may contain spaces; use rsplit after last ')'
        tail = f.read() if False else None
        with open(f"/proc/{pid}/stat", "r") as f2:
            s = f2.read()
        idx = s.rfind(")")
        fields = s[idx + 2 :].split()
        utime = int(fields[11])
        stime = int(fields[12])
        return utime + stime
    except Exception:  # noqa: BLE001
        return None


def read_cpu_ticks(pid: int):
    with open(f"/proc/{pid}/stat", "r") as f:
        s = f.read()
    idx = s.rfind(")")
    fields = s[idx + 2 :].split()
    return int(fields[11]) + int(fields[12])


def probe_low_nofile(nofile: int):
    paths = make_sandbox(f"fd{nofile}")
    proc, token = start_kerneld(paths, nofile=nofile)
    print(f"\n=== nofile={nofile} ready={bool(token)} stats={proc_stats(proc)} ===", flush=True)
    if not token:
        print("startup stderr:", tail_file(paths["stderr"], 1500), flush=True)
        stop_proc(proc)
        return
    base_fds = proc_stats(proc)["fds"]
    conns = []
    errors = []
    for i in range(nofile + 20):
        try:
            conns.append(connect(paths["sock"], timeout=0.5))
        except Exception as e:  # noqa: BLE001
            errors.append(f"{type(e).__name__}:{e}")
    print(f"opened_connections={len(conns)} errors={len(errors)} first_err={errors[:2]} fds={proc_stats(proc)['fds']} alive={proc_stats(proc)['alive']}", flush=True)

    # Measure kernel CPU burn for 1.0 s while fd table is exhausted.
    t0 = read_cpu_ticks(proc.pid)
    time.sleep(1.0)
    t1 = read_cpu_ticks(proc.pid)
    print(f"cpu_ticks_delta_over_1s_with_exhausted_fds={t1 - t0} (100 ticks = 1 CPU-second)", flush=True)

    # Fresh RPC under exhaustion.
    t0 = time.time()
    try:
        s = connect(paths["sock"], timeout=0.5)
        r = rpc(s, token, "ping", timeout=1.5)
        print(f"new_conn_ping_under_exhaustion ok={r.get('ok')} dt={time.time()-t0:.3f}s", flush=True)
        s.close()
    except Exception as e:  # noqa: BLE001
        print(f"new_conn_ping_under_exhaustion EXC {type(e).__name__}: {e} dt={time.time()-t0:.3f}s", flush=True)

    # Close burst connections; wait and probe recovery.
    for c in conns:
        try:
            c.close()
        except OSError:
            pass
    time.sleep(0.6)
    st = proc_stats(proc)
    print(f"after_close fds={st['fds']} baseline_fds={base_fds} alive={st['alive']} rc={st['rc']}", flush=True)
    t0 = read_cpu_ticks(proc.pid)
    time.sleep(0.3)
    t1 = read_cpu_ticks(proc.pid)
    print(f"cpu_ticks_delta_0.3s_after_recovery={t1 - t0}", flush=True)
    try:
        s = connect(paths["sock"], timeout=1.0)
        r = rpc(s, token, "ping", timeout=2.0)
        print(f"recovery_ping ok={r.get('ok')} version={r.get('version')} fd_count={proc_stats(proc)['fds']}", flush=True)
        s.close()
    except Exception as e:  # noqa: BLE001
        print(f"recovery_ping EXC {type(e).__name__}: {e}", flush=True)

    # PTY/job spawning under low fd limit (or normal) + cancel cleanup.
    try:
        ctl = connect(paths["sock"], timeout=1.0)
        jobs = []
        for i in range(10):
            r = rpc(ctl, token, "shell_spawn", {"cols": 80, "rows": 24, "cwd": paths["ws"]}, timeout=3.0)
            print(f"spawn#{i} ok={r.get('ok')} code={r.get('code')} err={r.get('error')!r} job_id={r.get('job_id')} job_err={r.get('job_err')} fds={proc_stats(proc)['fds']}", flush=True)
            if r.get("ok"):
                jobs.append(r.get("job_id"))
        for jid in jobs:
            r = rpc(ctl, token, "job_cancel", {"job_id": jid, "force": True}, timeout=3.0)
        time.sleep(0.4)
        print(f"after_spawn_cancel jobs={len(jobs)} fds={proc_stats(proc)['fds']} baseline_fds={base_fds}", flush=True)
        # Repeated spawn/cancel for fd leak check
        before = proc_stats(proc)["fds"]
        for i in range(8):
            r = rpc(ctl, token, "shell_spawn", {"cols": 80, "rows": 24, "cwd": paths["ws"]}, timeout=3.0)
            if r.get("ok"):
                rpc(ctl, token, "job_cancel", {"job_id": r.get("job_id"), "force": True}, timeout=3.0)
            else:
                print(f"  leak-loop spawn#{i} failed code={r.get('code')} err={r.get('error')!r}", flush=True)
        time.sleep(0.4)
        after = proc_stats(proc)["fds"]
        print(f"fd_leak_check_spawn_cancel_8x before={before} after={after}", flush=True)
        ctl.close()
    except Exception as e:  # noqa: BLE001
        print(f"job_probe EXC {type(e).__name__}: {e}", flush=True)

    # Connection churn leak check.
    try:
        before = proc_stats(proc)["fds"]
        fails = 0
        for i in range(120):
            try:
                s = connect(paths["sock"], timeout=0.5)
                s.close()
            except Exception:  # noqa: BLE001
                fails += 1
        time.sleep(0.3)
        after = proc_stats(proc)["fds"]
        s = connect(paths["sock"], timeout=1.0)
        r = rpc(s, token, "ping", timeout=2.0)
        s.close()
        print(f"conn_churn_120 fails={fails} fds_before={before} fds_after={after} ping_ok={r.get('ok')}", flush=True)
    except Exception as e:  # noqa: BLE001
        print(f"conn_churn EXC {type(e).__name__}: {e}", flush=True)

    print("stderr_tail=" + tail_file(paths["stderr"], 1200).replace("\n", "\\n"), flush=True)
    rc = stop_proc(proc)
    print(f"kerneld_exit={rc} sandbox={paths['base']}", flush=True)


def main():
    for n in (32, 64, 128):
        probe_low_nofile(n)
    return 0


if __name__ == "__main__":
    sys.exit(main())
