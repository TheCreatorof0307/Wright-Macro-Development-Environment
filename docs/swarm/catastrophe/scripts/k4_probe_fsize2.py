#!/usr/bin/env python3
"""K4 Probe 3b: RLIMIT_FSIZE boundary, runtime SIGXFSZ crash, and fail-closed recovery."""
import os
import sys
import time

sys.path.insert(0, os.path.dirname(__file__))
from k4_common import *  # noqa: F401,F403


def list_wright_files(ws: str):
    out = []
    root = os.path.join(ws, ".wright")
    if not os.path.isdir(root):
        return out
    for dirpath, _dirs, files in os.walk(root):
        for fn in sorted(files):
            p = os.path.join(dirpath, fn)
            try:
                out.append(f"{os.path.relpath(p, ws)}:{os.stat(p).st_size}")
            except OSError as e:
                out.append(f"{os.path.relpath(p, ws)}:ERR:{e}")
    return out


def call_try(conn, token, method, params, timeout=8.0):
    try:
        return rpc(conn, token, method, params, timeout=timeout)
    except Exception as e:  # noqa: BLE001
        return {"_exc": f"{type(e).__name__}: {e}"}


def restart_and_probe(paths, ws, method, params):
    p2 = dict(paths)
    p2["sock"] = os.path.join(paths["run"], "wright-sde-restart.sock")
    p2["token"] = p2["sock"] + ".token"
    p2["stdout"] = os.path.join(paths["base"], "kerneld2.out")
    p2["stderr"] = os.path.join(paths["base"], "kerneld2.err")
    proc2, token2 = start_kerneld(p2)
    print(f"  restart_ready={bool(token2)} stats={proc_stats(proc2)}", flush=True)
    if token2:
        s = connect(p2["sock"], timeout=2.0)
        r = call_try(s, token2, method, params)
        print(f"  restart_{method} -> {short(r, 400)}", flush=True)
        s.close()
    print("  restart_stderr=" + tail_file(p2["stderr"], 800).replace("\n", "\\n"), flush=True)
    stop_proc(proc2)
    return


def case_startup_threshold():
    for fsize in (4 * 1024 * 1024 - 1, 4 * 1024 * 1024):
        paths = make_sandbox(f"fsize-thr-{fsize}")
        proc, token = start_kerneld(paths, fsize=fsize, ready_timeout=3.0)
        time.sleep(0.2)
        st = proc_stats(proc)
        print(f"[startup threshold] fsize={fsize} ready={bool(token)} alive={st['alive']} rc={st['rc']} stderr={tail_file(paths['stderr'], 400).strip()!r}", flush=True)
        stop_proc(proc)


def case_artifact_runtime_sigxfsz():
    fsize = 5 * 1024 * 1024
    paths = make_sandbox("fsize-art5m")
    proc, token = start_kerneld(paths, fsize=fsize)
    print(f"\n=== artifact runtime SIGXFSZ fsize={fsize} ready={bool(token)} stats={proc_stats(proc)} ===", flush=True)
    if not token:
        print("stderr=" + tail_file(paths["stderr"], 1000), flush=True)
        stop_proc(proc)
        return
    ctl = connect(paths["sock"], timeout=3.0)
    content = "C" * (200 * 1024)
    ok_count = 0
    last = None
    for i in range(1, 41):
        r = call_try(
            ctl,
            token,
            "artifact_upsert",
            {
                "workspace_root": paths["ws"],
                "artifact_id": f"art-{i}",
                "kind": "PLAN",
                "title": f"Plan {i}",
                "content_md": content,
            },
            timeout=10.0,
        )
        st = proc_stats(proc)
        if i <= 2 or i % 5 == 0 or not r.get("ok") or not st["alive"]:
            print(f"  upsert#{i} ok={r.get('ok')} rev={r.get('revision')} err={str(r.get('error'))[:180]!r} exc={r.get('_exc')!r} alive={st['alive']} rc={st['rc']}", flush=True)
        if r.get("ok"):
            ok_count += 1
            last = r
        if not st["alive"] or not r.get("ok"):
            break
    st = proc_stats(proc)
    print(f"  summary ok_count={ok_count} alive={st['alive']} rc={st['rc']} files={list_wright_files(paths['ws'])}", flush=True)
    print("  stderr=" + tail_file(paths["stderr"], 1200).replace("\n", "\\n"), flush=True)
    try:
        ctl.close()
    except OSError:
        pass
    stop_proc(proc)
    restart_and_probe(paths, paths["ws"], "artifact_list", {"workspace_root": paths["ws"]})


def case_artifact_ignore_small():
    fsize = 512 * 1024
    paths = make_sandbox("fsize-art512i")
    proc, token = start_kerneld(paths, fsize=fsize, ignore_xfsz=True)
    print(f"\n=== artifact ignored-SIGXFSZ fsize={fsize} ready={bool(token)} stats={proc_stats(proc)} ===", flush=True)
    print("  startup_stderr=" + tail_file(paths["stderr"], 400).replace("\n", "\\n"), flush=True)
    if not token:
        stop_proc(proc)
        return
    ctl = connect(paths["sock"], timeout=3.0)
    content = "D" * (200 * 1024)
    ok_count = 0
    for i in range(1, 12):
        r = call_try(
            ctl,
            token,
            "artifact_upsert",
            {"workspace_root": paths["ws"], "artifact_id": f"art-{i}", "kind": "PLAN", "title": f"Plan {i}", "content_md": content},
            timeout=10.0,
        )
        st = proc_stats(proc)
        print(f"  upsert#{i} ok={r.get('ok')} rev={r.get('revision')} err={str(r.get('error'))[:200]!r} alive={st['alive']} files={list_wright_files(paths['ws'])}", flush=True)
        if r.get("ok"):
            ok_count += 1
        else:
            # Probe read on SAME live daemon after write failure.
            rl = call_try(ctl, token, "artifact_list", {"workspace_root": paths["ws"]}, timeout=6.0)
            print(f"  live_after_fail_artifact_list ok={rl.get('ok')} count={len(rl.get('artifacts', [])) if isinstance(rl.get('artifacts'), list) else None} err={str(rl.get('error'))[:200]!r} exc={rl.get('_exc')!r}", flush=True)
            break
    print(f"  ok_count={ok_count} final_files={list_wright_files(paths['ws'])}", flush=True)
    try:
        ctl.close()
    except OSError:
        pass
    stop_proc(proc)
    restart_and_probe(paths, paths["ws"], "artifact_list", {"workspace_root": paths["ws"]})


def case_kinematic_ignore_small():
    fsize = 256 * 1024
    paths = make_sandbox("fsize-kin256i")
    proc, token = start_kerneld(paths, fsize=fsize, ignore_xfsz=True)
    print(f"\n=== kinematic ignored-SIGXFSZ fsize={fsize} ready={bool(token)} stats={proc_stats(proc)} ===", flush=True)
    print("  startup_stderr=" + tail_file(paths["stderr"], 400).replace("\n", "\\n"), flush=True)
    if not token:
        stop_proc(proc)
        return
    ctl = connect(paths["sock"], timeout=3.0)
    ok_records = 0
    last_ok = None
    for i in range(1, 400):
        r = call_try(ctl, token, "oss_kinematic_rebalance", {"workspace_root": paths["ws"], "active_background_jobs": 0}, timeout=8.0)
        has_ledger_err = "ledger_error" in r
        if has_ledger_err:
            print(f"  rebalance#{i} ok={r.get('ok')} ledger_error={str(r.get('ledger_error'))[:200]!r} alive={proc_stats(proc)['alive']} files={list_wright_files(paths['ws'])}", flush=True)
            break
        if r.get("ok"):
            ok_records += 1
            last_ok = r
        else:
            print(f"  rebalance#{i} ok=False err={str(r.get('error'))[:200]!r}", flush=True)
            break
        if i <= 2 or i % 25 == 0:
            print(f"  rebalance#{i} ok={r.get('ok')} posture={r.get('posture')} files={list_wright_files(paths['ws'])}", flush=True)
    print(f"  summary ok_records={ok_records} alive={proc_stats(proc)['alive']} files={list_wright_files(paths['ws'])}", flush=True)
    # Live read after error
    rl = call_try(ctl, token, "oss_kinematic_ledger_list", {"workspace_root": paths["ws"], "limit": 5}, timeout=8.0)
    print(f"  live_ledger_list ok={rl.get('ok')} total={rl.get('total_executions')} err={str(rl.get('error'))[:200]!r} exc={rl.get('_exc')!r}", flush=True)
    try:
        ctl.close()
    except OSError:
        pass
    stop_proc(proc)
    restart_and_probe(paths, paths["ws"], "oss_kinematic_ledger_list", {"workspace_root": paths["ws"], "limit": 5})


def case_flight_ignore_small():
    fsize = 256 * 1024
    paths = make_sandbox("fsize-flight256i")
    proc, token = start_kerneld(paths, fsize=fsize, ignore_xfsz=True)
    print(f"\n=== flight ignored-SIGXFSZ fsize={fsize} ready={bool(token)} stats={proc_stats(proc)} ===", flush=True)
    print("  startup_stderr=" + tail_file(paths["stderr"], 400).replace("\n", "\\n"), flush=True)
    if not token:
        stop_proc(proc)
        return
    ctl = connect(paths["sock"], timeout=3.0)
    in_h = "a" * 64
    out_h = "b" * 64
    ok_count = 0
    for i in range(1, 500):
        r = call_try(
            ctl,
            token,
            "flight_record_event",
            {"workspace_root": paths["ws"], "run_id": "run-1", "stage": "build", "input_blake3": in_h, "output_blake3": out_h, "exit_code": 0},
            timeout=8.0,
        )
        if r.get("ok"):
            ok_count += 1
        else:
            print(f"  event#{i} ok=False err={str(r.get('error'))[:200]!r} exc={r.get('_exc')!r} alive={proc_stats(proc)['alive']} files={list_wright_files(paths['ws'])}", flush=True)
            break
        if i <= 2 or i % 25 == 0:
            print(f"  event#{i} ok=True seq={r.get('seq')} files={list_wright_files(paths['ws'])}", flush=True)
    print(f"  summary ok_events={ok_count} alive={proc_stats(proc)['alive']} files={list_wright_files(paths['ws'])}", flush=True)
    # Live read after error
    rr = call_try(ctl, token, "flight_replay_run", {"workspace_root": paths["ws"], "run_id": "run-1"}, timeout=8.0)
    print(f"  live_replay ok={rr.get('ok')} events={rr.get('events_replayed')} chain={rr.get('chain_valid')} err={str(rr.get('error'))[:200]!r} exc={rr.get('_exc')!r}", flush=True)
    try:
        ctl.close()
    except OSError:
        pass
    stop_proc(proc)
    restart_and_probe(paths, paths["ws"], "flight_replay_run", {"workspace_root": paths["ws"], "run_id": "run-1"})


def main():
    case_startup_threshold()
    case_artifact_runtime_sigxfsz()
    case_artifact_ignore_small()
    case_kinematic_ignore_small()
    case_flight_ignore_small()
    return 0


if __name__ == "__main__":
    sys.exit(main())
