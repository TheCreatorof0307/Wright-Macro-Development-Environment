#!/usr/bin/env python3
"""K4 Probe 3c: hit runtime EFBIG in kinematic/flight stores; test partial first-DB creation."""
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


def restart_probe(paths, method, params):
    p2 = dict(paths)
    p2["sock"] = os.path.join(paths["run"], "wright-sde-restart.sock")
    p2["token"] = p2["sock"] + ".token"
    p2["stdout"] = os.path.join(paths["base"], "kerneld2.out")
    p2["stderr"] = os.path.join(paths["base"], "kerneld2.err")
    proc2, token2 = start_kerneld(p2)
    print(f"  restart_ready={bool(token2)} stats={proc_stats(proc2)}", flush=True)
    if token2:
        c2 = connect(p2["sock"], timeout=2.0)
        r = call_try(c2, token2, method, params)
        print(f"  restart_{method} -> {short(r, 500)}", flush=True)
        c2.close()
    print("  restart_stderr=" + tail_file(p2["stderr"], 800).replace("\n", "\\n"), flush=True)
    stop_proc(proc2)


def case_kinematic_error():
    fsize = 256 * 1024
    paths = make_sandbox("fsize-kin-err")
    proc, token = start_kerneld(paths, fsize=fsize, ignore_xfsz=True)
    print(f"\n=== kinematic runtime EFBIG fsize={fsize} ready={bool(token)} ===", flush=True)
    ctl = connect(paths["sock"], timeout=3.0)
    ok_records = 0
    for i in range(1, 1500):
        r = call_try(ctl, token, "oss_kinematic_rebalance", {"workspace_root": paths["ws"], "active_background_jobs": 0}, timeout=10.0)
        if "ledger_error" in r:
            print(f"  first_ledger_error_at_call={i} ok={r.get('ok')} ledger_error={str(r.get('ledger_error'))[:240]!r} alive={proc_stats(proc)['alive']} files={list_wright_files(paths['ws'])}", flush=True)
            break
        if r.get("ok"):
            ok_records += 1
        else:
            print(f"  call#{i} ok=False err={str(r.get('error'))[:200]!r} files={list_wright_files(paths['ws'])}", flush=True)
            break
        if i % 200 == 0:
            print(f"  progress i={i} ok_records={ok_records} files={list_wright_files(paths['ws'])}", flush=True)
    # After first ledger error, call again to observe sticky failure / same ok:true+ledger_error semantics.
    r2 = call_try(ctl, token, "oss_kinematic_rebalance", {"workspace_root": paths["ws"], "active_background_jobs": 0}, timeout=10.0)
    print(f"  post_error_call ok={r2.get('ok')} ledger_error={str(r2.get('ledger_error'))[:240]!r}", flush=True)
    rl = call_try(ctl, token, "oss_kinematic_ledger_list", {"workspace_root": paths["ws"], "limit": 3}, timeout=10.0)
    print(f"  live_list ok={rl.get('ok')} total={rl.get('total_executions')} err={str(rl.get('error'))[:240]!r} exc={rl.get('_exc')!r}", flush=True)
    ctl.close()
    stop_proc(proc)
    print(f"  ok_records={ok_records} files={list_wright_files(paths['ws'])}", flush=True)
    restart_probe(paths, "oss_kinematic_ledger_list", {"workspace_root": paths["ws"], "limit": 3})


def case_flight_checkpoint_error():
    fsize = 256 * 1024
    paths = make_sandbox("fsize-flight-cp")
    proc, token = start_kerneld(paths, fsize=fsize, ignore_xfsz=True)
    print(f"\n=== flight checkpoint runtime EFBIG fsize={fsize} ready={bool(token)} ===", flush=True)
    ctl = connect(paths["sock"], timeout=3.0)
    # seed one run event
    r0 = call_try(ctl, token, "flight_record_event", {"workspace_root": paths["ws"], "run_id": "run-cp", "stage": "build", "input_blake3": "a" * 64, "output_blake3": "b" * 64, "exit_code": 0}, timeout=10.0)
    print(f"  seed_event ok={r0.get('ok')} err={str(r0.get('error'))[:160]!r}", flush=True)
    tasks = [f"task{i:04d}" for i in range(200)]
    ok_saves = 0
    for i in range(1, 200):
        r = call_try(ctl, token, "flight_checkpoint_save", {"workspace_root": paths["ws"], "checkpoint_id": f"cp{i:04d}", "run_id": "run-cp", "active_stage": "build", "pending_tasks": tasks, "owner_pid": 12345}, timeout=10.0)
        if r.get("ok"):
            ok_saves += 1
        else:
            print(f"  first_error_call={i} ok=False err={str(r.get('error'))[:240]!r} exc={r.get('_exc')!r} alive={proc_stats(proc)['alive']} files={list_wright_files(paths['ws'])}", flush=True)
            break
        if i % 20 == 0:
            print(f"  progress saves={i} files={list_wright_files(paths['ws'])}", flush=True)
    rl = call_try(ctl, token, "flight_list_runs", {"workspace_root": paths["ws"]}, timeout=10.0)
    print(f"  live_list_runs ok={rl.get('ok')} data={short(rl, 260)}", flush=True)
    ctl.close()
    stop_proc(proc)
    print(f"  ok_saves={ok_saves} files={list_wright_files(paths['ws'])}", flush=True)
    restart_probe(paths, "flight_list_runs", {"workspace_root": paths["ws"]})
    restart_probe(paths, "flight_replay_run", {"workspace_root": paths["ws"], "run_id": "run-cp"})


def case_partial_first_db():
    for fsize in (128, 512):
        paths = make_sandbox(f"fsize-partial-{fsize}")
        proc, token = start_kerneld(paths, fsize=fsize, ignore_xfsz=True)
        print(f"\n=== partial first DB fsize={fsize} ready={bool(token)} startup_stderr={tail_file(paths['stderr'], 200).strip()!r} ===", flush=True)
        ctl = connect(paths["sock"], timeout=3.0)
        r = call_try(ctl, token, "artifact_upsert", {"workspace_root": paths["ws"], "artifact_id": "art-1", "kind": "PLAN", "title": "Plan", "content_md": "hello"}, timeout=8.0)
        print(f"  first_upsert ok={r.get('ok')} err={str(r.get('error'))[:200]!r} exc={r.get('_exc')!r} alive={proc_stats(proc)['alive']} files={list_wright_files(paths['ws'])}", flush=True)
        # Try list on same live daemon.
        rl = call_try(ctl, token, "artifact_list", {"workspace_root": paths["ws"]}, timeout=8.0)
        print(f"  live_list ok={rl.get('ok')} err={str(rl.get('error'))[:200]!r} exc={rl.get('_exc')!r} files={list_wright_files(paths['ws'])}", flush=True)
        ctl.close()
        stop_proc(proc)
        restart_probe(paths, "artifact_list", {"workspace_root": paths["ws"]})


def main():
    case_kinematic_error()
    case_flight_checkpoint_error()
    case_partial_first_db()
    return 0


if __name__ == "__main__":
    sys.exit(main())
