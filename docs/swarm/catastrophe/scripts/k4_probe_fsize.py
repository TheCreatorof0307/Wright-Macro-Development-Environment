#!/usr/bin/env python3
"""K4 Probe 3: RLIMIT_FSIZE exhaustion on DB-writing RPCs + restart consistency."""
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
                st = os.stat(p)
                out.append(f"{os.path.relpath(p, ws)}:{st.st_size}")
            except OSError as e:
                out.append(f"{os.path.relpath(p, ws)}:ERR:{e}")
    return out


def call_try(conn, token, method, params, timeout=4.0):
    try:
        return rpc(conn, token, method, params, timeout=timeout)
    except Exception as e:  # noqa: BLE001
        return {"_exc": f"{type(e).__name__}: {e}"}


def probe_artifact_fsize(ignore_xfsz: bool, fsize: int = 64 * 1024):
    tag = "fsize-art-ign" if ignore_xfsz else "fsize-art-kill"
    paths = make_sandbox(tag)
    proc, token = start_kerneld(paths, fsize=fsize, ignore_xfsz=ignore_xfsz)
    print(f"\n=== {tag} fsize={fsize} ignore_xfsz={ignore_xfsz} ready={bool(token)} stats={proc_stats(proc)} ===", flush=True)
    if not token:
        print("startup_stderr=" + tail_file(paths["stderr"], 2000), flush=True)
        stop_proc(proc)
        return
    ctl = connect(paths["sock"], timeout=2.0)
    base = {"workspace_root": paths["ws"], "artifact_id": "art-1", "kind": "PLAN", "title": "Plan 1"}
    r1 = call_try(ctl, token, "artifact_upsert", {**base, "content_md": "small artifact content\n"}, timeout=8.0)
    print(f"small_artifact ok={r1.get('ok')} rev={r1.get('revision')} err={r1.get('error')!r} exc={r1.get('_exc')!r} alive={proc_stats(proc)['alive']} rc={proc_stats(proc)['rc']}", flush=True)
    print(f"files_after_small={list_wright_files(paths['ws'])}", flush=True)
    # 200 KiB content (under 256 KiB app cap) forces DB+WAL growth past 64 KiB RLIMIT_FSIZE.
    big = "B" * (200 * 1024)
    r2 = call_try(ctl, token, "artifact_upsert", {**base, "artifact_id": "art-2", "content_md": big}, timeout=10.0)
    st = proc_stats(proc)
    print(f"200KiB_artifact ok={r2.get('ok')} code={r2.get('code')} rev={r2.get('revision')} err={str(r2.get('error'))[:300]!r} exc={r2.get('_exc')!r} alive={st['alive']} rc={st['rc']} fds={st.get('fds')}", flush=True)
    if not st["alive"]:
        print(f"process_terminated_returncode={st['rc']} (negative = signal; -25 = SIGXFSZ)", flush=True)
    print(f"files_after_big={list_wright_files(paths['ws'])}", flush=True)
    print("stderr_tail=" + tail_file(paths["stderr"], 1500).replace("\n", "\\n"), flush=True)
    try:
        ctl.close()
    except OSError:
        pass
    if st["alive"]:
        # Try reading back to see whether failed txn leaked state.
        rl = call_try(ctl, token, "artifact_list", {"workspace_root": paths["ws"]}, timeout=5.0)
        print(f"artifact_list_after_error ok={rl.get('ok')} err={str(rl.get('error'))[:300]!r} exc={rl.get('_exc')!r}", flush=True)
        stop_proc(proc)
    else:
        stop_proc(proc)

    # Restart on same workspace with normal limits to test consistency/recovery.
    paths2 = dict(paths)
    paths2["sock"] = os.path.join(paths["run"], "wright-sde-restart.sock")
    paths2["token"] = paths2["sock"] + ".token"
    paths2["stdout"] = os.path.join(paths["base"], "kerneld2.out")
    paths2["stderr"] = os.path.join(paths["base"], "kerneld2.err")
    proc2, token2 = start_kerneld(paths2)
    print(f"restart_ready={bool(token2)} stats={proc_stats(proc2)}", flush=True)
    if token2:
        c2 = connect(paths2["sock"], timeout=2.0)
        rl = call_try(c2, token2, "artifact_list", {"workspace_root": paths["ws"]}, timeout=5.0)
        print(f"restart_artifact_list ok={rl.get('ok')} count={len(rl.get('artifacts', [])) if isinstance(rl.get('artifacts'), list) else None} err={str(rl.get('error'))[:300]!r} exc={rl.get('_exc')!r}", flush=True)
        rg = call_try(c2, token2, "artifact_get", {"workspace_root": paths["ws"], "artifact_id": "art-1"}, timeout=5.0)
        print(f"restart_artifact_get_art1 ok={rg.get('ok')} rev={rg.get('revision')} err={str(rg.get('error'))[:300]!r} exc={rg.get('_exc')!r}", flush=True)
        rg2 = call_try(c2, token2, "artifact_get", {"workspace_root": paths["ws"], "artifact_id": "art-2"}, timeout=5.0)
        print(f"restart_artifact_get_art2 ok={rg2.get('ok')} rev={rg2.get('revision')} err={str(rg2.get('error'))[:300]!r} exc={rg2.get('_exc')!r}", flush=True)
        c2.close()
    print(f"files_after_restart={list_wright_files(paths['ws'])}", flush=True)
    print("restart_stderr_tail=" + tail_file(paths2["stderr"], 1500).replace("\n", "\\n"), flush=True)
    stop_proc(proc2)


def probe_flight_fsize(fsize: int = 64 * 1024):
    paths = make_sandbox("fsize-flight")
    proc, token = start_kerneld(paths, fsize=fsize)
    print(f"\n=== fsize-flight fsize={fsize} ready={bool(token)} stats={proc_stats(proc)} ===", flush=True)
    if not token:
        print("startup_stderr=" + tail_file(paths["stderr"], 1500), flush=True)
        stop_proc(proc)
        return
    ctl = connect(paths["sock"], timeout=2.0)
    in_h = "a" * 64
    out_h = "b" * 64
    for i in range(1, 40):
        r = call_try(
            ctl,
            token,
            "flight_record_event",
            {
                "workspace_root": paths["ws"],
                "run_id": "run-1",
                "stage": "build",
                "input_blake3": in_h,
                "output_blake3": out_h,
                "exit_code": 0,
            },
            timeout=8.0,
        )
        st = proc_stats(proc)
        if i <= 3 or not r.get("ok") or not st["alive"] or i % 10 == 0:
            print(f"event#{i} ok={r.get('ok')} seq={r.get('seq')} err={str(r.get('error'))[:200]!r} exc={r.get('_exc')!r} alive={st['alive']} rc={st['rc']}", flush=True)
        if not st["alive"] or not r.get("ok"):
            break
    print(f"files={list_wright_files(paths['ws'])}", flush=True)
    print("stderr_tail=" + tail_file(paths["stderr"], 1200).replace("\n", "\\n"), flush=True)
    try:
        ctl.close()
    except OSError:
        pass
    stop_proc(proc)
    # Restart and replay
    paths2 = dict(paths)
    paths2["sock"] = os.path.join(paths["run"], "wright-sde-restart.sock")
    paths2["token"] = paths2["sock"] + ".token"
    paths2["stdout"] = os.path.join(paths["base"], "kerneld2.out")
    paths2["stderr"] = os.path.join(paths["base"], "kerneld2.err")
    proc2, token2 = start_kerneld(paths2)
    print(f"restart_ready={bool(token2)} stats={proc_stats(proc2)}", flush=True)
    if token2:
        c2 = connect(paths2["sock"], timeout=2.0)
        rr = call_try(c2, token2, "flight_replay_run", {"workspace_root": paths["ws"], "run_id": "run-1"}, timeout=6.0)
        print(f"restart_replay ok={rr.get('ok')} events={rr.get('events_replayed')} chain={rr.get('chain_valid')} err={str(rr.get('error'))[:300]!r} exc={rr.get('_exc')!r}", flush=True)
        rl = call_try(c2, token2, "flight_list_runs", {"workspace_root": paths["ws"]}, timeout=6.0)
        print(f"restart_list_runs ok={rl.get('ok')} err={str(rl.get('error'))[:200]!r}", flush=True)
        c2.close()
    print("restart_stderr_tail=" + tail_file(paths2["stderr"], 1200).replace("\n", "\\n"), flush=True)
    stop_proc(proc2)


def probe_kinematic_fsize(fsize: int = 64 * 1024):
    paths = make_sandbox("fsize-kin")
    proc, token = start_kerneld(paths, fsize=fsize)
    print(f"\n=== fsize-kin fsize={fsize} ready={bool(token)} stats={proc_stats(proc)} ===", flush=True)
    if not token:
        print("startup_stderr=" + tail_file(paths["stderr"], 1500), flush=True)
        stop_proc(proc)
        return
    ctl = connect(paths["sock"], timeout=2.0)
    for i in range(1, 30):
        r = call_try(ctl, token, "oss_kinematic_rebalance", {"workspace_root": paths["ws"], "active_background_jobs": 0}, timeout=8.0)
        st = proc_stats(proc)
        if i <= 3 or i % 5 == 0 or not r.get("ok") or not st["alive"]:
            print(f"rebalance#{i} ok={r.get('ok')} posture={r.get('posture')} ledger_error={str(r.get('ledger_error'))[:200]!r} exc={r.get('_exc')!r} alive={st['alive']} rc={st['rc']}", flush=True)
        if not st["alive"] or not r.get("ok"):
            break
    print(f"files={list_wright_files(paths['ws'])}", flush=True)
    print("stderr_tail=" + tail_file(paths["stderr"], 1200).replace("\n", "\\n"), flush=True)
    try:
        ctl.close()
    except OSError:
        pass
    stop_proc(proc)
    paths2 = dict(paths)
    paths2["sock"] = os.path.join(paths["run"], "wright-sde-restart.sock")
    paths2["token"] = paths2["sock"] + ".token"
    paths2["stdout"] = os.path.join(paths["base"], "kerneld2.out")
    paths2["stderr"] = os.path.join(paths["base"], "kerneld2.err")
    proc2, token2 = start_kerneld(paths2)
    print(f"restart_ready={bool(token2)} stats={proc_stats(proc2)}", flush=True)
    if token2:
        c2 = connect(paths2["sock"], timeout=2.0)
        rl = call_try(c2, token2, "oss_kinematic_ledger_list", {"workspace_root": paths["ws"], "limit": 64}, timeout=6.0)
        print(f"restart_ledger_list ok={rl.get('ok')} total={rl.get('total_executions')} err={str(rl.get('error'))[:300]!r} exc={rl.get('_exc')!r}", flush=True)
        c2.close()
    print("restart_stderr_tail=" + tail_file(paths2["stderr"], 1200).replace("\n", "\\n"), flush=True)
    stop_proc(proc2)


def main():
    probe_artifact_fsize(False, 64 * 1024)
    probe_artifact_fsize(True, 64 * 1024)
    probe_flight_fsize(64 * 1024)
    probe_kinematic_fsize(64 * 1024)
    return 0


if __name__ == "__main__":
    sys.exit(main())
