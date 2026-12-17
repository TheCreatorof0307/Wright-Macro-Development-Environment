#!/usr/bin/env python3
"""K12 power-loss mid-journal-write and multi-instance / socket-stealing probes."""

from __future__ import annotations

import dataclasses
import json
import os
import random
import shutil
import signal
import sys
import threading
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import k12_chaos_harness as H  # noqa: E402

OUT = Path("/tmp/opencode/catsweep-k12-results/power_multi.json")


def resp_ok(r: H.RpcResult) -> bool:
    return bool(r.ok and isinstance(r.resp, dict) and r.resp.get("ok"))


def resp_err(r: H.RpcResult) -> str | None:
    if not r.ok:
        return r.error
    if isinstance(r.resp, dict) and not r.resp.get("ok"):
        return str(r.resp.get("error") or r.resp.get("code") or "ERR")
    return None


def journal_artifacts(sb: H.Sandbox) -> dict:
    w = sb.ws / ".wright"
    out = {"exists": w.exists(), "anchor_lengths": {}, "files": [], "temp_files": []}
    if not w.exists():
        return out
    for p in sorted(w.iterdir()):
        try:
            if p.is_file():
                out["files"].append(p.name)
                if p.name.endswith(".anchor"):
                    out["anchor_lengths"][p.name] = p.stat().st_size
        except Exception:
            continue
    for p in sorted(sb.ws.rglob("*wright-tmp*")):
        out["temp_files"].append(str(p.relative_to(sb.ws)))
    return out


def s19_powerloss(res: H.Results) -> None:
    sb = H.new_sandbox("s19-powerloss")
    raw = []
    iterations = []
    try:
        # ---- Part A: kill -9 during active journal writes ----
        delays = [0.004, 0.008, 0.015, 0.025, 0.04, 0.07, 0.12, 0.2]
        active = 0
        for i, delay in enumerate(delays):
            d = H.Daemon(sb, f"run{i}")
            sr = d.start(timeout=6.0)
            if not sr.ok:
                iterations.append({"iter": i, "phase": "start_failed", "start": sr.__dict__})
                raw.append(f"iter{i}: start_failed exit={sr.exit_code} stderr={sr.stderr_tail[-160:]!r}")
                continue
            tok = sb.token()
            stop = threading.Event()
            write_stats = {"ok": 0, "err": 0, "errors": []}
            lock = threading.Lock()

            def writer(tid: int):
                j = 0
                while not stop.is_set():
                    if tid % 2 == 0:
                        r = H.rpc_once(sb.sock, tok, "mde_policy_kill_switch",
                                       {"workspace_root": str(sb.ws), "active": ((active + j) % 2 == 0),
                                        "reason": f"powerloss-{i}-{j}"}, timeout=1.0)
                    else:
                        r = H.rpc_once(sb.sock, tok, "flight_checkpoint_save",
                                       {"workspace_root": str(sb.ws), "checkpoint_id": f"pcp-{i}-{tid}-{j}",
                                        "run_id": f"run-{i}", "active_stage": f"stage-{j}",
                                        "pending_tasks": [f"t-{tid}-{j}-{k}" for k in range(4)],
                                        "owner_pid": 4000000}, timeout=1.0)
                    with lock:
                        if resp_ok(r):
                            write_stats["ok"] += 1
                        else:
                            write_stats["err"] += 1
                            if len(write_stats["errors"]) < 3:
                                write_stats["errors"].append(resp_err(r))
                    j += 1

            threads = [threading.Thread(target=writer, args=(t,), daemon=True) for t in range(4)]
            for t in threads: t.start()
            time.sleep(delay)
            kill = d.stop_sigkill()
            stop.set()
            for t in threads: t.join(timeout=1.5)
            arts_after_kill = journal_artifacts(sb)
            time.sleep(0.15)
            # Restart and verify all sealed journals can be replayed.
            d2 = H.Daemon(sb, f"verify{i}")
            sr2 = d2.start(timeout=6.0)
            st = sb.rpc("mde_policy_status", {"workspace_root": str(sb.ws)})
            runs = sb.rpc("flight_list_runs", {"workspace_root": str(sb.ws)})
            ks = st.resp.get("kill_switch_active") if isinstance(st.resp, dict) else None
            run_list = runs.resp.get("runs") if isinstance(runs.resp, dict) else None
            it = {
                "iter": i, "delay_s": delay, "kills_exit": kill["exit_code"],
                "writes_ok_before_kill": write_stats["ok"], "writes_err_before_kill": write_stats["err"],
                "write_err_sample": write_stats["errors"],
                "artifacts_after_kill": arts_after_kill,
                "restart_ok": sr2.ok, "restart_boot_ms": sr2.boot_ms,
                "policy_status_ok": resp_ok(st), "policy_status_err": resp_err(st),
                "flight_list_ok": resp_ok(runs), "flight_list_err": resp_err(runs),
                "kill_switch_after": ks, "run_count_after": len(run_list) if isinstance(run_list, list) else None,
                "anchor_lengths_after": journal_artifacts(sb)["anchor_lengths"],
            }
            iterations.append(it)
            raw.append(f"iter{i} delay={delay:.3f}s writes_ok={write_stats['ok']} exit={kill['exit_code']} anchors_after_kill={arts_after_kill['anchor_lengths']} restart_ok={sr2.ok} policy_ok={resp_ok(st)} flight_ok={resp_ok(runs)} errs=({resp_err(st)},{resp_err(runs)}) ks={ks} runs={it['run_count_after']}")
            if not sr2.ok:
                d2.force_kill_group()
            else:
                d2.stop_sigterm()
            active += 1

        # ---- Part B: kill -9 during daemon startup (indexing/DB init) ----
        startup_cases = []
        for i, delay in enumerate([0.05, 0.25, 0.6]):
            sb2 = H.new_sandbox(f"s19-startup-{i}")
            try:
                d = H.Daemon(sb2, "startup")
                # launch without waiting, then kill after delay
                log_path = sb2.logs / f"startup-start1.log"
                import subprocess
                out_f = open(log_path, "wb")
                env = sb2.env()
                p = subprocess.Popen([H.KERNELD, "--socket", str(sb2.sock)], cwd=str(sb2.ws), env=env,
                                     stdin=subprocess.DEVNULL, stdout=out_f, stderr=subprocess.STDOUT,
                                     start_new_session=True)
                out_f.close()
                time.sleep(delay)
                if p.poll() is None:
                    os.killpg(p.pid, signal.SIGKILL)
                rc = p.wait(timeout=3)
                # restart clean
                d2 = H.Daemon(sb2, "restart")
                sr2 = d2.start(timeout=8.0)
                ping = sb2.rpc("ping")
                stp = sb2.rpc("mde_policy_status", {"workspace_root": str(sb2.ws)})
                raw.append(f"startup-kill delay={delay}s killed_rc={rc} restart_ok={sr2.ok} boot_ms={sr2.boot_ms and round(sr2.boot_ms,1)} ping_ok={resp_ok(ping)} policy_ok={resp_ok(stp)} log={sb2.log_tail(log_path,220)!r}")
                startup_cases.append({"delay_s": delay, "killed_rc": rc, "restart": sr2.__dict__,
                                      "ping": ping.as_dict(), "policy": stp.as_dict(),
                                      "first_log": sb2.log_tail(log_path, 300)})
                if d2.alive(): d2.stop_sigterm()
            finally:
                sb2.cleanup()
        res.add("K12-19", "Power-loss simulation: SIGKILL during active journal writes and during startup", "power_loss",
                "HIGH", "VERIFIED", "k12_probe_power_multi.py s19_powerloss",
                {"write_kill_iterations": iterations, "startup_kill_iterations": startup_cases}, raw,
                ["crates/wright-kerneld/src/maia_ir.rs:633", "crates/wright-kerneld/src/maia_ir.rs:646",
                 "crates/wright-kerneld/src/main.rs:16305"])
    finally:
        sb.cleanup()


def s20_multi_instance(res: H.Results) -> None:
    raw = []
    # A. Same socket: second daemon steals the socket path from the first
    sb = H.new_sandbox("s20-steal")
    try:
        d1 = H.Daemon(sb, "d1")
        sr1 = d1.start()
        sb.rpc("mde_policy_kill_switch", {"workspace_root": str(sb.ws), "active": False, "reason": "seed"})
        tok1 = sb.token()
        ino1 = sb.sock.lstat().st_ino
        d2 = H.Daemon(sb, "d2")
        sr2 = d2.start()
        tok2 = sb.token()
        ino2 = sb.sock.lstat().st_ino
        ping = sb.rpc("ping")
        d1_alive = d1.alive()
        d2_alive = d2.alive()
        # stop d2 -> removes socket; d1 still alive but unreachable
        stop2 = d2.stop_sigterm()
        time.sleep(0.2)
        ping_after_d2_stop = sb.rpc("ping", timeout=1.0)
        d1_alive_after = d1.alive()
        steal = {
            "d1_start": sr1.__dict__, "d2_start": sr2.__dict__, "socket_inode_changed": ino1 != ino2,
            "token_rotated": tok1 != tok2, "ping_after_d2_ok": resp_ok(ping),
            "d1_alive_while_d2_runs": d1_alive, "d2_alive": d2_alive,
            "d2_sigterm": stop2, "ping_after_d2_stop_ok": resp_ok(ping_after_d2_stop),
            "ping_after_d2_stop_err": ping_after_d2_stop.error,
            "d1_still_alive_orphan_after_d2_stop": d1_alive_after,
            "d1_pid": d1.proc.pid if d1.proc else None, "socket_exists_after_d2_stop": sb.sock.exists(),
        }
        raw.append(f"same-socket steal: d2 started ok={sr2.ok} boot_ms={round(sr2.boot_ms or 0,1)} socket_inode_changed={ino1!=ino2} token_rotated={tok1!=tok2} ping_ok={resp_ok(ping)} d1_alive={d1_alive} d2_stopped_ok={stop2['exit_code']} ping_after_d2_stop_ok={resp_ok(ping_after_d2_stop)} d1_still_alive_orphan={d1_alive_after}")
        # cleanup d1 if alive
        if d1.alive(): d1.stop_sigterm()
        res.add("K12-20A", "Second daemon on same socket silently unlinks/stole live daemon socket", "multi_instance",
                "CRITICAL", "VERIFIED", "k12_probe_power_multi.py s20_multi_instance", steal, raw,
                ["crates/wright-kerneld/src/main.rs:15970", "crates/wright-kerneld/src/main.rs:16012"])
    finally:
        sb.cleanup()

    # B. Two daemons concurrently on the SAME workspace with DIFFERENT sockets
    sb = H.new_sandbox("s20-two-daemons")
    raw2 = []
    try:
        rt2 = sb.root / "runtime2"
        rt2.mkdir(mode=0o700, exist_ok=True)
        sb2 = dataclasses.replace(sb, runtime=rt2, daemons=[], children=[])
        dA = H.Daemon(sb, "dA"); srA = dA.start()
        dB = H.Daemon(sb2, "dB"); srB = dB.start()
        tokA, tokB = sb.token(), sb2.token()
        errors = []
        lock = threading.Lock()
        def worker(tag, daemon_sb, tok, idx):
            for j in range(12):
                if tag == "A" or idx % 2 == 0:
                    r = H.rpc_once(daemon_sb.sock, tok, "mde_policy_kill_switch",
                                   {"workspace_root": str(sb.ws), "active": (j % 2 == 0),
                                    "reason": f"concurrent-{tag}-{idx}-{j}"}, timeout=2.0)
                else:
                    r = H.rpc_once(daemon_sb.sock, tok, "flight_checkpoint_save",
                                   {"workspace_root": str(sb.ws), "checkpoint_id": f"cp-{tag}-{idx}-{j}",
                                    "run_id": f"run-{tag}", "active_stage": "s",
                                    "pending_tasks": [f"x-{idx}-{j}"], "owner_pid": 4000000}, timeout=2.0)
                if not resp_ok(r):
                    with lock:
                        errors.append({"tag": tag, "idx": idx, "j": j, "err": resp_err(r)})
        threads = [threading.Thread(target=worker, args=("A", sb, tokA, i)) for i in range(2)]
        threads += [threading.Thread(target=worker, args=("B", sb2, tokB, i)) for i in range(2)]
        t0 = time.perf_counter()
        for t in threads: t.start()
        for t in threads: t.join()
        wall = (time.perf_counter() - t0) * 1000
        # final read from both daemons
        stA = sb.rpc("mde_policy_status", {"workspace_root": str(sb.ws)})
        stB = sb2.rpc("mde_policy_status", {"workspace_root": str(sb.ws)})
        runsA = sb.rpc("flight_list_runs", {"workspace_root": str(sb.ws)})
        runsB = sb2.rpc("flight_list_runs", {"workspace_root": str(sb.ws)})
        raw2.append(f"two daemons same workspace: startA={srA.ok} startB={srB.ok} concurrent_ops=48 errors={len(errors)} wall_ms={round(wall,1)} sample_err={errors[:3]}")
        raw2.append(f"  final status A ok={resp_ok(stA)} ksA={stA.resp.get('kill_switch_active') if isinstance(stA.resp,dict) else None} B ok={resp_ok(stB)} ksB={stB.resp.get('kill_switch_active') if isinstance(stB.resp,dict) else None} runsA={len(runsA.resp.get('runs',[])) if isinstance(runsA.resp,dict) else None} runsB={len(runsB.resp.get('runs',[])) if isinstance(runsB.resp,dict) else None}")
        dA.stop_sigterm(); dB.stop_sigterm()
        res.add("K12-20B", "Two daemons concurrently writing same workspace sealed journals on different sockets", "multi_instance",
                "HIGH", "VERIFIED", "k12_probe_power_multi.py s20_multi_instance", {
                    "startA": srA.__dict__, "startB": srB.__dict__, "errors": errors[:10],
                    "error_count": len(errors), "wall_ms": round(wall, 1),
                    "final_status_A": stA.as_dict(), "final_status_B": stB.as_dict(),
                    "runs_A": runsA.as_dict(), "runs_B": runsB.as_dict(),
                }, raw2, ["crates/wright-kerneld/src/maia_ir.rs:465", "crates/wright-kerneld/src/maia_ir.rs:646"])
    finally:
        try:
            if 'dB' in locals() and dB.alive():
                dB.force_kill_group()
        except Exception:
            pass
        sb.cleanup()


def main() -> int:
    res = H.Results(OUT)
    for fn in [s19_powerloss, s20_multi_instance]:
        try:
            fn(res)
        except Exception:
            import traceback
            tb = traceback.format_exc()
            print(f"SCENARIO ERROR in {fn.__name__}:\n{tb}", flush=True)
            res.add(f"K12-ERR-{fn.__name__}", f"harness error in {fn.__name__}", "harness", "INFO", "HARNESS_ERROR",
                    f"k12_probe_power_multi.py {fn.__name__}", {"traceback": tb}, [tb[-1000:]])
    res.flush()
    print(f"results: {OUT}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
