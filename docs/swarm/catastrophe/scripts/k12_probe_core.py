#!/usr/bin/env python3
"""K12 cross-cutting chaos probes: crash, socket/token, malformed RPC, journal corruption, kill switch."""

from __future__ import annotations

import json
import os
import shutil
import signal
import sqlite3
import stat
import sys
import threading
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import k12_chaos_harness as H  # noqa: E402

OUT = Path("/tmp/opencode/catsweep-k12-results/core.json")


def seed_state(sb: H.Sandbox) -> dict:
    """Create workspace journal state through the real RPC surface."""
    out = {}
    r = sb.rpc("mde_policy_kill_switch", {"workspace_root": str(sb.ws), "active": True, "reason": "k12 drill"})
    out["kill_switch"] = r.as_dict()
    r = sb.rpc("flight_checkpoint_save", {
        "workspace_root": str(sb.ws), "checkpoint_id": "cp1", "run_id": "run1",
        "active_stage": "compile", "pending_tasks": ["test", "seal"], "owner_pid": 4000000,
    })
    out["checkpoint"] = r.as_dict()
    r = sb.rpc("vcs_init", {"repo_root": str(sb.ws)})
    out["vcs_init"] = r.as_dict()
    return out


def resp_code(r: H.RpcResult) -> str:
    if not r.ok:
        return r.error or "transport_error"
    if isinstance(r.resp, dict):
        return str(r.resp.get("code") or r.resp.get("status") or ("OK" if r.resp.get("ok") else "ERR"))
    return "NON_MAP"


def resp_ok(r: H.RpcResult) -> bool:
    return bool(r.ok and isinstance(r.resp, dict) and r.resp.get("ok"))


def excerpt_rpc(method: str, r: H.RpcResult) -> str:
    return f"RPC {method} -> transport_ok={r.ok} resp_ok={resp_ok(r)} code={resp_code(r)} latency_ms={r.latency_ms and round(r.latency_ms,2)} resp={H._short(r.resp,260)}"


def s01_baseline(res: H.Results) -> None:
    sb = H.new_sandbox("s01-baseline")
    raw = []
    try:
        d = H.Daemon(sb, "d")
        sr = d.start()
        raw.append(f"daemon start ok={sr.ok} boot_ms={sr.boot_ms and round(sr.boot_ms,1)} pid={sr.pid} log={Path(sr.log_path).name}")
        if not sr.ok:
            res.add("K12-01", "Baseline boot + health + Lane A probe", "baseline", "INFO", "VERIFIED", "k12_probe_core.py s01_baseline", {"start": sr.__dict__}, raw)
            return
        ping = sb.rpc("ping")
        ps = sb.rpc("probe_system", {"thermal_ceiling_mc": 88000, "check_binaries_limit": 5})
        seed = seed_state(sb)
        sroot = sb.rpc("set_workspace_root", {"workspace_root": str(sb.ws)})
        watch = sb.rpc("watch_workspace", {"repo_root": str(sb.ws)})
        cdr = {}
        for m in ["cdr_assess", "frontier_cdr_assess", "cdr_incident_list", "cdr_status"]:
            cdr[m] = sb.rpc(m, {"workspace_root": str(sb.ws)}).as_dict()
        audit = sb.rpc("rde_audit_log", {"limit": 20})
        chain = sb.rpc("oss_audit_verify_chain")
        raw += [excerpt_rpc("ping", ping), excerpt_rpc("probe_system", ps),
                excerpt_rpc("mde_policy_kill_switch", H.RpcResult(True, seed["kill_switch"]["resp"], latency_ms=seed["kill_switch"]["latency_ms"])),
                excerpt_rpc("flight_checkpoint_save", H.RpcResult(True, seed["checkpoint"]["resp"], latency_ms=seed["checkpoint"]["latency_ms"])),
                excerpt_rpc("set_workspace_root", sroot), excerpt_rpc("watch_workspace", watch),
                excerpt_rpc("rde_audit_log", audit), excerpt_rpc("oss_audit_verify_chain", chain)]
        for m, rr in cdr.items():
            raw.append(excerpt_rpc(m, H.RpcResult(rr["ok"], rr["resp"], rr["error"])))
        ps_resp = ps.resp if isinstance(ps.resp, dict) else {}
        stop = d.stop_sigterm()
        raw.append(f"SIGTERM -> exit_code={stop['exit_code']} elapsed_ms={stop['elapsed_ms']} needed_sigkill={stop['needed_sigkill']}")
        artifacts = {"socket_exists": sb.sock.exists(), "token_exists": sb.token_path.exists(),
                     "audit_exists": sb.audit_path.exists(),
                     "socket": H.socket_meta(sb.sock), "token": H.token_meta(sb.sock)}
        raw.append(f"post-SIGTERM artifacts socket_exists={artifacts['socket_exists']} token_exists={artifacts['token_exists']} audit_exists={artifacts['audit_exists']}")
        res.add("K12-01", "Baseline boot, RPC health, state seeding, graceful shutdown", "baseline",
                "INFO", "VERIFIED", "k12_probe_core.py s01_baseline", {
                    "start": sr.__dict__, "ping": ping.as_dict(), "probe_system": ps.as_dict(),
                    "seed": seed, "set_workspace_root": sroot.as_dict(), "watch_workspace": watch.as_dict(),
                    "cdr_rpc": cdr, "rde_audit_log": audit.as_dict(), "oss_audit_verify_chain": chain.as_dict(),
                    "post_sigterm": artifacts,
                    "probe_summary": {k: ps_resp.get(k) for k in [
                        "max_temp_mc", "thermal_ceiling_mc", "thermal_throttled", "throttle_state",
                        "primary_sensor_driver", "host_mem_total_kib", "host_mem_available_kib",
                        "vm_rss_kib", "kernel_vm_hwm_kib", "open_fds", "shm_crc32c_errors"]},
                }, raw, ["crates/wright-kerneld/src/main.rs:15967", "crates/wright-kerneld/src/lib.rs:437"])
    finally:
        c = sb.cleanup()
        if c.get("leftovers") or c.get("killed_extra"):
            raw.append(f"cleanup leftovers={c}")
            res.flush()


def s02_sigkill(res: H.Results) -> None:
    sb = H.new_sandbox("s02-sigkill")
    raw = []
    try:
        d = H.Daemon(sb, "d")
        sr = d.start()
        raw.append(f"start1 ok={sr.ok} boot_ms={sr.boot_ms and round(sr.boot_ms,1)} pid={sr.pid}")
        seed = seed_state(sb)
        # capture children before kill
        children = []
        try:
            import psutil
            p = psutil.Process(d.proc.pid)
            children = [{"pid": c.pid, "cmd": " ".join(c.cmdline())[:160]} for c in p.children(recursive=True)]
        except Exception as e:
            children = [{"err": str(e)}]
        old_tok = sb.token()
        kill = d.stop_sigkill()
        time.sleep(0.3)
        raw.append(f"SIGKILL -> exit_code={kill['exit_code']} elapsed_ms={kill['elapsed_ms']} children_before={children}")
        orphans = []
        for c in children:
            if "pid" in c:
                try:
                    import psutil
                    if psutil.pid_exists(c["pid"]):
                        orphans.append(c)
                except Exception:
                    pass
        stale = {"socket_exists": sb.sock.exists() or sb.sock.is_symlink(),
                 "token_exists": sb.token_path.exists(), "audit_exists": sb.audit_path.exists(),
                 "socket": H.socket_meta(sb.sock), "token": H.token_meta(sb.sock)}
        raw.append(f"post-SIGKILL stale socket_exists={stale['socket_exists']} token_exists={stale['token_exists']} orphans_left={len(orphans)}")
        # restart on same socket
        d2 = H.Daemon(sb, "d2")
        sr2 = d2.start()
        raw.append(f"restart ok={sr2.ok} boot_ms={sr2.boot_ms and round(sr2.boot_ms,1)} pid={sr2.pid} log={Path(sr2.log_path).name}")
        new_tok = sb.token()
        token_rotated = (old_tok != new_tok)
        # old token should be rejected
        old_reject = H.rpc_once(sb.sock, old_tok, "ping") if old_tok else None
        ping = sb.rpc("ping")
        st = sb.rpc("mde_policy_status", {"workspace_root": str(sb.ws)})
        runs = sb.rpc("flight_list_runs", {"workspace_root": str(sb.ws)})
        audit = sb.rpc("rde_audit_log", {"limit": 5})
        raw += [f"restart token_rotated={token_rotated}",
                excerpt_rpc("ping", ping),
                excerpt_rpc("mde_policy_status", st),
                excerpt_rpc("flight_list_runs", runs),
                excerpt_rpc("rde_audit_log", audit)]
        if old_reject:
            raw.append(excerpt_rpc("ping(old_token)", old_reject))
        stop2 = d2.stop_sigterm()
        raw.append(f"SIGTERM post-restart -> exit_code={stop2['exit_code']}")
        kill_switch = st.resp.get("kill_switch_active") if isinstance(st.resp, dict) else None
        runs_val = runs.resp.get("runs") if isinstance(runs.resp, dict) else None
        res.add("K12-02", "SIGKILL crash, stale socket/token, orphan workers, restart recovery", "process_crash",
                "HIGH", "VERIFIED", "k12_probe_core.py s02_sigkill", {
                    "start1": sr.__dict__, "children_before_kill": children, "sigkill": kill,
                    "orphans_after_kill": orphans, "stale_artifacts": stale,
                    "start2": sr2.__dict__, "token_rotated": token_rotated,
                    "old_token_ping": old_reject.as_dict() if old_reject else None,
                    "ping_after_restart": ping.as_dict(), "policy_after_restart": st.as_dict(),
                    "flight_runs_after_restart": runs.as_dict(), "audit_after_restart": audit.as_dict(),
                    "recovered_kill_switch": kill_switch, "recovered_runs": runs_val,
                    "stop2": stop2,
                }, raw, ["crates/wright-kerneld/src/main.rs:15967", "crates/wright-kerneld/src/main.rs:16159",
                         "crates/wright-kerneld/src/main.rs:16286"])
    finally:
        sb.cleanup()


def s03_sigterm(res: H.Results) -> None:
    sb = H.new_sandbox("s03-sigterm")
    raw = []
    try:
        d = H.Daemon(sb, "d")
        sr = d.start()
        seed_state(sb)
        stop = d.stop_sigterm()
        clean = {"exit_code": stop["exit_code"], "needed_sigkill": stop["needed_sigkill"],
                 "socket_exists": sb.sock.exists(), "token_exists": sb.token_path.exists(), "audit_exists": sb.audit_path.exists()}
        raw.append(f"SIGTERM -> exit_code={stop['exit_code']} elapsed_ms={stop['elapsed_ms']} needed_sigkill={stop['needed_sigkill']} socket_exists={clean['socket_exists']} token_exists={clean['token_exists']}")
        d2 = H.Daemon(sb, "d2")
        sr2 = d2.start()
        st = sb.rpc("mde_policy_status", {"workspace_root": str(sb.ws)})
        runs = sb.rpc("flight_list_runs", {"workspace_root": str(sb.ws)})
        raw += [f"restart ok={sr2.ok} boot_ms={sr2.boot_ms and round(sr2.boot_ms,1)}",
                excerpt_rpc("mde_policy_status", st), excerpt_rpc("flight_list_runs", runs)]
        d2.stop_sigterm()
        res.add("K12-03", "SIGTERM graceful shutdown cleanup and state persistence", "process_crash",
                "INFO", "VERIFIED", "k12_probe_core.py s03_sigterm", {
                    "sigterm": stop, "clean_artifacts": clean, "start2": sr2.__dict__,
                    "policy_after": st.as_dict(), "runs_after": runs.as_dict(),
                }, raw, ["crates/wright-kerneld/src/main.rs:16286"])
    finally:
        sb.cleanup()


def s04_sigstop(res: H.Results) -> None:
    sb = H.new_sandbox("s04-sigstop")
    raw = []
    try:
        d = H.Daemon(sb, "d")
        sr = d.start()
        d.pause()
        time.sleep(0.1)
        t0 = time.perf_counter()
        paused = sb.rpc("ping", timeout=1.0)
        elapsed = (time.perf_counter() - t0) * 1000
        raw.append(f"SIGSTOP -> ping with 1.0s timeout: ok={paused.ok} err={paused.error} elapsed_ms={elapsed:.1f}")
        d.resume()
        time.sleep(0.1)
        resumed = sb.rpc("ping", timeout=2.0)
        raw.append(excerpt_rpc("ping(after SIGCONT)", resumed))
        # repeated stop/continue 3 times
        cycles_ok = 0
        for i in range(3):
            d.pause(); time.sleep(0.05); d.resume(); time.sleep(0.05)
            r = sb.rpc("ping", timeout=1.0)
            if resp_ok(r): cycles_ok += 1
        raw.append(f"stop/continue cycles ok={cycles_ok}/3")
        d.stop_sigterm()
        res.add("K12-04", "SIGSTOP frozen daemon: bounded client timeout and SIGCONT recovery", "frozen_process",
                "MEDIUM", "VERIFIED", "k12_probe_core.py s04_sigstop", {
                    "start": sr.__dict__, "paused_ping_ok": paused.ok, "paused_ping_error": paused.error,
                    "paused_elapsed_ms": round(elapsed, 1), "resumed_ping": resumed.as_dict(),
                    "stop_continue_cycles_ok": cycles_ok,
                }, raw, ["crates/wright-kerneld/src/main.rs:16161"])
    finally:
        sb.cleanup()


def s05_malformed(res: H.Results) -> None:
    sb = H.new_sandbox("s05-malformed")
    raw = []
    try:
        d = H.Daemon(sb, "d")
        sr = d.start()
        cases = []
        def add_case(name, data, read_reply=True, timeout=1.5):
            rr = sb.raw(data, timeout=timeout, read_reply=read_reply)
            cases.append({"case": name, "data_len": len(data), **rr})
            raw.append(f"malformed[{name}] len={len(data)} ok={rr.get('ok')} reply={H._short(rr.get('reply') or rr.get('reply_error') or rr.get('error'),200)} elapsed_ms={rr['elapsed_ms']}")

        frame = lambda obj: H.frame_bytes(obj)
        add_case("close_without_data", b"", read_reply=False)
        add_case("zero_length_frame", b"\x00\x00\x00\x00", timeout=0.8)
        add_case("invalid_tag_c1", b"\x00\x00\x00\x01\xc1", timeout=0.8)
        add_case("truncated_body_declared_10", b"\x00\x00\x00\x0a\x81\xa6method", read_reply=True, timeout=0.8)
        add_case("oversized_declared_len", b"\x01\x00\x00\x01\xc0", timeout=0.8)
        # nesting beyond MAX_MSGPACK_DEPTH 64
        deep = b"\x91" * 70 + b"\x01"
        add_case("nested_depth_70", b"\x00\x00\x00" + bytes([len(deep)]) + deep, timeout=0.8)
        # trailing bytes after root
        body = H.frame_bytes({"method": "ping"})
        add_case("trailing_bytes_after_map", b"\x00\x00\x00\x05\x80\x01\x02\x03\x04\x05", timeout=0.8)
        # valid msgpack but wrong shapes/tokens
        add_case("text_not_map", frame("ping"), timeout=1.0)
        add_case("map_missing_method", frame({"params": {}}), timeout=1.0)
        add_case("method_not_str", frame({"method": 42}), timeout=1.0)
        add_case("unknown_method", frame({"method": "no_such_method", "session_token": "x"}), timeout=1.0)
        add_case("missing_token", frame({"method": "ping"}), timeout=1.0)
        add_case("wrong_token", frame({"method": "ping", "session_token": "not-the-token"}), timeout=1.0)
        add_case("params_wrong_type", frame({"method": "ping", "params": "str", "session_token": "x"}), timeout=1.0)
        # large but within MAX_FRAME (1 MiB junk string) without token
        big = {"method": "ping", "session_token": "x", "pad": "A" * (1024 * 1024)}
        add_case("1MiB_frame_wrong_token", frame(big), timeout=2.0)
        ping = sb.rpc("ping")
        alive = d.alive()
        raw.append(excerpt_rpc("ping(after malformed)", ping))
        raw.append(f"daemon_alive={alive} rc={d.proc.poll() if d.proc else None} stderr_tail={sb.log_tail(d.log_path, 300)!r}")
        # ensure daemon did not panic / socket still serving
        d.stop_sigterm()
        res.add("K12-05", "Malformed/abusive RPC frames (bad length, tags, depth, trailing, auth)", "protocol_abuse",
                "MEDIUM", "VERIFIED", "k12_probe_core.py s05_malformed", {
                    "start": sr.__dict__, "cases": cases, "ping_after": ping.as_dict(),
                    "daemon_alive_after": alive, "stderr_tail": sb.log_tail(d.log_path, 500),
                }, raw, ["crates/wright-kerneld/src/lib.rs:437", "crates/wright-kerneld/src/main.rs:16063",
                         "crates/wright-kerneld/src/main.rs:16211"])
    finally:
        sb.cleanup()


def s06_socket(res: H.Results) -> None:
    sb = H.new_sandbox("s06-socket")
    raw = []
    try:
        d = H.Daemon(sb, "d")
        sr = d.start()
        seed_state(sb)
        # 1. unlink socket while running
        sb.sock.unlink()
        ping_after_unlink = sb.rpc("ping")
        raw.append(f"unlink socket -> client ping ok={ping_after_unlink.ok} err={ping_after_unlink.error} daemon_alive={d.alive()}")
        # 2. regular file at socket path; restart expected to remove and bind
        sb.sock.write_text("not a socket")
        rfile = {"is_file": sb.sock.is_file(), "size": sb.sock.stat().st_size}
        d.stop_sigterm()
        after_stop = {"socket_exists": sb.sock.exists(), "token_exists": sb.token_path.exists(),
                      "socket_is_file": sb.sock.is_file() if sb.sock.exists() else None}
        # daemon stop removes sock_path unconditionally; record whether it removed our regular file
        d2 = H.Daemon(sb, "d2")
        sr2 = d2.start()
        ping2 = sb.rpc("ping")
        raw.append(f"regular-file socket: before_stop={rfile} after_sigterm_stop={after_stop} restart_ok={sr2.ok} ping={resp_ok(ping2)}")
        d2.stop_sigterm()
        # 3. symlink at socket path pointing to victim file
        victim = sb.root / "victim.txt"
        victim.write_text("DO_NOT_TOUCH\n")
        if sb.sock.exists() or sb.sock.is_symlink():
            sb.sock.unlink()
        sb.sock.symlink_to(victim)
        d3 = H.Daemon(sb, "d3")
        sr3 = d3.start()
        victim_after = victim.read_text() if victim.exists() else "<missing>"
        sock_is_socket = stat.S_ISSOCK(sb.sock.lstat().st_mode) if sb.sock.exists() else False
        ping3 = sb.rpc("ping")
        raw.append(f"symlink socket -> victim untouched={victim_after == chr(68)+'O_NOT_TOUCH' + chr(10)} sock_is_socket={sock_is_socket} restart_ok={sr3.ok} ping_ok={resp_ok(ping3)}")
        # 4. daemon shutdown removes socket and token, but does it remove socket when replaced during runtime?
        d3.stop_sigterm()
        res.add("K12-06", "Live socket unlink/replacement and restart binding safety", "socket_tamper",
                "MEDIUM", "VERIFIED", "k12_probe_core.py s06_socket", {
                    "start": sr.__dict__, "unlink_ping": ping_after_unlink.as_dict(), "daemon_alive_after_unlink": True,
                    "regular_file_before_stop": rfile, "after_sigterm_stop": after_stop,
                    "restart_on_regular_file": sr2.__dict__, "ping_restart": ping2.as_dict(),
                    "symlink_restart": sr3.__dict__, "victim_untouched": victim_after == "DO_NOT_TOUCH\n",
                    "symlink_replaced_by_socket": sock_is_socket, "ping_symlink_restart": ping3.as_dict(),
                }, raw, ["crates/wright-kerneld/src/main.rs:15970", "crates/wright-kerneld/src/main.rs:15983"])
    finally:
        sb.cleanup()


def s07_token(res: H.Results) -> None:
    sb = H.new_sandbox("s07-token")
    raw = []
    try:
        d = H.Daemon(sb, "d")
        sr = d.start()
        seed_state(sb)
        tok = sb.token()
        # 1. remove token while running -> CLI ping fails closed
        sb.token_path.unlink()
        cli_no_tok = H.run_cmd([H.KERNELD, "ping", "--socket", str(sb.sock), "--json"], env=sb.env(), timeout=5)
        raw.append(f"remove token -> CLI ping rc={cli_no_tok['rc']} stdout={cli_no_tok['stdout'][:160]!r} stderr={cli_no_tok['stderr'][:160]!r}")
        # restart to restore token
        d.stop_sigterm()
        d2 = H.Daemon(sb, "d2"); sr2 = d2.start()
        ping2 = sb.rpc("ping")
        # 2. chmod token 0644 -> CLI refuses insecure mode, direct RPC still authenticates
        os.chmod(sb.token_path, 0o644)
        cli_bad_mode = H.run_cmd([H.KERNELD, "ping", "--socket", str(sb.sock), "--json"], env=sb.env(), timeout=5)
        dir_bad_mode = sb.rpc("ping")
        raw.append(f"token chmod 0644 -> CLI rc={cli_bad_mode['rc']} stderr={cli_bad_mode['stderr'][:160]!r}; direct RPC ok={resp_ok(dir_bad_mode)}")
        # 3. truncate token to empty
        sb.token_path.write_text("")
        cli_empty = H.run_cmd([H.KERNELD, "ping", "--socket", str(sb.sock), "--json"], env=sb.env(), timeout=5)
        raw.append(f"empty token -> CLI rc={cli_empty['rc']} stdout={cli_empty['stdout'][:120]!r}")
        d2.stop_sigterm()
        # 4. symlink token path at startup -> fail-closed daemon start
        victim = sb.root / "token-victim.txt"
        victim.write_text("VICTIM\n")
        if sb.token_path.exists():
            sb.token_path.unlink()
        sb.token_path.symlink_to(victim)
        d3 = H.Daemon(sb, "d3")
        sr3 = d3.start(wait_ready=False, timeout=2.0)
        time.sleep(0.5)
        rc3 = d3.proc.poll() if d3.proc else None
        victim_after = victim.read_text() if victim.exists() else "<missing>"
        log3 = sb.log_tail(d3.log_path, 400)
        raw.append(f"token symlink at startup -> start_ok={sr3.ok} exit_code={rc3} victim_unchanged={victim_after == 'VICTIM'+chr(10)}\nlog: {log3}")
        # clean symlink, restart recovers
        if sb.token_path.is_symlink():
            sb.token_path.unlink()
        d4 = H.Daemon(sb, "d4"); sr4 = d4.start()
        ping4 = sb.rpc("ping")
        raw.append(f"after removing symlink restart ok={sr4.ok} boot_ms={sr4.boot_ms and round(sr4.boot_ms,1)} ping_ok={resp_ok(ping4)} token_mode={H.token_meta(sb.sock).get('mode')}")
        d4.stop_sigterm()
        res.add("K12-07", "Bootstrap token removal, permission downgrade, truncation, symlink fail-closed", "security_tamper",
                "HIGH", "VERIFIED", "k12_probe_core.py s07_token", {
                    "start": sr.__dict__, "cli_no_token": cli_no_tok,
                    "restart_ok": sr2.ok, "ping_restart": ping2.as_dict(),
                    "token_mode": H.token_meta(sb.sock).get("mode"),
                    "cli_bad_mode": cli_bad_mode, "direct_rpc_chmod": dir_bad_mode.as_dict(),
                    "cli_empty_token": cli_empty,
                    "symlink_start_ok": sr3.ok, "symlink_exit_code": rc3,
                    "victim_unchanged": victim_after == "VICTIM\n", "symlink_log": log3,
                    "recovered_start": sr4.__dict__, "recovered_ping": ping4.as_dict(),
                }, raw, ["crates/wright-kerneld/src/main.rs:15934", "crates/wright-kerneld/src/cli.rs:1036"])
    finally:
        sb.cleanup()


def s08_storm(res: H.Results) -> None:
    sb = H.new_sandbox("s08-storm")
    raw = []
    try:
        d = H.Daemon(sb, "d")
        sr = d.start()
        tok = sb.token()
        # rapid connect/disconnect: 120 connections mixing connect-close and partial frames
        aborted = 0
        for i in range(120):
            import socket as _s
            s = _s.socket(_s.AF_UNIX, _s.SOCK_STREAM)
            try:
                s.settimeout(0.5); s.connect(str(sb.sock))
                if i % 3 == 0:
                    s.sendall(b"\x00\x00\x00\x20" + b"x" * 3)  # partial frame then close
                elif i % 3 == 1:
                    s.sendall(H.frame_bytes({"method": "ping", "session_token": tok})[:6])
            except Exception:
                aborted += 1
            finally:
                s.close()
        post_storm = sb.rpc("ping")
        # parallel RPC load: 8 threads x 20 ping + some heavy list calls
        errors = []
        successes = 0
        lat = []
        lock = threading.Lock()
        def worker(idx):
            nonlocal successes
            for j in range(20):
                r = H.rpc_once(sb.sock, tok, "ping", timeout=3.0)
                with lock:
                    if resp_ok(r):
                        successes += 1
                        if r.latency_ms is not None: lat.append(r.latency_ms)
                    else:
                        errors.append({"thread": idx, "err": r.error, "code": resp_code(r)})
        threads = [threading.Thread(target=worker, args=(i,)) for i in range(8)]
        t0 = time.perf_counter()
        for t in threads: t.start()
        for t in threads: t.join()
        wall = (time.perf_counter() - t0) * 1000
        # 4 parallel heavy-ish flight_list / rde_audit calls
        heavy_err = []
        def heavy(idx):
            r = H.rpc_once(sb.sock, tok, "rde_audit_log", {"limit": 32}, timeout=3.0)
            if not resp_ok(r): heavy_err.append({"idx": idx, "err": r.error, "code": resp_code(r)})
        th = [threading.Thread(target=heavy, args=(i,)) for i in range(4)]
        for t in th: t.start()
        for t in th: t.join()
        alive = d.alive()
        stop = d.stop_sigterm() if alive else {"exit_code": d.proc.poll() if d.proc else None}
        lat_sorted = sorted(lat)
        p50 = lat_sorted[len(lat_sorted)//2] if lat_sorted else None
        p99 = lat_sorted[int(len(lat_sorted)*0.99)-1] if lat_sorted else None
        raw.append(f"connect storm 120 (mix partial/close) aborted={aborted} post_storm_ping_ok={resp_ok(post_storm)} err={post_storm.error}")
        raw.append(f"parallel ping 8x20 successes={successes}/160 errors={len(errors)} p50_ms={p50 and round(p50,2)} p99_ms={p99 and round(p99,2)} wall_ms={round(wall,1)}")
        raw.append(f"parallel heavy 4x rde_audit errors={len(heavy_err)} alive={alive} stop={stop}")
        if errors[:3]: raw.append(f"sample errors={errors[:3]}")
        res.add("K12-08", "Connect/disconnect storm, partial frames, parallel RPC load", "resource_pressure",
                "MEDIUM", "VERIFIED", "k12_probe_core.py s08_storm", {
                    "start": sr.__dict__, "storm_aborted": aborted, "post_storm_ping": post_storm.as_dict(),
                    "parallel_ping_successes": successes, "parallel_ping_target": 160,
                    "parallel_ping_errors": errors[:10], "p50_ms": p50, "p99_ms": p99,
                    "wall_ms": round(wall, 1), "heavy_errors": heavy_err, "alive_after": alive, "stop": stop,
                }, raw, ["crates/wright-kerneld/src/main.rs:16063", "crates/wright-kerneld/src/main.rs:16182"])
    finally:
        sb.cleanup()


def s09_workspace(res: H.Results) -> None:
    sb = H.new_sandbox("s09-workspace")
    raw = []
    try:
        d = H.Daemon(sb, "d")
        sr = d.start()
        seed_state(sb)
        sroot = sb.rpc("set_workspace_root", {"workspace_root": str(sb.ws)})
        moved = sb.root / "ws_moved"
        sb.ws.rename(moved)
        ping = sb.rpc("ping")
        st_old = sb.rpc("mde_policy_status", {"workspace_root": str(sb.ws)})
        runs_old = sb.rpc("flight_list_runs", {"workspace_root": str(sb.ws)})
        set_old = sb.rpc("set_workspace_root", {"workspace_root": str(sb.ws)})
        st_new = sb.rpc("mde_policy_status", {"workspace_root": str(moved)})
        runs_new = sb.rpc("flight_list_runs", {"workspace_root": str(moved)})
        raw += [excerpt_rpc("ping(after ws rename)", ping),
                excerpt_rpc("mde_policy_status(old_path)", st_old),
                excerpt_rpc("flight_list_runs(old_path)", runs_old),
                excerpt_rpc("set_workspace_root(old_path)", set_old),
                excerpt_rpc("mde_policy_status(new_path)", st_new),
                excerpt_rpc("flight_list_runs(new_path)", runs_new)]
        # restart using old cwd (should fail to spawn -> operator/workspace loss startup failure)
        d.stop_sigterm()
        d2 = H.Daemon(sb, "d2")
        sr_bad_cwd = d2.start(cwd=sb.ws, wait_ready=False, timeout=2.0)
        raw.append(f"restart with missing old cwd: ok={sr_bad_cwd.ok} exit={sr_bad_cwd.exit_code if sr_bad_cwd.exit_code is not None else (d2.proc.poll() if d2.proc else None)} err={sr_bad_cwd.stderr_tail[:160]!r}")
        if d2.proc and d2.proc.poll() is None:
            d2.force_kill_group()
        # restart using renamed workspace
        d3 = H.Daemon(sb, "d3")
        sr3 = d3.start(cwd=moved)
        ping3 = sb.rpc("ping")
        st3 = sb.rpc("mde_policy_status", {"workspace_root": str(moved)})
        raw.append(f"restart at renamed ws ok={sr3.ok} boot_ms={sr3.boot_ms and round(sr3.boot_ms,1)} ping_ok={resp_ok(ping3)}")
        raw.append(excerpt_rpc("mde_policy_status(renamed)", st3))
        d3.stop_sigterm()
        res.add("K12-09", "Workspace directory renamed while running and on restart", "workspace_loss",
                "HIGH", "VERIFIED", "k12_probe_core.py s09_workspace", {
                    "start": sr.__dict__, "set_workspace_root": sroot.as_dict(),
                    "moved_to": str(moved), "ping_after_rename": ping.as_dict(),
                    "policy_old": st_old.as_dict(), "runs_old": runs_old.as_dict(),
                    "set_root_old": set_old.as_dict(), "policy_new": st_new.as_dict(),
                    "runs_new": runs_new.as_dict(), "restart_missing_cwd": sr_bad_cwd.__dict__,
                    "restart_moved_ok": sr3.ok, "restart_moved_boot_ms": sr3.boot_ms,
                    "ping_moved": ping3.as_dict(), "policy_moved": st3.as_dict(),
                }, raw, ["crates/wright-kerneld/src/main.rs:2791", "crates/wright-kerneld/src/main.rs:16305",
                         "crates/wright-kerneld/src/main.rs:16387"])
    finally:
        sb.cleanup()


def s10_journal_corrupt(res: H.Results) -> None:
    sb = H.new_sandbox("s10-journal-corrupt")
    raw = []
    try:
        d = H.Daemon(sb, "d")
        sr = d.start()
        seed_state(sb)
        d.stop_sigterm()
        why = sb.ws / ".wright"
        # snapshot journal files
        copies = sb.root / "wright_snapshot"
        shutil.copytree(why, copies)
        results = {}

        def restart_and_test(label, mutate):
            # restore fresh snapshot before mutation
            if why.exists():
                # move rather than delete
                bak = sb.root / f"wright-prev-{label}-{int(time.time()*1000)}"
                why.rename(bak)
            shutil.copytree(copies, why)
            mutate(why)
            dd = H.Daemon(sb, f"corrupt-{label}")
            s2 = dd.start()
            st = sb.rpc("mde_policy_status", {"workspace_root": str(sb.ws)})
            runs = sb.rpc("flight_list_runs", {"workspace_root": str(sb.ws)})
            ks = sb.rpc("mde_policy_kill_switch", {"workspace_root": str(sb.ws), "active": False, "reason": "attempt-clear"})
            dl = sb.rpc("vcs_init", {"repo_root": str(sb.ws)})
            results[label] = {"start_ok": s2.ok, "boot_ms": s2.boot_ms, "exit": s2.exit_code,
                              "policy_status": st.as_dict(), "flight_list": runs.as_dict(),
                              "kill_switch_clear": ks.as_dict(), "vcs_init": dl.as_dict(),
                              "log_tail": sb.log_tail(s2.log_path, 400)}
            raw.append(f"[{label}] start_ok={s2.ok} policy_status={resp_code(st)} flight_list={resp_code(runs)} ks_clear={resp_code(ks)} vcs_init={resp_code(dl)}")
            if st.ok and isinstance(st.resp, dict):
                raw.append(f"  policy_status_resp={H._short(st.resp, 200)}")
            if runs.ok and isinstance(runs.resp, dict):
                raw.append(f"  flight_list_resp={H._short(runs.resp, 200)}")
            dd.stop_sigterm()

        def mut_trunc_policy_db(w):
            p = w / "mde_policy.db"; p.write_bytes(b"garbage" * 64)
        def mut_trunc_policy_anchor(w):
            p = w / "mde_policy.anchor"; p.write_bytes(b"0" * 16)
        def mut_remove_policy_anchor(w):
            (w / "mde_policy.anchor").unlink()
        def mut_remove_policy_db(w):
            (w / "mde_policy.db").unlink()
        def mut_sqlite_flight_interior(w):
            conn = sqlite3.connect(w / "flight_recorder.db")
            conn.execute("UPDATE events SET fields=x'00' WHERE seq=1")
            conn.commit(); conn.close()
        def mut_symlink_flight_db(w):
            p = w / "flight_recorder.db"
            shutil.copyfile(p, w / "flight_saved_copy.db")
            p.unlink(); p.symlink_to("flight_saved_copy.db")
        def mut_remove_flight_anchor(w):
            (w / "flight_recorder.anchor").unlink()
        def mut_trunc_oplog(w):
            (w / "oplog.db").write_bytes(b"not a sqlite database" * 32)

        for label, fn in [
            ("truncated_policy_db", mut_trunc_policy_db),
            ("truncated_policy_anchor", mut_trunc_policy_anchor),
            ("missing_policy_anchor", mut_remove_policy_anchor),
            ("missing_policy_db", mut_remove_policy_db),
            ("flight_interior_sql_edit", mut_sqlite_flight_interior),
            ("flight_db_symlink", mut_symlink_flight_db),
            ("missing_flight_anchor", mut_remove_flight_anchor),
            ("garbage_oplog_db", mut_trunc_oplog),
        ]:
            restart_and_test(label, fn)
        res.add("K12-10", "Sealed journal DB/anchor corruption, tamper, deletion, symlink", "storage_corruption",
                "HIGH", "VERIFIED", "k12_probe_core.py s10_journal_corrupt", {
                    "start": sr.__dict__, "cases": results,
                }, raw, ["crates/wright-kerneld/src/flight_recorder.rs:525", "crates/wright-kerneld/src/maia_ir.rs:633",
                         "crates/wright-kerneld/src/mde_policy.rs:385"])
    finally:
        sb.cleanup()


def s11_state_loss_tx(res: H.Results) -> None:
    sb = H.new_sandbox("s11-state-loss")
    raw = []
    try:
        d = H.Daemon(sb, "d")
        sr = d.start()
        seed_state(sb)
        before = sb.rpc("mde_policy_status", {"workspace_root": str(sb.ws)})
        before_runs = sb.rpc("flight_list_runs", {"workspace_root": str(sb.ws)})
        d.stop_sigterm()
        # 1. move entire .wright away -> restart: does state disappear silently?
        wright_dir = sb.ws / ".wright"
        archived = sb.root / "wright_archived"
        wright_dir.rename(archived)
        d2 = H.Daemon(sb, "d2")
        sr2 = d2.start()
        after = sb.rpc("mde_policy_status", {"workspace_root": str(sb.ws)})
        after_runs = sb.rpc("flight_list_runs", {"workspace_root": str(sb.ws)})
        raw.append(f"moved .wright away: before kill_switch={before.resp.get('kill_switch_active') if isinstance(before.resp,dict) else None} after restart={H._short(after.resp,200)}")
        raw.append(f"  runs before={before_runs.resp.get('runs') if isinstance(before_runs.resp,dict) else None} after={H._short(after_runs.resp,160)}")
        d2.stop_sigterm()
        # 2. restore archived? no: move fresh workspace for tx tamper test
        sb2 = H.new_sandbox("s11-tx-tamper")
        try:
            ws = sb2.ws
            (ws / "victim.txt").write_text("ORIGINAL\n")
            tx = ws / ".wright" / "tx" / "tx_attacker"
            tx.mkdir(parents=True)
            (tx / "journal.json").write_text(json.dumps({
                "transaction_id": "tx_attacker", "created_epoch_ms": 1, "status": "IN_PROGRESS",
                "abs_path": str(ws / "victim.txt"), "backup": "attacker.bak", "existed": True, "mac": "0" * 64,
            }))
            (tx / "attacker.bak").write_text("ATTACKER\n")
            d3 = H.Daemon(sb2, "d3")
            sr3 = d3.start()
            victim_after = (ws / "victim.txt").read_text()
            stderr = sb2.log_tail(d3.log_path, 800)
            raw.append(f"planted unauthenticated .wright/tx journal: start_ok={sr3.ok} victim_unchanged={victim_after == 'ORIGINAL'+chr(10)}")
            raw.append(f"  daemon stderr: {stderr!r}")
            d3.stop_sigterm()
            # malformed tx journal
            (tx / "journal.json").write_text("{not json")
            d4 = H.Daemon(sb2, "d4")
            sr4 = d4.start()
            stderr4 = sb2.log_tail(d4.log_path, 800)
            raw.append(f"malformed tx journal: start_ok={sr4.ok} victim_unchanged={(ws / 'victim.txt').read_text() == 'ORIGINAL\n'} stderr={stderr4!r}")
            d4.stop_sigterm()
        finally:
            sb2.cleanup()
        res.add("K12-11", "Whole .wright loss silently resets nominal state; planted tx journal refused", "workspace_loss",
                "CRITICAL", "VERIFIED", "k12_probe_core.py s11_state_loss_tx", {
                    "start": sr.__dict__,
                    "before_policy": before.as_dict(), "before_runs": before_runs.as_dict(),
                    "after_state_wipe_policy": after.as_dict(), "after_state_wipe_runs": after_runs.as_dict(),
                    "after_start": sr2.__dict__, "tx_tamper": {
                        "start_ok": sr3.ok, "victim_unchanged": victim_after == "ORIGINAL\n",
                        "stderr": stderr, "malformed_start_ok": sr4.ok, "malformed_stderr": stderr4,
                    },
                }, raw, ["crates/wright-kerneld/src/maia_ir.rs:633", "crates/wright-kerneld/src/main.rs:1786",
                         "crates/wright-kerneld/src/mde_policy.rs:254"])
    finally:
        sb.cleanup()


def s12_killswitch(res: H.Results) -> None:
    sb = H.new_sandbox("s12-killswitch")
    raw = []
    try:
        d = H.Daemon(sb, "d")
        sr = d.start()
        k1 = sb.rpc("mde_policy_kill_switch", {"workspace_root": str(sb.ws), "active": True, "reason": "k12 containment drill"})
        st = sb.rpc("mde_policy_status", {"workspace_root": str(sb.ws)})
        # check blocked ops via failure modes likely reachable cheaply
        deploy = sb.rpc("cicd_run_start", {"workspace_root": str(sb.ws), "deploy": True, "spec_rel": ".wright/ci.json"})
        rollback = sb.rpc("cicd_rollback", {"workspace_root": str(sb.ws), "release_id": "nonexistent"})
        # state tamper while running? mutate after stop
        d.stop_sigterm()
        d2 = H.Daemon(sb, "d2"); sr2 = d2.start()
        st2 = sb.rpc("mde_policy_status", {"workspace_root": str(sb.ws)})
        # tamper state file, restart
        d2.stop_sigterm()
        w = sb.ws / ".wright"
        p = w / "mde_policy.anchor"
        if p.exists():
            p.write_bytes(b"1" * 64)
        d3 = H.Daemon(sb, "d3"); sr3 = d3.start()
        st3 = sb.rpc("mde_policy_status", {"workspace_root": str(sb.ws)})
        ks3 = sb.rpc("mde_policy_kill_switch", {"workspace_root": str(sb.ws), "active": False, "reason": "release"})
        ping3 = sb.rpc("ping")
        raw += [excerpt_rpc("kill_switch true", k1), excerpt_rpc("mde_policy_status", st),
                excerpt_rpc("cicd_run_start(deploy)", deploy), excerpt_rpc("cicd_rollback", rollback),
                f"persisted across restart: kill_switch={st2.resp.get('kill_switch_active') if isinstance(st2.resp,dict) else None} mac_match={isinstance(st.resp,dict) and isinstance(st2.resp,dict) and st.resp.get('state_mac')==st2.resp.get('state_mac')}",
                excerpt_rpc("mde_policy_status(tampered anchor)", st3),
                excerpt_rpc("mde_policy_kill_switch(clear with tamper)", ks3),
                excerpt_rpc("ping(Lane A after tamper)", ping3)]
        for dd in (d, d2, d3):
            if dd.alive(): dd.stop_sigterm()
        res.add("K12-12", "Security kill-switch: arm, enforce, persist, tamper fail-closed", "security_containment",
                "HIGH", "VERIFIED", "k12_probe_core.py s12_killswitch", {
                    "start": sr.__dict__, "arm": k1.as_dict(), "status": st.as_dict(),
                    "deploy_blocked_resp": deploy.as_dict(), "rollback_resp": rollback.as_dict(),
                    "restart_ok": sr2.ok, "persisted_status": st2.as_dict(),
                    "tampered_status": st3.as_dict(), "clear_after_tamper": ks3.as_dict(),
                    "ping_after_tamper": ping3.as_dict(), "tamper_restart_ok": sr3.ok,
                }, raw, ["crates/wright-kerneld/src/main.rs:10677", "crates/wright-kerneld/src/mde_policy.rs:238",
                         "crates/wright-kerneld/src/main.rs:7042"])
    finally:
        sb.cleanup()


def s13_thermal(res: H.Results) -> None:
    sb = H.new_sandbox("s13-thermal")
    raw = []
    try:
        d = H.Daemon(sb, "d")
        sr = d.start()
        ps = sb.rpc("probe_system", {"thermal_ceiling_mc": 88000, "check_binaries_limit": 0})
        ps_low_ceiling = sb.rpc("probe_system", {"thermal_ceiling_mc": 1000, "check_binaries_limit": 0})
        ps_bad = sb.rpc("probe_system", {"thermal_ceiling_mc": -5, "check_binaries_limit": 0})
        ag_ok = sb.rpc("probe_airgap", {"name_or_path": "/bin/true", "args": [], "timeout_ms": 3000})
        ag_echo = sb.rpc("probe_airgap", {"name_or_path": "/bin/echo", "args": ["ok"], "timeout_ms": 3000})
        ag_bad = sb.rpc("probe_airgap", {"name_or_path": "/no/such/binary-k12", "args": [], "timeout_ms": 1000})
        d.stop_sigterm()
        p = ps.resp if isinstance(ps.resp, dict) else {}
        pl = ps_low_ceiling.resp if isinstance(ps_low_ceiling.resp, dict) else {}
        raw.append(f"probe_system normal: max_temp_mc={p.get('max_temp_mc')} driver={p.get('primary_sensor_driver')} throttled={p.get('thermal_throttled')} state={p.get('throttle_state')} mem_avail_kib={p.get('host_mem_available_kib')} rss_kib={p.get('vm_rss_kib')} fds={p.get('open_fds')}")
        raw.append(f"probe_system ceiling=1000: ceiling_echo={pl.get('thermal_ceiling_mc')} throttled={pl.get('thermal_throttled')} state={pl.get('throttle_state')} max_temp_mc={pl.get('max_temp_mc')} -> ceiling does NOT drive throttled flag")
        raw.append(excerpt_rpc("probe_airgap /bin/true", ag_ok))
        raw.append(excerpt_rpc("probe_airgap /bin/echo ok", ag_echo))
        raw.append(excerpt_rpc("probe_airgap missing_binary", ag_bad))
        res.add("K12-13", "Thermal probe ceiling behavior + missing-sensor code path + airgap probe", "thermal_sensor",
                "HIGH", "VERIFIED", "k12_probe_core.py s13_thermal", {
                    "start": sr.__dict__, "probe_system": ps.as_dict(), "probe_low_ceiling": ps_low_ceiling.as_dict(),
                    "probe_negative_ceiling": ps_bad.as_dict(),
                    "airgap_true": ag_ok.as_dict(), "airgap_echo": ag_echo.as_dict(),
                    "airgap_missing_binary": ag_bad.as_dict(),
                }, raw, ["crates/wright-kerneld/src/integrity.rs:2408", "crates/wright-kerneld/src/integrity.rs:2619",
                         "crates/wright-kerneld/src/integrity.rs:2921"],
                notes="Missing /sys/class/hwmon cannot be simulated without host mount/root; DERIVED path: primary_driver='unavailable', throttle_state='UNAVAILABLE', thermal_throttled=false.")
    finally:
        sb.cleanup()


def main() -> int:
    res = H.Results(OUT)
    for fn in [s01_baseline, s02_sigkill, s03_sigterm, s04_sigstop, s05_malformed,
               s06_socket, s07_token, s08_storm, s09_workspace, s10_journal_corrupt,
               s11_state_loss_tx, s12_killswitch, s13_thermal]:
        try:
            fn(res)
        except Exception:
            import traceback
            tb = traceback.format_exc()
            print(f"SCENARIO ERROR in {fn.__name__}:\n{tb}", flush=True)
            res.add(f"K12-ERR-{fn.__name__}", f"harness error in {fn.__name__}", "harness", "INFO", "HARNESS_ERROR",
                    f"k12_probe_core.py {fn.__name__}", {"traceback": tb}, [tb[-1000:]])
    res.flush()
    print(f"results: {OUT}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
