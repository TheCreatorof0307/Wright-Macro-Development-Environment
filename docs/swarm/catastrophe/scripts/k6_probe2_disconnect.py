#!/usr/bin/env python3
"""P2/P6: Disconnect, daemon kill/restart, SHM lease race, orphan process checks."""
from __future__ import annotations

import hashlib
import json
import os
import signal
import sys
import threading
import time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from k6_common import KernelSandbox, RpcClient


def digest(tag: str) -> str:
    return hashlib.blake2b(tag.encode(), digest_size=32).hexdigest()


def pid_alive(pid: int) -> bool:
    try:
        os.kill(pid, 0)
        return True
    except OSError:
        return False


def find_temp_proc_by_cwd(sb: str) -> list[dict]:
    out = []
    for name in os.listdir("/proc"):
        if not name.isdigit():
            continue
        pid = int(name)
        try:
            with open(f"/proc/{pid}/cmdline", "rb") as f:
                cmd = f.read().replace(b"\x00", b" ").decode(errors="replace").strip()
            cwd = os.readlink(f"/proc/{pid}/cwd")
        except OSError:
            continue
        if cwd.startswith(sb) and pid != os.getpid():
            out.append({"pid": pid, "cmd": cmd[:120], "cwd": cwd})
    return out


def main():
    sb = KernelSandbox("p2disc").start()
    sb.make_workspace_files()
    rep = {"sandbox": sb.base}
    try:
        ctrl = RpcClient(sb.sock, timeout=4.0)
        ctrl.call("set_workspace_root", {"workspace_root": sb.ws})

        # 1. Client disconnects after sending flight_record_event; side effect still applied.
        a = RpcClient(sb.sock, timeout=2.0)
        a.send("flight_record_event", {
            "workspace_root": sb.ws, "run_id": "orphanrun1", "stage": "compile",
            "input_blake3": digest("x"), "output_blake3": digest("y"), "exit_code": 0,
        })
        a.close()
        time.sleep(0.25)
        rp = ctrl.call("flight_replay_run", {"workspace_root": sb.ws, "run_id": "orphanrun1"}, timeout=3.0)
        rep["flight_after_disconnect"] = {k: rp.get(k) for k in ("ok", "run_id", "events_replayed", "chain_valid", "error")}

        # 2. Client disconnects immediately after job_spawn (PTY shell and non-PTY sleep).
        for label, params in [
            ("pty_shell", {"shell_mode": True, "cwd": sb.ws, "cols": 80, "rows": 24}),
            ("nonpty_sleep", {"name_or_path": "/usr/bin/sleep", "args": ["30"], "cwd": sb.ws, "use_pty": False, "cols": 80, "rows": 24}),
        ]:
            x = RpcClient(sb.sock, timeout=2.0)
            x.send("job_spawn", params)
            x.close()
        time.sleep(0.45)
        jl = ctrl.call("job_list", timeout=3.0)
        jobs = jl.get("jobs", [])
        rep["orphan_jobs_after_disconnect"] = [
            {"job_id": j.get("job_id"), "tool": j.get("tool"), "state": j.get("state"),
             "pid": j.get("pid"), "use_pty": j.get("use_pty")} for j in jobs
        ]
        job_pids = [(j.get("job_id"), j.get("pid"), j.get("tool")) for j in jobs if j.get("pid")]

        # 3. SHM lease race: A sends negotiate_shm and closes; B stays live; C negotiates.
        shm_seq = []
        for rnd in range(3):
            tok = ctrl.token
            a = RpcClient(sb.sock, timeout=1.0, token=tok)
            # Send negotiate_shm request then close before reading response.
            a.send("negotiate_shm")
            a.close()
            time.sleep(0.03)
            b = RpcClient(sb.sock, timeout=1.0, token=tok)
            b.call("ping", timeout=1.0)
            c = RpcClient(sb.sock, timeout=1.0, token=tok)
            r = c.call("negotiate_shm", timeout=1.0)
            shm_seq.append({"round": rnd, "C_ok": r.get("ok"), "C_attached": r.get("attached"),
                            "C_reason": r.get("reason"), "C_transport": r.get("shm_transport")})
            c.close()
            b.close()
            time.sleep(0.03)
        z = RpcClient(sb.sock, timeout=1.0, token=ctrl.token)
        rz = z.call("negotiate_shm", timeout=1.0)
        shm_seq.append({"post_all_closed": True, "ok": rz.get("ok"), "attached": rz.get("attached"),
                        "reason": rz.get("reason")})
        z.close()
        rep["shm_lease_race"] = shm_seq

        # 4. Load threads, SIGKILL daemon, restart on same socket, old token must be rejected.
        stop = threading.Event()
        errors = []
        def loader(idx: int):
            try:
                cl = RpcClient(sb.sock, timeout=3.0, token=ctrl.token)
                while not stop.is_set():
                    cl.call("ping", timeout=2.0)
                    cl.call("flight_record_event", {
                        "workspace_root": sb.ws, "run_id": f"load{idx}", "stage": "test",
                        "input_blake3": digest(f"li{idx}{time.time_ns()}"),
                        "output_blake3": digest("lo"), "exit_code": 0,
                    }, timeout=2.0)
            except Exception as e:  # noqa: BLE001
                errors.append(f"{type(e).__name__}:{e}")
        threads = [threading.Thread(target=loader, args=(i,), daemon=True) for i in range(2)]
        for t in threads:
            t.start()
        time.sleep(0.35)
        old_token = ctrl.token
        old_pid = sb.pid
        try:
            os.killpg(old_pid, signal.SIGKILL)
        except OSError:
            pass
        try:
            sb.proc.wait(timeout=2.0)
        except Exception:  # noqa: BLE001
            pass
        time.sleep(0.2)
        stop.set()
        for t in threads:
            t.join(timeout=3.0)
        rep["kill_under_load"] = {
            "old_pid": old_pid,
            "client_errors_sample": errors[:4],
            "client_error_count": len(errors),
        }
        # Orphan check after daemon SIGKILL: job processes should not outlive the daemon.
        orphan_states = []
        for jid, pid, tool in job_pids:
            alive = pid_alive(int(pid)) if pid else False
            orphan_states.append({"job_id": jid, "tool": tool, "pid": pid, "alive_after_daemon_sigkill": alive})
        rep["jobs_after_daemon_sigkill"] = orphan_states
        # Also scan processes whose cwd is the temp sandbox.
        time.sleep(0.25)
        rep["sandbox_processes_after_sigkill"] = find_temp_proc_by_cwd(sb.base)
        # Kill any our temp orphan processes before restart (only pids whose cwd is our sandbox).
        for pp in rep["sandbox_processes_after_sigkill"]:
            try:
                os.kill(pp["pid"], signal.SIGKILL)
            except OSError:
                pass

        # Restart a fresh daemon on the same socket path
        ctrl.close()
        t0 = time.time()
        sb.start(wait_s=10.0)
        new_token = open(sb.sock + ".token", "r").read().strip()
        restart_ok = False
        new_ping = None
        old_resp = None
        try:
            c_new = RpcClient(sb.sock, timeout=2.0, token=new_token)
            new_ping = c_new.call("ping", timeout=2.0)
            c_new.close()
            restart_ok = bool(new_ping.get("ok"))
            c_old = RpcClient(sb.sock, timeout=2.0, token=old_token)
            old_resp = c_old.call("ping", timeout=2.0)
            c_old.close()
        except Exception as e:  # noqa: BLE001
            restart_ok = False
            new_ping = {"error": f"{type(e).__name__}:{e}"}
        rep["restart_after_sigkill"] = {
            "restart_ms": round((time.time() - t0) * 1000, 1),
            "pid": sb.pid,
            "new_token_ping_ok": bool(new_ping.get("ok")) if isinstance(new_ping, dict) else None,
            "new_token_status": new_ping.get("status") if isinstance(new_ping, dict) else None,
            "old_token_ok": old_resp.get("ok") if isinstance(old_resp, dict) else None,
            "old_token_code": old_resp.get("code") if isinstance(old_resp, dict) else None,
            "old_token_error": (old_resp.get("error") or "")[:80] if isinstance(old_resp, dict) else None,
        }

        # 5. Clean SIGTERM shutdown kills active non-PTY job and removes token/socket
        ctrl2 = RpcClient(sb.sock, timeout=3.0)
        ctrl2.call("set_workspace_root", {"workspace_root": sb.ws})
        sp = ctrl2.call("job_spawn", {"name_or_path": "/usr/bin/sleep", "args": ["30"], "cwd": sb.ws,
                                      "use_pty": False, "cols": 80, "rows": 24}, timeout=3.0)
        sleep_pid = sp.get("pid")
        ctrl2.close()
        term_pid = sb.pid
        try:
            os.kill(term_pid, signal.SIGTERM)
        except OSError:
            pass
        try:
            sb.proc.wait(timeout=4.0)
        except Exception:  # noqa: BLE001
            pass
        time.sleep(0.25)
        rep["sigterm_cleanup"] = {
            "daemon_exited": sb.proc.poll() is not None if sb.proc else None,
            "job_pid": sleep_pid,
            "job_alive_after_daemon_sigterm": bool(sleep_pid and pid_alive(int(sleep_pid))),
            "socket_exists": os.path.exists(sb.sock),
            "token_exists": os.path.exists(sb.sock + ".token"),
        }
        # Kill our temp sleep if still alive
        if sleep_pid and pid_alive(int(sleep_pid)):
            try:
                os.kill(int(sleep_pid), signal.SIGKILL)
            except OSError:
                pass
        rep["daemon_stderr_bytes"] = len(sb.read_err())
        if sb.read_err():
            rep["daemon_stderr_tail"] = sb.read_err()[-400:]
    finally:
        sb.stop()
    print(json.dumps(rep, indent=2, sort_keys=True))


if __name__ == "__main__":
    main()
