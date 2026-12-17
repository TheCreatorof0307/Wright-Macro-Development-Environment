#!/usr/bin/env python3
"""K12 resource exhaustion, wire/upgrade mismatch, and operator-mistake probes."""

from __future__ import annotations

import json
import os
import shutil
import signal
import socket
import sys
import threading
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import k12_chaos_harness as H  # noqa: E402

OUT = Path("/tmp/opencode/catsweep-k12-results/resources.json")


def resp_ok(r: H.RpcResult) -> bool:
    return bool(r.ok and isinstance(r.resp, dict) and r.resp.get("ok"))


def s14_nofile(res: H.Results) -> None:
    cases = {}
    raw = []
    for lim in [32, 64, 128, 256]:
        sb = H.new_sandbox(f"s14-nofile-{lim}")
        try:
            d = H.Daemon(sb, "d", rlimits={"RLIMIT_NOFILE": (lim, lim)})
            sr = d.start(timeout=6.0)
            case = {"limit": lim, "start": sr.__dict__}
            if sr.ok:
                ping = sb.rpc("ping")
                seq_err = 0
                for _ in range(24):
                    r = sb.rpc("ping", timeout=1.0)
                    if not resp_ok(r): seq_err += 1
                par_err = []
                def one(i):
                    r = H.rpc_once(sb.sock, sb.token(), "ping", timeout=2.0)
                    if not resp_ok(r): par_err.append(r.error)
                th = [threading.Thread(target=one, args=(i,)) for i in range(8)]
                for t in th: t.start()
                for t in th: t.join()
                ps = sb.rpc("probe_system", {"check_binaries_limit": 0})
                fds = ps.resp.get("open_fds") if isinstance(ps.resp, dict) else None
                # Hold 80 idle connections to drive the daemon toward EMFILE.
                held = []
                import socket as _sock
                for i in range(80):
                    so = _sock.socket(_sock.AF_UNIX, _sock.SOCK_STREAM)
                    so.settimeout(0.3)
                    try:
                        so.connect(str(sb.sock))
                        held.append(so)
                    except Exception:
                        so.close()
                        break
                time.sleep(0.2)
                ping_held = sb.rpc("ping", timeout=1.0)
                after_close = None
                for so in held:
                    try: so.close()
                    except Exception: pass
                time.sleep(0.4)
                ping_after = sb.rpc("ping", timeout=2.0)
                stop = d.stop_sigterm()
                case.update({"ping_ok": resp_ok(ping), "seq_errors_24": seq_err,
                             "parallel_errors_8": len(par_err), "parallel_err_sample": par_err[:3],
                             "open_fds": fds, "held_conns": len(held),
                             "ping_while_fd_saturated_ok": resp_ok(ping_held),
                             "ping_while_fd_saturated_err": ping_held.error,
                             "ping_after_fd_release_ok": resp_ok(ping_after),
                             "ping_after_fd_release_err": ping_after.error,
                             "stop": stop, "alive": d.alive()})
                raw.append(f"NOFILE={lim}: start_ok=True boot_ms={sr.boot_ms and round(sr.boot_ms,1)} ping={resp_ok(ping)} seq_err={seq_err}/24 par_err={len(par_err)}/8 fds={fds} held={len(held)} ping_sat={resp_ok(ping_held)} ping_after={resp_ok(ping_after)} stop={stop['exit_code']}")
            else:
                raw.append(f"NOFILE={lim}: start_ok=False exit={sr.exit_code} boot_ms={sr.boot_ms} stderr_tail={sr.stderr_tail[-240:]!r}")
            cases[str(lim)] = case
        finally:
            sb.cleanup()
    res.add("K12-14", "Low RLIMIT_NOFILE + held-connection FD saturation", "resource_exhaustion",
            "MEDIUM", "VERIFIED", "k12_probe_resources.py s14_nofile", {"cases": cases}, raw,
            ["crates/wright-kerneld/src/main.rs:15967", "crates/wright-kerneld/src/main.rs:16075"])


def s15_fsize_storage(res: H.Results) -> None:
    raw = []
    cases = {}
    # A. RLIMIT_FSIZE below 4 MiB SHM arena -> startup SIGXFSZ
    for lim in [1024 * 1024, 4 * 1024 * 1024]:
        sb = H.new_sandbox(f"s15-fsize-{lim}")
        try:
            d0 = H.Daemon(sb, "seed")
            d0.start()
            sb.rpc("mde_policy_kill_switch", {"workspace_root": str(sb.ws), "active": False, "reason": "seed"})
            d0.stop_sigterm()
            d = H.Daemon(sb, "limited", rlimits={"RLIMIT_FSIZE": (lim, lim)})
            sr = d.start(timeout=5.0)
            case = {"limit": lim, "start_ok": sr.ok, "boot_ms": sr.boot_ms, "start_exit": sr.exit_code,
                    "start_stderr": sr.stderr_tail[-300:]}
            if sr.ok:
                # 4.5 MiB CRUD create exceeds 4 MiB per-file limit -> SIGXFSZ mid-write.
                r = sb.rpc("crud_create", {"workspace_root": str(sb.ws), "rel_path": "big.txt",
                                           "kind": "file", "content": "A" * (4 * 1024 * 1024 + 512 * 1024)}, timeout=5.0)
                time.sleep(0.25)
                leftovers = [{"path": str(p.relative_to(sb.ws)), "size": p.stat().st_size}
                             for p in sb.ws.rglob("*") if p.is_file() and ("wright-tmp" in p.name or p.name == "big.txt")]
                case.update({"rpc_transport_ok": r.ok, "rpc_error": r.error, "rpc_resp": H._jsonable(r.resp),
                             "proc_exit_after": d.proc.poll() if d.proc else None,
                             "daemon_alive_after": d.alive(),
                             "workspace_leftovers": leftovers,
                             "stderr_tail": sb.log_tail(d.log_path, 400)})
                raw.append(f"FSIZE={lim}: start_ok=True boot_ms={round(sr.boot_ms or 0,1)} crud_4.5MiB transport_ok={r.ok} err={r.error} exit_after={case['proc_exit_after']} alive={d.alive()} leftovers={leftovers}")
                if d.alive(): d.stop_sigterm()
                else: d.wait(1)
            else:
                raw.append(f"FSIZE={lim}: start_ok=False exit={sr.exit_code} stderr={sr.stderr_tail[-240:]!r}")
            time.sleep(0.2)
            d2 = H.Daemon(sb, "recover")
            sr2 = d2.start()
            st = sb.rpc("mde_policy_status", {"workspace_root": str(sb.ws)})
            cr = sb.rpc("crud_read", {"workspace_root": str(sb.ws), "rel_path": "big.txt", "max_bytes": 64})
            orphan_after = [str(p.relative_to(sb.ws)) for p in sb.ws.rglob("*") if p.is_file() and "wright-tmp" in p.name]
            case.update({"recover_start_ok": sr2.ok, "recover_boot_ms": sr2.boot_ms,
                         "policy_status_after": st.as_dict(), "crud_read_after": cr.as_dict(),
                         "orphan_tmp_after_restart": orphan_after,
                         "recover_log": sb.log_tail(sr2.log_path, 300)})
            raw.append(f"  FSIZE={lim} restart ok={sr2.ok} policy_ok={resp_ok(st)} crud_read_status={cr.resp.get('code') if isinstance(cr.resp,dict) else None} orphan_tmp_after_restart={orphan_after}")
            d2.stop_sigterm()
            cases[f"fsize_{lim}"] = case
        finally:
            sb.cleanup()

    # B. read-only .wright directory -> daemon silently repairs mode to 0700 on write open?
    sb = H.new_sandbox("s15-readonly")
    try:
        d0 = H.Daemon(sb, "seed"); d0.start()
        sb.rpc("mde_policy_kill_switch", {"workspace_root": str(sb.ws), "active": False, "reason": "seed"})
        d0.stop_sigterm()
        w = sb.ws / ".wright"
        os.chmod(w, 0o500)
        mode_before = oct(os.stat(w).st_mode & 0o777)
        d = H.Daemon(sb, "ro"); sr = d.start()
        ks = sb.rpc("mde_policy_kill_switch", {"workspace_root": str(sb.ws), "active": True, "reason": "ro"})
        mode_after = oct(os.stat(w).st_mode & 0o777)
        st = sb.rpc("mde_policy_status", {"workspace_root": str(sb.ws)})
        # make state files read-only -> fail closed due unsafe mode
        os.chmod(w / "mde_policy.db", 0o400)
        os.chmod(w / "mde_policy.anchor", 0o400)
        ks_ro_file = sb.rpc("mde_policy_kill_switch", {"workspace_root": str(sb.ws), "active": False, "reason": "ro-file"})
        ping = sb.rpc("ping")
        raw.append(f"read-only .wright dir: mode_before={mode_before} start_ok={sr.ok} kill_switch_ok={resp_ok(ks)} mode_after={mode_after} status_ok={resp_ok(st)} ping_ok={resp_ok(ping)}")
        raw.append(f"  state files chmod 0400: kill_switch_resp={H._short(ks_ro_file.resp,220)}")
        os.chmod(w / "mde_policy.db", 0o600); os.chmod(w / "mde_policy.anchor", 0o600)
        ks2 = sb.rpc("mde_policy_kill_switch", {"workspace_root": str(sb.ws), "active": True, "reason": "rw-restored"})
        raw.append(f"  after chmod 0600 state files kill_switch ok={resp_ok(ks2)}")
        d.stop_sigterm()
        cases["readonly_wright_dir"] = {"mode_before": mode_before, "mode_after": mode_after,
                                        "start_ok": sr.ok, "kill_switch_ok": resp_ok(ks),
                                        "status_ok": resp_ok(st), "ping_ok": resp_ok(ping),
                                        "ro_state_files": ks_ro_file.as_dict(), "after_restore_ok": resp_ok(ks2)}
    finally:
        sb.cleanup()

    # C. .wright replaced by a regular file
    sb = H.new_sandbox("s15-wright-file")
    try:
        d0 = H.Daemon(sb, "seed"); d0.start()
        sb.rpc("mde_policy_kill_switch", {"workspace_root": str(sb.ws), "active": False, "reason": "seed"})
        d0.stop_sigterm()
        w = sb.ws / ".wright"
        w.rename(sb.root / "wright_archived")
        w.write_text("not a directory\n")
        d = H.Daemon(sb, "file"); sr = d.start()
        ks = sb.rpc("mde_policy_kill_switch", {"workspace_root": str(sb.ws), "active": True, "reason": "file"})
        ping = sb.rpc("ping")
        raw.append(f".wright replaced by regular file: start_ok={sr.ok} kill_switch_resp={H._short(ks.resp,220)} ping_ok={resp_ok(ping)}")
        cases["wright_regular_file"] = {"start_ok": sr.ok, "kill_switch": ks.as_dict(), "ping_ok": resp_ok(ping)}
        d.stop_sigterm()
        w.unlink()
        (sb.root / "wright_archived").rename(w)
    finally:
        sb.cleanup()

    res.add("K12-15", "Storage exhaustion/write failure: RLIMIT_FSIZE SIGXFSZ, read-only .wright, state file mode tamper", "storage_exhaustion",
            "HIGH", "VERIFIED", "k12_probe_resources.py s15_fsize_storage", {"cases": cases}, raw,
            ["crates/wright-kerneld/src/main.rs:16399", "crates/wright-kerneld/src/shm_simd.rs:301",
             "crates/wright-kerneld/src/crud.rs:676", "crates/wright-kerneld/src/maia_ir.rs:440"],
            notes="True ENOSPC was not induced on the host (would require root/mount or filling real disk); RLIMIT_FSIZE and read-only/unavailable .wright are bounded user-space substitutes. Disk-full behavior on a real filesystem remains UNVERIFIED.")


def s16_memory(res: H.Results) -> None:
    raw = []
    cases = {}
    sb = H.new_sandbox("s16-memory")
    try:
        d0 = H.Daemon(sb, "seed"); sr0 = d0.start()
        ps0 = sb.rpc("probe_system", {"check_binaries_limit": 0})
        base = {k: ps0.resp.get(k) for k in ["vm_rss_kib", "kernel_vm_hwm_kib", "host_mem_available_kib"]} if isinstance(ps0.resp, dict) else {}
        # seed a valid flight checkpoint and policy state before memory-limited restarts
        sb.rpc("mde_policy_kill_switch", {"workspace_root": str(sb.ws), "active": False, "reason": "seed"})
        sb.rpc("flight_checkpoint_save", {"workspace_root": str(sb.ws), "checkpoint_id": "cpseed", "run_id": "runmem",
                                          "active_stage": "mem", "pending_tasks": ["task-a", "task-b"], "owner_pid": 4000000})
        d0.stop_sigterm()
        raw.append(f"baseline daemon memory: {base}")
        for mib in [1024, 256, 128, 64, 48]:
            lim = mib * 1024 * 1024
            d = H.Daemon(sb, f"as{mib}", rlimits={"RLIMIT_AS": (lim, lim)})
            sr = d.start(timeout=4.0)
            case = {"limit_mib": mib, "start_ok": sr.ok, "boot_ms": sr.boot_ms, "exit": sr.exit_code,
                    "stderr": sr.stderr_tail[-300:]}
            if sr.ok:
                ping = sb.rpc("ping")
                ps = sb.rpc("probe_system", {"check_binaries_limit": 0})
                cp = sb.rpc("flight_checkpoint_save", {"workspace_root": str(sb.ws), "checkpoint_id": f"cp{mib}", "run_id": "runmem",
                                                        "active_stage": "mem", "pending_tasks": [f"task-{i}" for i in range(16)], "owner_pid": 4000000})
                runs = sb.rpc("flight_list_runs", {"workspace_root": str(sb.ws)})
                alive = d.alive()
                case.update({"ping_ok": resp_ok(ping), "ping_err": ping.error,
                             "probe_ok": resp_ok(ps), "probe_err": ps.error,
                             "checkpoint_ok": resp_ok(cp), "checkpoint_err": cp.error, "checkpoint_resp": cp.as_dict(),
                             "runs_ok": resp_ok(runs), "runs_resp": runs.as_dict(),
                             "alive_after": alive, "exit_after": d.proc.poll() if d.proc else None,
                             "stderr_after": sb.log_tail(d.log_path, 300)})
                raw.append(f"AS={mib}MiB: start_ok=True boot_ms={round(sr.boot_ms or 0,1)} ping={resp_ok(ping)} probe={resp_ok(ps)} cp={resp_ok(cp)} runs={resp_ok(runs)} alive={alive} exit={case['exit_after']}")
                if alive: d.stop_sigterm()
                else: d.wait(1)
            else:
                raw.append(f"AS={mib}MiB: start_ok=False exit={sr.exit_code} stderr={sr.stderr_tail[-260:]!r}")
            cases[f"as_{mib}"] = case
    finally:
        sb.cleanup()
    res.add("K12-16", "Memory exhaustion via child RLIMIT_AS (1024/256/128/64/48 MiB)", "memory_exhaustion",
            "HIGH", "VERIFIED", "k12_probe_resources.py s16_memory", {"baseline": base, "cases": cases}, raw,
            ["crates/wright-kerneld/src/main.rs:15891", "crates/wright-kerneld/src/integrity.rs:2619"],
            notes="Host-wide memory pressure was not created (shared host, other pods active); RLIMIT_AS is a bounded substitute.")


class FakeServer:
    def __init__(self, sock_path: Path, behavior: str):
        self.sock_path = sock_path
        self.behavior = behavior
        self.stop_flag = False
        self.thread = None
        self.listener = None
        self.connections = 0

    def start(self):
        if self.sock_path.exists():
            self.sock_path.unlink()
        self.listener = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        self.listener.bind(str(self.sock_path))
        self.listener.listen(8)
        self.listener.settimeout(0.2)
        self.thread = threading.Thread(target=self._run, daemon=True)
        self.thread.start()

    def _run(self):
        while not self.stop_flag:
            try:
                conn, _ = self.listener.accept()
            except socket.timeout:
                continue
            except OSError:
                break
            self.connections += 1
            threading.Thread(target=self._handle, args=(conn,), daemon=True).start()

    def _handle(self, conn: socket.socket):
        try:
            conn.settimeout(1.0)
            try:
                conn.recv(65536)
            except Exception:
                pass
            b = self.behavior
            if b == "garbage_text":
                conn.sendall(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok")
            elif b == "bad_tag":
                conn.sendall(b"\x00\x00\x00\x01\xc1")
            elif b == "length_only_huge":
                conn.sendall(b"\x7f\xff\xff\xff")
            elif b == "truncated_then_close":
                conn.sendall(b"\x00\x00\x00\x20abc")
            elif b == "wrong_version":
                body = b"\x82\xa6status\xa6oldv99\xa2ok\xc3"
                conn.sendall(len(body).to_bytes(4, "big") + body)
            elif b == "hold_forever":
                time.sleep(3.0)
            elif b == "close_immediately":
                pass
        except Exception:
            pass
        finally:
            try:
                conn.close()
            except Exception:
                pass

    def stop(self):
        self.stop_flag = True
        try:
            self.listener.close()
        except Exception:
            pass
        if self.thread:
            self.thread.join(timeout=1.0)


def s17_wire(res: H.Results) -> None:
    raw = []
    cases = {}
    sb = H.new_sandbox("s17-wire")
    try:
        behaviors = ["garbage_text", "bad_tag", "length_only_huge", "truncated_then_close",
                     "wrong_version", "hold_forever", "close_immediately"]
        for b in behaviors:
            fake = sb.runtime / f"fake-{b}.sock"
            srv = FakeServer(fake, b)
            srv.start()
            # external timeout bounds the client; CLI has no internal socket read timeout
            tmo = 2.5 if b == "hold_forever" else 4.0
            cli = H.run_cmd([H.KERNELD, "ping", "--socket", str(fake), "--json"], env=sb.env(), timeout=tmo)
            # also direct python RPC client
            pr = H.rpc_once(fake, None, "ping", timeout=1.0)
            cases[b] = {"cli": cli, "connections": srv.connections,
                        "direct": pr.as_dict()}
            raw.append(f"fake[{b}]: CLI rc={cli['rc']} timeout={cli['timeout']} elapsed_ms={cli['elapsed_ms']} stdout={cli['stdout'][:140]!r} stderr={cli['stderr'][:140]!r}; direct_ok={pr.ok} direct_err={pr.error}")
            srv.stop()
            try:
                fake.unlink()
            except Exception:
                pass
        # Upgrade-mismatch style: daemon started on socket path where a regular file already exists
        # (exercised in K12-06). Here test extra daemon args / version output for baseline reference.
        sb2 = H.new_sandbox("s17-daemon-version")
        try:
            d = H.Daemon(sb2, "d"); sr = d.start()
            ping = sb2.rpc("ping")
            raw.append(f"real daemon ping version={ping.resp.get('version') if isinstance(ping.resp,dict) else None} boot_ms={sr.boot_ms and round(sr.boot_ms,1)}")
            cases["real_daemon_version"] = {"boot_ms": sr.boot_ms, "ping": ping.as_dict()}
            d.stop_sigterm()
        finally:
            sb2.cleanup()
        res.add("K12-17", "Wire/upgrade mismatch against fake socket servers (bad frames, slow/hanging peer)", "upgrade_wire_mismatch",
                "MEDIUM", "VERIFIED", "k12_probe_resources.py s17_wire", {"cases": cases}, raw,
                ["crates/wright-kerneld/src/lib.rs:437", "crates/wright-kerneld/src/cli.rs:1070"])
    finally:
        sb.cleanup()


def s18_operator_mistakes(res: H.Results) -> None:
    raw = []
    cases = {}
    sb = H.new_sandbox("s18-mistakes")
    env = sb.env()
    # CLI mistakes
    cli_cases = {
        "ping_missing_socket_value": [H.KERNELD, "ping", "--socket"],
        "duplicate_socket_flag": [H.KERNELD, "ping", "--socket", "/tmp/a.sock", "--socket", "/tmp/b.sock"],
        "unknown_subcommand": [H.KERNELD, "bogus"],
        "duplicate_json": [H.KERNELD, "--json", "--json", "ping"],
        "vcs_missing_repo": [H.KERNELD, "vcs", "snapshot", "--repo", str(sb.root / "nope")],
        "compliance_missing_workspace": [H.KERNELD, "compliance", "status"],
        "compliance_nonexistent_workspace": [H.KERNELD, "compliance", "status", "--workspace", str(sb.root / "nope")],
        "compliance_evidence_no_confirm": [H.KERNELD, "compliance", "evidence-pack", "--workspace", str(sb.ws)],
        "cli_socket_nonexistent": [H.KERNELD, "ping", "--socket", str(sb.runtime / "absent.sock"), "--json"],
    }
    for name, cmd in cli_cases.items():
        r = H.run_cmd(cmd, env=env, timeout=4)
        cases[name] = r
        raw.append(f"CLI[{name}]: rc={r['rc']} timeout={r['timeout']} stdout={r['stdout'][:140]!r} stderr={r['stderr'][:180]!r}")
    # Daemon startup mistakes
    bad_args = [
        ("daemon_unknown_arg", [H.KERNELD, "--definitely-not-a-flag"], None),
    ]
    for name, cmd, _ in bad_args:
        r = H.run_cmd(cmd, env=env, timeout=4, cwd=sb.ws)
        cases[name] = r
        raw.append(f"DAEMON[{name}]: rc={r['rc']} stderr={r['stderr'][:200]!r}")
    # daemon with unwritable runtime dir
    ro_rt = sb.runtime / "readonly"
    ro_rt.mkdir(exist_ok=True)
    os.chmod(ro_rt, 0o500)
    r = H.run_cmd([H.KERNELD, "--socket", str(ro_rt / "wright-sde.sock")], env=env, timeout=3, cwd=sb.ws)
    os.chmod(ro_rt, 0o700)
    cases["daemon_readonly_runtime_dir"] = r
    raw.append(f"DAEMON[readonly_runtime_dir]: rc={r['rc']} stderr={r['stderr'][:200]!r}")
    # daemon with socket path under a regular file -> ENOTDIR
    (sb.root / "notdir").write_text("x")
    r = H.run_cmd([H.KERNELD, "--socket", str(sb.root / "notdir" / "s.sock")], env=env, timeout=3, cwd=sb.ws)
    cases["daemon_socket_under_file"] = r
    raw.append(f"DAEMON[socket_under_file]: rc={r['rc']} stderr={r['stderr'][:200]!r}")
    # daemon with overlong unix socket path (>108 bytes)
    long_sock = sb.root / ("a" * 120 + ".sock")
    r = H.run_cmd([H.KERNELD, "--socket", str(long_sock)], env=env, timeout=3, cwd=sb.ws)
    cases["daemon_socket_path_too_long"] = r
    raw.append(f"DAEMON[socket_path_too_long]: rc={r['rc']} stderr={r['stderr'][:200]!r}")
    # daemon started with cwd that is a file, not dir -> Popen fails / error
    try:
        cases["start_in_file_cwd"] = H.run_cmd([H.KERNELD, "--socket", str(sb.runtime / "x.sock")], env=env, timeout=3, cwd=sb.root / "notdir")
    except OSError as e:
        cases["start_in_file_cwd"] = {"cmd": "wright-kerneld --socket x.sock", "rc": None, "stdout": "", "stderr": f"{type(e).__name__}: {e}", "timeout": False, "elapsed_ms": 0}
    raw.append(f"DAEMON[cwd_is_file]: rc={cases['start_in_file_cwd']['rc']} stderr={cases['start_in_file_cwd']['stderr'][:180]!r}")
    res.add("K12-18", "Operator mistakes: bad CLI args, missing paths, unwritable runtime, invalid socket paths", "operator_error",
            "LOW", "VERIFIED", "k12_probe_resources.py s18_operator_mistakes", {"cases": cases}, raw,
            ["crates/wright-kerneld/src/cli.rs:17", "crates/wright-kerneld/src/main.rs:16305"])
    sb.cleanup()


def main() -> int:
    res = H.Results(OUT)
    for fn in [s14_nofile, s15_fsize_storage, s16_memory, s17_wire, s18_operator_mistakes]:
        try:
            fn(res)
        except Exception:
            import traceback
            tb = traceback.format_exc()
            print(f"SCENARIO ERROR in {fn.__name__}:\n{tb}", flush=True)
            res.add(f"K12-ERR-{fn.__name__}", f"harness error in {fn.__name__}", "harness", "INFO", "HARNESS_ERROR",
                    f"k12_probe_resources.py {fn.__name__}", {"traceback": tb}, [tb[-1000:]])
    res.flush()
    print(f"results: {OUT}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
