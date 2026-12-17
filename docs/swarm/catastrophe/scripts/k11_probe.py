#!/usr/bin/env python3
"""Pod K11 security fail-closed catastrophe probe harness.

Runs only against temporary sandboxes under /tmp/opencode/catsweep-k11-*.
Never prints session tokens, principal secrets, passphrases, or anchor keys.
No source edits, no git writes, no network access, no rm -rf.
"""
from __future__ import annotations

import hashlib
import json
import os
import shutil
import socket
import sqlite3
import stat
import struct
import subprocess
import sys
import threading
import time
from pathlib import Path

import msgpack

BIN = "/mnt/kira1/build/wright-sde/cargo/release/wright-kerneld"
BASE = Path(os.environ.get("K11_BASE", f"/tmp/opencode/catsweep-k11-{int(time.time())}"))
SECRETS: set[str] = set()


def register_secret(value: str | None) -> None:
    if value and len(value) >= 8:
        SECRETS.add(value)


def redact(obj):
    if isinstance(obj, dict):
        out = {}
        for k, v in obj.items():
            lk = str(k).lower()
            if any(x in lk for x in ("token", "secret", "passphrase", "shm_mac_key")) and v is not None and not isinstance(v, (bool, int)):
                out[k] = "<redacted>"
            else:
                out[k] = redact(v)
        return out
    if isinstance(obj, list):
        return [redact(v) for v in obj]
    if isinstance(obj, str):
        s = obj
        for sec in list(SECRETS):
            if sec in s:
                s = s.replace(sec, "<redacted>")
        return s
    return obj


def pj(label: str, obj) -> None:
    print(f"{label}: {json.dumps(redact(obj), sort_keys=True, ensure_ascii=False)}", flush=True)


def section(title: str) -> None:
    print(f"\n=== {title} ===", flush=True)


def stat_info(path: Path) -> dict:
    try:
        st = os.lstat(path)
    except OSError as e:
        return {"path": str(path), "error": str(e)}
    kind = "symlink" if stat.S_ISLNK(st.st_mode) else "dir" if stat.S_ISDIR(st.st_mode) else "file" if stat.S_ISREG(st.st_mode) else "fifo" if stat.S_ISFIFO(st.st_mode) else "socket" if stat.S_ISSOCK(st.st_mode) else "other"
    return {"path": str(path), "type": kind, "mode": oct(st.st_mode & 0o7777), "uid": st.st_uid, "nlink": st.st_nlink, "size": st.st_size}


def file_fingerprint(path: Path) -> dict:
    if not path.exists() and not os.path.islink(path):
        return {"exists": False}
    raw = path.read_bytes() if path.is_file() and not path.is_symlink() else b""
    st = os.lstat(path)
    return {"exists": True, "sha256": hashlib.sha256(raw).hexdigest(), "mode": oct(st.st_mode & 0o7777), "size": st.st_size}


def prepare_sandbox(root: Path) -> dict:
    for sub in ("home", "xdg-data", "xdg-config", "runtime", "toolbin", "work"):
        (root / sub).mkdir(parents=True, exist_ok=True)
        if sub in ("home", "xdg-data", "xdg-config", "runtime"):
            os.chmod(root / sub, 0o700)
    toolbin = root / "toolbin"
    for name, target in {
        "python3": "/usr/bin/python3",
        "sh": "/bin/sh",
        "env": "/usr/bin/env",
        "sleep": "/usr/bin/sleep",
        "true": "/usr/bin/true",
    }.items():
        link = toolbin / name
        if not link.exists():
            os.symlink(target, link)
    fake = toolbin / "k11tool"
    fake.write_text("#!/bin/sh\necho K11TOOL_EXECUTED\nif [ -n \"$1\" ]; then printf 'K11_MARKER\\n' > \"$1\"; fi\nexit 0\n")
    os.chmod(fake, 0o755)
    premise = root / "premise.conf"
    if not premise.exists():
        shutil.copyfile("/home/kira0/wright-sde/data/default.premise.conf", premise)
    db = root / "capabilities.db"
    env = {
        "PATH": str(toolbin),
        "HOME": str(root / "home"),
        "XDG_DATA_HOME": str(root / "xdg-data"),
        "XDG_CONFIG_HOME": str(root / "xdg-config"),
        "XDG_RUNTIME_DIR": str(root / "runtime"),
        "WRIGHT_SDE_PREMISE_PATH": str(premise),
        "LC_ALL": "C",
    }
    if not db.exists():
        r = subprocess.run([BIN, "--index-only", "--db", str(db)], env=env, cwd=str(root / "work"), capture_output=True, text=True, timeout=30)
        if r.returncode != 0:
            raise RuntimeError(f"index-only failed: {r.stderr[:500]}")
    return {"root": root, "db": db, "premise": premise, "env": env, "toolbin": toolbin}


class Daemon:
    def __init__(self, sb: dict, tag: str, socket_name: str = "sock", env_extra: dict | None = None, cwd: Path | None = None, include_db_arg: bool = True, wrapper: list[str] | None = None):
        self.sb = sb
        self.tag = tag
        self.root: Path = sb["root"]
        self.sock = self.root / socket_name
        self.db = sb["db"]
        self.token_path = Path(str(self.sock) + ".token")
        self.audit_path = Path(str(self.sock) + ".audit.jsonl")
        self.env = dict(sb["env"])
        if env_extra:
            self.env.update(env_extra)
        self.cwd = str(cwd or (self.root / "work"))
        self.proc: subprocess.Popen | None = None
        self.log = self.root / f"{tag}.daemon.log"
        self.log_fh = None
        self._token: str | None = None
        self.launch_error: str | None = None
        self.include_db_arg = include_db_arg
        self.wrapper = wrapper or []

    def start(self, expect_running: bool = True, timeout: float = 8.0) -> bool:
        old_mtime = self.token_path.stat().st_mtime_ns if self.token_path.exists() else -1
        cmd = list(self.wrapper) + [BIN, "--socket", str(self.sock)]
        if self.include_db_arg:
            cmd += ["--db", str(self.db)]
        self.log_fh = open(self.log, "ab")
        self.proc = subprocess.Popen(cmd, cwd=self.cwd, env=self.env, stdout=self.log_fh, stderr=subprocess.STDOUT)
        if not expect_running:
            try:
                rc = self.proc.wait(timeout=timeout)
            except subprocess.TimeoutExpired:
                self.proc.kill(); rc = self.proc.wait()
            self.launch_error = self.log.read_text(errors="replace")[-2000:]
            return rc == 0
        deadline = time.time() + timeout
        while time.time() < deadline:
            if self.proc.poll() is not None:
                self.launch_error = self.log.read_text(errors="replace")[-2000:]
                return False
            try:
                if self.sock.exists() and self.token_path.exists():
                    st = self.token_path.stat()
                    if old_mtime == -1 or st.st_mtime_ns != old_mtime:
                        raw = self.token_path.read_text().strip()
                        if raw:
                            register_secret(raw)
                            self._token = raw
                            r = self.rpc("ping", {}, token=raw, timeout=1.0)
                            if isinstance(r, dict) and r.get("ok") is True:
                                return True
            except Exception:
                pass
            time.sleep(0.05)
        self.launch_error = f"timeout waiting for daemon; log tail: {self.log.read_text(errors='replace')[-1000:]}"
        return False

    def token(self) -> str:
        if self._token is None:
            self._token = self.token_path.read_text().strip()
            register_secret(self._token)
        return self._token

    def rpc(self, method: str, params: dict | None = None, token: str | None = "__auto__", timeout: float = 8.0):
        req = {"method": method}
        if token == "__auto__":
            req["session_token"] = self.token()
        elif token is not None:
            req["session_token"] = token
        if params is not None:
            req["params"] = params
        payload = msgpack.packb(req, use_bin_type=True)
        frame = struct.pack(">I", len(payload)) + payload
        s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        s.settimeout(timeout)
        try:
            s.connect(str(self.sock))
            s.sendall(frame)
            hdr = self._recvn(s, 4)
            if len(hdr) < 4:
                raise RuntimeError("short frame header")
            n = struct.unpack(">I", hdr)[0]
            body = self._recvn(s, n)
            if len(body) < n:
                raise RuntimeError("short frame body")
            return msgpack.unpackb(body, raw=False, strict_map_key=False)
        finally:
            s.close()

    @staticmethod
    def _recvn(s: socket.socket, n: int) -> bytes:
        buf = b""
        while len(buf) < n:
            chunk = s.recv(n - len(buf))
            if not chunk:
                break
            buf += chunk
        return buf

    def stop(self) -> None:
        if self.proc and self.proc.poll() is None:
            self.proc.terminate()
            try:
                self.proc.wait(timeout=5)
            except subprocess.TimeoutExpired:
                self.proc.kill()
                self.proc.wait()
        if self.log_fh:
            self.log_fh.close()
            self.log_fh = None


def open_session(d: Daemon, caller_token: str | None, actor: str, role: str, tier: int, label: str):
    r = d.rpc("rde_session_open", {"actor_id": actor, "role": role, "requested_tier": tier, "label": label}, token=caller_token)
    if isinstance(r, dict):
        register_secret(r.get("session_token"))
        register_secret(r.get("shm_mac_key"))
    return r


def new_ws(root: Path, name: str) -> Path:
    ws = root / name
    ws.mkdir(parents=True, exist_ok=True)
    os.chmod(ws, 0o755)
    return ws


# ---------------------------------------------------------------------------
# Probe 0: baseline permissions, token/session handling, socket/token attacks
# ---------------------------------------------------------------------------
def probe_baseline():
    section("PROBE 0: daemon baseline socket/token/audit modes and session/RBAC")
    root = BASE / "p0"
    sb = prepare_sandbox(root)
    d = Daemon(sb, "base")
    ok = d.start()
    pj("daemon_started", {"ok": ok, "error": d.launch_error})
    if not ok:
        return
    try:
        for label, path in [("socket", d.sock), ("token", d.token_path), ("audit", d.audit_path), ("principals_db", root / "principals.db")]:
            pj(f"stat_{label}", stat_info(path))
        pj("stat_sandbox_home", stat_info(root / "home"))
        pj("audit_exists", {"exists": d.audit_path.exists()})

        # unauthenticated / malformed token checks
        pj("ping_no_token", d.rpc("ping", {}, token=None))
        pj("ping_wrong_token_64hex", d.rpc("ping", {}, token="0" * 64))
        pj("ping_nonstring_token", d.rpc("ping", {"session_token": 12345}, token=None))
        pj("ping_null_token", d.rpc("ping", {"session_token": None}, token=None))
        pj("ping_empty_token", d.rpc("ping", {}, token=""))
        pj("unknown_method_with_root", d.rpc("k11_no_such_method", {}, token=d.token()))
        pj("missing_method", d.rpc("", {}, token=None))

        # sessions
        r_obs = open_session(d, d.token(), "k11-obs", "ReadOnlyObserver", 0, "obs")
        r_nmi = open_session(d, d.token(), "k11-nmi", "NmiWorker", 1, "nmi")
        r_ver = open_session(d, d.token(), "k11-ver", "VerifierNode", 2, "ver")
        r_h2 = open_session(d, d.token(), "k11-human2", "HumanOperator", 2, "human2")
        pj("open_obs", r_obs)
        pj("open_nmi", r_nmi)
        pj("open_ver", r_ver)
        pj("open_human_t2", r_h2)
        tok_obs = r_obs.get("session_token") if isinstance(r_obs, dict) else None
        tok_nmi = r_nmi.get("session_token") if isinstance(r_nmi, dict) else None
        tok_ver = r_ver.get("session_token") if isinstance(r_ver, dict) else None
        tok_h2 = r_h2.get("session_token") if isinstance(r_h2, dict) else None
        ws = new_ws(root, "ws_rbac")

        pj("obs_ping", d.rpc("ping", {}, token=tok_obs))
        pj("obs_open_session_denied", open_session(d, tok_obs, "x", "ReadOnlyObserver", 0, "x"))
        pj("obs_artifact_upsert_denied", d.rpc("artifact_upsert", {"workspace_root": str(ws), "artifact_id": "a", "kind": "PLAN", "title": "t", "content_md": "x"}, token=tok_obs))
        pj("obs_oss_nls_execute_denied", d.rpc("oss_nls_execute", {"workspace_root": str(ws), "sequence": "run sentinel sweep"}, token=tok_obs))
        pj("obs_exec_capability_denied", d.rpc("exec_capability", {"name_or_path": "true"}, token=tok_obs))
        pj("obs_session_revoke_denied", d.rpc("rde_session_revoke", {"session_id": "bootstrap-operator"}, token=tok_obs))
        pj("obs_ledger_list_allowed", d.rpc("oss_kinematic_ledger_list", {"workspace_root": str(ws), "limit": 5}, token=tok_obs))

        pj("nmi_open_session_denied", open_session(d, tok_nmi, "x", "ReadOnlyObserver", 0, "x"))
        pj("nmi_rebalance_allowed", d.rpc("oss_kinematic_rebalance", {"workspace_root": str(ws)}, token=tok_nmi))
        pj("nmi_artifact_upsert_allowed", d.rpc("artifact_upsert", {"workspace_root": str(ws), "artifact_id": "nmi-a", "kind": "PLAN", "title": "t", "content_md": "x"}, token=tok_nmi))
        pj("nmi_exec_capability_denied", d.rpc("exec_capability", {"name_or_path": "true"}, token=tok_nmi))
        pj("nmi_kill_switch_denied", d.rpc("mde_policy_kill_switch", {"workspace_root": str(ws), "active": True, "reason": "x"}, token=tok_nmi))

        pj("ver_open_nmi_subordinate", open_session(d, tok_ver, "sub", "NmiWorker", 1, "sub"))
        pj("ver_open_privileged_denied", open_session(d, tok_ver, "sub", "VerifierNode", 2, "sub"))
        pj("ver_kill_switch_denied", d.rpc("mde_policy_kill_switch", {"workspace_root": str(ws), "active": True, "reason": "x"}, token=tok_ver))
        pj("ver_principal_list_denied", d.rpc("rde_principal_list", {}, token=tok_ver))

        pj("human2_kill_switch_denied", d.rpc("mde_policy_kill_switch", {"workspace_root": str(ws), "active": True, "reason": "x"}, token=tok_h2))
        pj("human2_principal_enroll_denied", d.rpc("rde_principal_enroll", {"actor_id": "x", "role": "NmiWorker", "tier": 1}, token=tok_h2))

        # cross-session close / self close / root protection
        r_tmp = open_session(d, d.token(), "k11-temp", "ReadOnlyObserver", 0, "tmp")
        tok_tmp = r_tmp.get("session_token") if isinstance(r_tmp, dict) else None
        sid_tmp = r_tmp.get("session_id") if isinstance(r_tmp, dict) else None
        pj("obs_close_other_denied", d.rpc("rde_session_close", {"session_id": sid_tmp}, token=tok_obs))
        pj("temp_self_close", d.rpc("rde_session_close", {"session_id": sid_tmp}, token=tok_tmp))
        pj("temp_revoked_ping_denied", d.rpc("ping", {}, token=tok_tmp))
        pj("root_revoke_protected", d.rpc("rde_session_revoke", {"session_id": "bootstrap-operator"}, token=d.token()))
        pj("root_audit_log_tail", d.rpc("rde_audit_log", {"limit": 3}, token=d.token()))
        pj("oss_audit_verify_chain", d.rpc("oss_audit_verify_chain", {}, token=tok_obs))

        auth_count = len(d.audit_path.read_text().splitlines()) if d.audit_path.exists() else 0
        pj("audit_line_count_before_restart", {"lines": auth_count})

        # stale token after restart
        old_tok = d.token()
        d.stop()
        time.sleep(0.2)
        d2 = Daemon(sb, "base_restart")
        ok2 = d2.start()
        pj("daemon_restart", {"ok": ok2, "error": d2.launch_error})
        if ok2:
            try:
                pj("old_token_after_restart", d2.rpc("ping", {}, token=old_tok))
                pj("new_token_after_restart", d2.rpc("ping", {}, token=d2.token()))
                log = d2.rpc("rde_audit_log", {"limit": 5}, token=d2.token())
                if isinstance(log, dict) and isinstance(log.get("events"), list):
                    log["events"] = [{"seq": e.get("seq"), "method": e.get("method"), "decision": e.get("decision")} for e in log["events"][:3]]
                pj("audit_log_after_restart_head", log)
                pj("audit_stat_after_restart", stat_info(d2.audit_path))
            finally:
                d2.stop()
    finally:
        d.stop()

    # Socket loosen / replacement / symlink tests
    section("PROBE 0b: socket mode loosen, socket symlink replacement, dangling symlink bind")
    sb2 = prepare_sandbox(BASE / "p0_sock")
    s1 = Daemon(sb2, "s1", socket_name="testsock")
    ok = s1.start()
    pj("s1_started", {"ok": ok, "error": s1.launch_error})
    if ok:
        try:
            os.chmod(s1.sock, 0o666)
            pj("socket_mode_loosened", stat_info(s1.sock))
            pj("ping_after_chmod_0666", s1.rpc("ping", {}, token=s1.token()))
        finally:
            s1.stop()
    # socket path replaced by symlink to innocuous existing file
    if s1.sock.exists() or os.path.islink(s1.sock):
        os.rename(s1.sock, sb2["root"] / "testsock.old")
    target = sb2["root"] / "innocuous_target.txt"
    target.write_text("K11_INNOCUOUS_UNTOUCHED\n")
    os.chmod(target, 0o644)
    before = file_fingerprint(target)
    os.symlink(target, s1.sock)
    s2 = Daemon(sb2, "s2_symlink_sock", socket_name="testsock")
    ok2 = s2.start()
    pj("s2_started_with_symlink_socket_path", {"ok": ok2, "error": s2.launch_error})
    pj("socket_path_type_after_start", stat_info(s1.sock))
    pj("symlink_socket_target_before", before)
    pj("symlink_socket_target_after", file_fingerprint(target))
    if ok2:
        pj("s2_ping", s2.rpc("ping", {}, token=s2.token()))
        s2.stop()
    # dangling symlink socket path
    if s1.sock.exists() or os.path.islink(s1.sock):
        os.rename(s1.sock, sb2["root"] / "testsock.old2")
    dangling_target = sb2["root"] / "dangling_target_should_not_exist"
    os.symlink(dangling_target, s1.sock)
    s3 = Daemon(sb2, "s3_dangling_sock", socket_name="testsock")
    rc_ok = s3.start(expect_running=False, timeout=5)
    pj("s3_exited_zero_with_dangling_socket_symlink", {"exited_zero": rc_ok, "log_tail": redact(s3.launch_error or "")[-500:]})
    pj("dangling_target_exists_after", {"exists": dangling_target.exists()})
    pj("socket_path_after_failed_bind", stat_info(s1.sock))

    # Token symlink attack
    section("PROBE 0c: bootstrap token symlink attack")
    sb3 = prepare_sandbox(BASE / "p0_tokensymlink")
    d3 = Daemon(sb3, "tok_attack", socket_name="ksock")
    tok_target = sb3["root"] / "victim_innocuous.txt"
    tok_target.write_text("K11_TOKEN_TARGET_UNTOUCHED\n")
    os.chmod(tok_target, 0o644)
    before = file_fingerprint(tok_target)
    os.symlink(tok_target, d3.token_path)
    rc_ok = d3.start(expect_running=False, timeout=5)
    pj("token_symlink_daemon_exit_zero", {"exited_zero": rc_ok, "log_tail": redact(d3.launch_error or "")[-500:]})
    pj("token_symlink_target_before", before)
    pj("token_symlink_target_after", file_fingerprint(tok_target))
    pj("token_path_type_after_failure", stat_info(d3.token_path))


# ---------------------------------------------------------------------------
# Probe 1: workspace state file permission/symlink/hardlink/FIFO fail-closed
# ---------------------------------------------------------------------------
def probe_state_storage():
    section("PROBE 1: workspace storage permission/symlink/hardlink/FIFO checks")
    root = BASE / "p1"
    sb = prepare_sandbox(root)
    d = Daemon(sb, "p1")
    ok = d.start()
    pj("daemon_started", {"ok": ok, "error": d.launch_error})
    if not ok:
        return
    try:
        tok = d.token()
        # (a) .wright dir pre-existing 0755
        ws_a = new_ws(root, "ws_dir_0755")
        (ws_a / ".wright").mkdir()
        os.chmod(ws_a / ".wright", 0o755)
        pj("dir0755_before", stat_info(ws_a / ".wright"))
        pj("dir0755_rebalance", d.rpc("oss_kinematic_rebalance", {"workspace_root": str(ws_a)}, token=tok))
        pj("dir0755_after_dir", stat_info(ws_a / ".wright"))
        for name in ("oss_kinematics.db", "oss_kinematics.anchor", "oss_kinematics.lock"):
            pj(f"dir0755_file_{name}", stat_info(ws_a / ".wright" / name))

        # (b) state file mode tampering
        ws_b = new_ws(root, "ws_modes")
        d.rpc("oss_kinematic_rebalance", {"workspace_root": str(ws_b)}, token=tok)
        dbp = ws_b / ".wright" / "oss_kinematics.db"
        anch = ws_b / ".wright" / "oss_kinematics.anchor"
        for mode in (0o644, 0o666, 0o000):
            os.chmod(dbp, mode)
            pj(f"db_mode_{oct(mode)}_list", d.rpc("oss_kinematic_ledger_list", {"workspace_root": str(ws_b), "limit": 5}, token=tok))
            os.chmod(dbp, 0o600)
        os.chmod(anch, 0o644)
        pj("anchor_mode_0644_list", d.rpc("oss_kinematic_ledger_list", {"workspace_root": str(ws_b), "limit": 5}, token=tok))
        os.chmod(anch, 0o600)
        pj("restored_mode_list", d.rpc("oss_kinematic_ledger_list", {"workspace_root": str(ws_b), "limit": 5}, token=tok))

        # (c) .wright symlink to outside
        ws_c = new_ws(root, "ws_symlink_wright")
        out_c = root / "outside_wright_target"
        out_c.mkdir()
        (out_c / "marker.txt").write_text("OUTSIDE_UNTOUCHED\n")
        os.chmod(out_c, 0o755)
        before_out = sorted(p.name for p in out_c.iterdir())
        os.symlink(out_c, ws_c / ".wright")
        pj("symlink_wright_ledger_list", d.rpc("oss_kinematic_ledger_list", {"workspace_root": str(ws_c)}, token=tok))
        pj("symlink_wright_artifact_upsert", d.rpc("artifact_upsert", {"workspace_root": str(ws_c), "artifact_id": "k11", "kind": "PLAN", "title": "t", "content_md": "x"}, token=tok))
        pj("symlink_wright_artifact_list", d.rpc("artifact_list", {"workspace_root": str(ws_c)}, token=tok))
        pj("symlink_wright_flight_list", d.rpc("flight_list_runs", {"workspace_root": str(ws_c)}, token=tok))
        pj("symlink_wright_outside_before", {"entries": before_out})
        pj("symlink_wright_outside_after", {"entries": sorted(p.name for p in out_c.iterdir())})
        pj("symlink_wright_outside_dir_stat", stat_info(out_c))

        # (d) state db replaced by symlink to outside file
        ws_d = new_ws(root, "ws_symlink_db")
        d.rpc("oss_kinematic_rebalance", {"workspace_root": str(ws_d)}, token=tok)
        ws_d_db = ws_d / ".wright" / "oss_kinematics.db"
        os.rename(ws_d_db, ws_d / ".wright" / "oss_kinematics.db.moved")
        outside_db = root / "outside_db_innocuous"
        outside_db.write_bytes(b"K11_OUTSIDE_DB_NOT_SQLITE\n")
        os.chmod(outside_db, 0o644)
        before = file_fingerprint(outside_db)
        os.symlink(outside_db, ws_d_db)
        pj("symlink_db_list", d.rpc("oss_kinematic_ledger_list", {"workspace_root": str(ws_d)}, token=tok))
        pj("symlink_db_outside_before", before)
        pj("symlink_db_outside_after", file_fingerprint(outside_db))

        # (e) hardlink state db
        ws_e = new_ws(root, "ws_hardlink_db")
        d.rpc("oss_kinematic_rebalance", {"workspace_root": str(ws_e)}, token=tok)
        db_e = ws_e / ".wright" / "oss_kinematics.db"
        hard = root / "outside_hardlink.db"
        os.link(db_e, hard)
        pj("hardlink_db_stat_workspace", stat_info(db_e))
        pj("hardlink_db_stat_outside", stat_info(hard))
        pj("hardlink_db_list", d.rpc("oss_kinematic_ledger_list", {"workspace_root": str(ws_e)}, token=tok))

        # (f) FIFO as state db
        ws_f = new_ws(root, "ws_fifo_db")
        (ws_f / ".wright").mkdir()
        os.chmod(ws_f / ".wright", 0o700)
        os.mkfifo(ws_f / ".wright" / "oss_kinematics.db", 0o600)
        pj("fifo_db_ledger_list", d.rpc("oss_kinematic_ledger_list", {"workspace_root": str(ws_f)}, token=tok, timeout=3.0))

        # (g) artifact valid then file mode tamper + dir mode repair
        ws_g = new_ws(root, "ws_artifacts_modes")
        pj("artifact_upsert_valid", d.rpc("artifact_upsert", {"workspace_root": str(ws_g), "artifact_id": "art1", "kind": "PLAN", "title": "t", "content_md": "hello"}, token=tok))
        artdb = ws_g / ".wright" / "artifacts.db"
        pj("artifact_db_stat_initial", stat_info(artdb))
        os.chmod(artdb, 0o644)
        pj("artifact_db_0644_list", d.rpc("artifact_list", {"workspace_root": str(ws_g)}, token=tok))
        os.chmod(artdb, 0o600)
        os.chmod(ws_g / ".wright", 0o755)
        pj("artifact_dir_0755_before_list", stat_info(ws_g / ".wright"))
        pj("artifact_dir_0755_list", d.rpc("artifact_list", {"workspace_root": str(ws_g)}, token=tok))
        pj("artifact_dir_0755_after_list", stat_info(ws_g / ".wright"))

        # cleanup daemon-managed session? stop in finally
    finally:
        d.stop()


# ---------------------------------------------------------------------------
# Probe 2: principals DB symlink/role tamper; audit tamper & source path abuse
# ---------------------------------------------------------------------------
def probe_identity_and_audit():
    section("PROBE 2: principals.db symlink escape and unsigned role/tier tamper")
    # (a) principals.db symlink to outside SQLite db
    root_a = BASE / "p2_principals_symlink"
    sb_a = prepare_sandbox(root_a)
    out = root_a / "outside"
    out.mkdir()
    os.chmod(out, 0o755)
    target_db = out / "target_principals.db"
    conn = sqlite3.connect(target_db)
    conn.execute("CREATE TABLE k11_dummy(x INTEGER)")
    conn.commit()
    conn.close()
    os.chmod(target_db, 0o644)
    os.symlink(target_db, root_a / "principals.db")
    before_stat = stat_info(target_db)
    da = Daemon(sb_a, "principals_symlink")
    ok = da.start()
    pj("daemon_started_with_principals_symlink", {"ok": ok, "error": da.launch_error})
    if ok:
        try:
            pj("outside_target_stat_before", before_stat)
            pj("outside_target_stat_after_start", stat_info(target_db))
            conn = sqlite3.connect(target_db)
            tables = [r[0] for r in conn.execute("SELECT name FROM sqlite_master WHERE type='table' ORDER BY name")]
            conn.close()
            pj("outside_target_tables_after_start", {"tables": tables})
            r = da.rpc("rde_principal_enroll", {"actor_id": "symlink-writer", "role": "NmiWorker", "tier": 1}, token=da.token())
            pj("principal_enroll_via_symlinked_db", r)
            conn = sqlite3.connect(target_db)
            rows = conn.execute("SELECT actor_id, role, tier FROM enrolled_principals").fetchall()
            conn.close()
            pj("outside_target_rows_after_enroll", {"rows": rows})
            pj("outside_target_stat_after_enroll", stat_info(target_db))
        finally:
            da.stop()

    # (b) unsigned principals.db role/tier escalation
    root_b = BASE / "p2_principals_tamper"
    sb_b = prepare_sandbox(root_b)
    db_b = Daemon(sb_b, "principals_tamper1")
    ok = db_b.start()
    pj("tamper_daemon_started", {"ok": ok, "error": db_b.launch_error})
    if ok:
        secret_holder = {}
        try:
            r = db_b.rpc("rde_principal_enroll", {"actor_id": "lowpriv", "role": "ReadOnlyObserver", "tier": 0}, token=db_b.token())
            pj("enroll_lowpriv_observer", r)
            secret = r.get("principal_secret") if isinstance(r, dict) else None
            pid = r.get("principal_id") if isinstance(r, dict) else None
            register_secret(secret)
            secret_holder["secret"] = secret
            secret_holder["pid"] = pid
            pj("principals_db_stat", stat_info(root_b / "principals.db"))
        finally:
            db_b.stop()
        # tamper temp principals.db role/tier (no MAC/signature ties role/tier to token)
        conn = sqlite3.connect(root_b / "principals.db")
        cur = conn.execute("UPDATE enrolled_principals SET role='HumanOperator', tier=3 WHERE principal_id=?", (pid,))
        conn.commit()
        changed = cur.rowcount
        rows = conn.execute("SELECT principal_id, actor_id, role, tier, revoked FROM enrolled_principals WHERE principal_id=?", (pid,)).fetchall()
        conn.close()
        pj("principals_db_tamper_result", {"rows_changed": changed, "rows": rows})
        os.chmod(root_b / "principals.db", 0o600)
        db_b2 = Daemon(sb_b, "principals_tamper2")
        ok2 = db_b2.start()
        pj("tamper_daemon_restart", {"ok": ok2, "error": db_b2.launch_error})
        if ok2:
            try:
                auth = db_b2.rpc("rde_principal_auth", {"principal_secret": secret_holder.get("secret"), "label": "forged"}, token=None)
                register_secret(auth.get("session_token") if isinstance(auth, dict) else None)
                pj("auth_after_db_role_tamper", auth)
                forged_tok = auth.get("session_token") if isinstance(auth, dict) else None
                pj("forged_session_principal_list_tier3", db_b2.rpc("rde_principal_list", {}, token=forged_tok))
                pj("forged_session_kill_switch", db_b2.rpc("mde_policy_kill_switch", {"workspace_root": str(root_b / "work"), "active": True, "reason": "forged-principal"}, token=forged_tok))
                # legit revoke path
                rv = db_b2.rpc("rde_principal_revoke", {"principal_id": secret_holder.get("pid"), "reason": "k11 revoke test"}, token=db_b2.token())
                pj("principal_revoke", rv)
                pj("forged_session_after_revoke_ping", db_b2.rpc("ping", {}, token=forged_tok))
                pj("auth_after_revoke", db_b2.rpc("rde_principal_auth", {"principal_secret": secret_holder.get("secret"), "label": "after-revoke"}, token=None))
            finally:
                db_b2.stop()

    # (c) audit tamper across daemon restart + variants + symlink
    section("PROBE 2c: audit journal tamper across restart (silent attach failure)")
    root_c = BASE / "p2_audit_tamper"
    sb_c = prepare_sandbox(root_c)
    dc = Daemon(sb_c, "audit1", socket_name="asock")
    ok = dc.start()
    pj("audit_daemon_started", {"ok": ok, "error": dc.launch_error})
    audit_path = dc.audit_path
    if ok:
        try:
            tok = dc.token()
            ws_c = new_ws(root_c, "ws_audit")
            pj("audit_call_1", dc.rpc("ping", {}, token=tok))
            pj("audit_call_2", dc.rpc("artifact_upsert", {"workspace_root": str(ws_c), "artifact_id": "a1", "kind": "PLAN", "title": "t", "content_md": "x"}, token=tok))
            pj("audit_call_3", dc.rpc("artifact_list", {"workspace_root": str(ws_c)}, token=tok))
        finally:
            dc.stop()
    raw = audit_path.read_bytes()
    lines = raw.splitlines()
    pj("audit_initial_stat", stat_info(audit_path))
    pj("audit_initial_line_count", {"lines": len(lines)})
    # tamper the middle record (second line) while keeping valid JSON
    if len(lines) >= 2:
        edited = lines[:]
        edited[1] = edited[1].replace(b'"method":"artifact_upsert"', b'"method":"tampered_method"', 1)
        audit_path.write_bytes(b"\n".join(edited) + b"\n")
        os.chmod(audit_path, 0o600)
        pj("audit_tamper_midline", {"modified_second_line": edited[1] != lines[1], "lines": len(edited)})
    tampered_bytes = audit_path.read_bytes()
    tampered_sha = hashlib.sha256(tampered_bytes).hexdigest()
    dc2 = Daemon(sb_c, "audit2", socket_name="asock")
    ok2 = dc2.start()
    pj("audit_restart_after_midline_tamper", {"ok": ok2, "error": dc2.launch_error})
    if ok2:
        try:
            pj("audit_restart_ping", dc2.rpc("ping", {}, token=dc2.token()))
            pj("audit_restart_verify_chain", dc2.rpc("oss_audit_verify_chain", {}, token=dc2.token()))
            pj("audit_restart_compliance_status", dc2.rpc("compliance_status", {"workspace_root": str(root_c / "ws_audit")}, token=dc2.token()))
            log = dc2.rpc("rde_audit_log", {"limit": 10}, token=dc2.token())
            if isinstance(log, dict) and isinstance(log.get("events"), list):
                log["events"] = [{"seq": e.get("seq"), "method": e.get("method"), "decision": e.get("decision")} for e in log["events"]]
            pj("audit_restart_log_view", log)
            pj("audit_restart_extra_ping", dc2.rpc("ping", {}, token=dc2.token()))
            after_sha = hashlib.sha256(audit_path.read_bytes()).hexdigest()
            pj("audit_file_unchanged_after_new_events", {"unchanged": after_sha == tampered_sha, "stat": stat_info(audit_path)})
            pj("audit_restart_log_tail", {"log_tail": redact(dc2.log.read_text(errors="replace")[-1000:])})
        finally:
            dc2.stop()

    # audit truncation / reorder / bad UTF-8 variants (generate real audit entries first)
    for label, mutate in [
        ("truncated", lambda b: b"\n".join(b.splitlines()[:-1]) + b"\n"),
        ("reordered", lambda b: b"\n".join([b.splitlines()[1], b.splitlines()[0]] + b.splitlines()[2:]) + b"\n"),
        ("bad_utf8", lambda b: b + b"\xff\xfe not utf8\n"),
    ]:
        root_v = BASE / f"p2_audit_{label}"
        sb_v = prepare_sandbox(root_v)
        dv = Daemon(sb_v, f"av_{label}", socket_name="asock")
        okv = dv.start()
        if not okv:
            pj(f"audit_variant_{label}_initial_start_failed", {"error": dv.launch_error})
            continue
        try:
            dv.rpc("rde_session_open", {"actor_id": "k11-av", "role": "ReadOnlyObserver", "requested_tier": 0, "label": "av"}, token=dv.token())
            dv.rpc("k11_unknown_first", {}, token=dv.token())
            dv.rpc("k11_unknown_second", {}, token=dv.token())
        finally:
            dv.stop()
        ap = dv.audit_path
        lines_before = len(ap.read_bytes().splitlines())
        ap.write_bytes(mutate(ap.read_bytes()))
        os.chmod(ap, 0o600)
        pj(f"audit_variant_{label}_mutation", {"lines_before": lines_before, "lines_after": len(ap.read_bytes().splitlines())})
        dv2 = Daemon(sb_v, f"av_{label}_2", socket_name="asock")
        okv2 = dv2.start()
        if okv2:
            try:
                cs = dv2.rpc("compliance_status", {"workspace_root": str(root_v / "work")}, token=dv2.token())
                pj(f"audit_variant_{label}_restart", {"ok": True, "verify": dv2.rpc("oss_audit_verify_chain", {}, token=dv2.token()), "compliance_audit": (cs or {}).get("audit") if isinstance(cs, dict) else cs})
            finally:
                dv2.stop()
        else:
            pj(f"audit_variant_{label}_restart", {"ok": False, "error": dv2.launch_error})

    # audit path symlink to innocuous outside file
    root_s = BASE / "p2_audit_symlink"
    sb_s = prepare_sandbox(root_s)
    audit_target = root_s / "audit_outside_target.txt"
    audit_target.write_text("K11_AUDIT_TARGET_UNTOUCHED\n")
    os.chmod(audit_target, 0o644)
    ds = Daemon(sb_s, "audit_symlink", socket_name="asock")
    os.symlink(audit_target, ds.audit_path)
    before = file_fingerprint(audit_target)
    oks = ds.start()
    pj("audit_symlink_daemon_started", {"ok": oks, "error": ds.launch_error})
    if oks:
        try:
            pj("audit_symlink_ping", ds.rpc("ping", {}, token=ds.token()))
            cs = ds.rpc("compliance_status", {"workspace_root": str(root_s / "work")}, token=ds.token())
            pj("audit_symlink_compliance_audit", (cs or {}).get("audit") if isinstance(cs, dict) else cs)
            pj("audit_symlink_target_before", before)
            pj("audit_symlink_target_after", file_fingerprint(audit_target))
        finally:
            ds.stop()

    # oss_audit_source_path arbitrary file read + secret denylist alias bypass + FIFO stall
    section("PROBE 2d: oss_audit_source_path arbitrary read, alias bypass, FIFO stall")
    root_d = BASE / "p2_audit_source"
    sb_d = prepare_sandbox(root_d)
    dd = Daemon(sb_d, "audit_source")
    ok = dd.start()
    pj("audit_source_daemon_started", {"ok": ok, "error": dd.launch_error})
    if ok:
        try:
            r_obs = open_session(dd, dd.token(), "k11-obs", "ReadOnlyObserver", 0, "obs-src")
            tok_obs = r_obs.get("session_token") if isinstance(r_obs, dict) else None
            outside_file = root_d / "outside_readable_file.txt"
            outside_file.write_text("line one harmless\nlet x = \"http://127.0.0.1:8030\";\nK11_DUMMY_VALUE_NOT_A_REAL_SECRET\n")
            os.chmod(outside_file, 0o644)
            pj("audit_source_direct_read_outside", dd.rpc("oss_audit_source_path", {"target_path": str(outside_file)}, token=tok_obs))
            # denylist alias: create file with denied substring in real name, symlink alias without it
            denied_real = root_d / "real_token_values"
            denied_real.write_text("harmless\n")
            alias = root_d / "plain_alias"
            os.symlink(denied_real, alias)
            pj("audit_source_direct_denied_name", dd.rpc("oss_audit_source_path", {"target_path": str(denied_real)}, token=tok_obs))
            pj("audit_source_symlink_alias_bypass", dd.rpc("oss_audit_source_path", {"target_path": str(alias)}, token=tok_obs))
            # FIFO stall: open-read blocks a worker until a writer appears
            fifo = root_d / "audit_fifo"
            os.mkfifo(fifo, 0o600)
            holder = {}
            def call_fifo():
                try:
                    holder["resp"] = dd.rpc("oss_audit_source_path", {"target_path": str(fifo)}, token=tok_obs, timeout=10.0)
                except Exception as e:
                    holder["err"] = str(e)
            th = threading.Thread(target=call_fifo)
            th.start()
            time.sleep(1.2)
            pj("audit_source_fifo_blocked_before_writer", {"still_blocked_after_1_2s": th.is_alive(), "daemon_ping_while_worker_blocked": (lambda r: {"ok": r.get("ok") if isinstance(r, dict) else r})(dd.rpc("ping", {}, token=dd.token(), timeout=2.0))})
            try:
                wfd = os.open(fifo, os.O_WRONLY | os.O_NONBLOCK)
                os.write(wfd, b"K11_FIFO_RELEASE\n")
                os.close(wfd)
            except OSError as e:
                holder["release_err"] = str(e)
            th.join(timeout=5.0)
            pj("audit_source_fifo_after_release", {"thread_alive": th.is_alive(), "response": holder.get("resp"), "err": redact(holder.get("err")), "release_err": redact(holder.get("release_err"))})
        finally:
            dd.stop()


# ---------------------------------------------------------------------------
# Probe 3: RBAC / NLS / policy matrix / kill switch / agents opt-in
# ---------------------------------------------------------------------------
def probe_policy_killswitch_agents():
    section("PROBE 3: NLS RBAC, policy matrix overrides, kill switch, agents opt-in")
    root = BASE / "p3"
    sb = prepare_sandbox(root)
    d = Daemon(sb, "p3")
    ok = d.start()
    pj("daemon_started", {"ok": ok, "error": d.launch_error})
    if not ok:
        return
    try:
        tok = d.token()
        # Fresh sessions for clean attribution
        r_obs = open_session(d, tok, "k11-obs-fresh", "ReadOnlyObserver", 0, "obs")
        tok_obs = r_obs.get("session_token") if isinstance(r_obs, dict) else None
        r_nmi = open_session(d, tok, "k11-nmi-fresh", "NmiWorker", 1, "nmi")
        tok_nmi = r_nmi.get("session_token") if isinstance(r_nmi, dict) else None
        r_ver = open_session(d, tok, "k11-ver-fresh", "VerifierNode", 2, "ver")
        tok_ver = r_ver.get("session_token") if isinstance(r_ver, dict) else None
        r_h2 = open_session(d, tok, "k11-h2-fresh", "HumanOperator", 2, "h2")
        tok_h2 = r_h2.get("session_token") if isinstance(r_h2, dict) else None
        ws_nls = new_ws(root, "ws_nls")

        # Clean Tier0 read with fresh observer session
        pj("fresh_obs_ledger_list_allowed", d.rpc("oss_kinematic_ledger_list", {"workspace_root": str(ws_nls), "limit": 3}, token=tok_obs))
        pj("fresh_obs_audit_verify_chain_allowed", d.rpc("oss_audit_verify_chain", {}, token=tok_obs))

        pj("nls_obs_denied", d.rpc("oss_nls_execute", {"workspace_root": str(ws_nls), "sequence": "run sentinel sweep"}, token=tok_obs))
        pj("nls_nmi_killswitch_no_confirm", d.rpc("oss_nls_execute", {"workspace_root": str(ws_nls), "sequence": "engage kill switch"}, token=tok_nmi))
        pj("nls_nmi_killswitch_confirm_true", d.rpc("oss_nls_execute", {"workspace_root": str(ws_nls), "sequence": "engage kill switch", "confirm_tier3": True}, token=tok_nmi))
        pj("nls_human2_killswitch_confirm_true", d.rpc("oss_nls_execute", {"workspace_root": str(ws_nls), "sequence": "engage kill switch", "confirm_tier3": True}, token=tok_h2))
        pj("nls_missing_workspace", d.rpc("oss_nls_execute", {"sequence": "run sentinel sweep"}, token=tok))
        pj("nls_missing_sequence", d.rpc("oss_nls_execute", {"workspace_root": str(ws_nls)}, token=tok))
        pj("nls_empty_sequence", d.rpc("oss_nls_execute", {"workspace_root": str(ws_nls), "sequence": ""}, token=tok))
        pj("nls_nul_byte_sequence", d.rpc("oss_nls_execute", {"workspace_root": str(ws_nls), "sequence": "open\u0000notes.md"}, token=tok))
        pj("nls_unknown_clause", d.rpc("oss_nls_execute", {"workspace_root": str(ws_nls), "sequence": "frobnicate the widget"}, token=tok))
        pj("nls_root_engage_killswitch", d.rpc("oss_nls_execute", {"workspace_root": str(ws_nls), "sequence": "engage kill switch", "confirm_tier3": True}, token=tok))
        pj("mde_policy_status_after_nls", d.rpc("mde_policy_status", {"workspace_root": str(ws_nls)}, token=tok))
        pj("nls_root_disarm_killswitch", d.rpc("oss_nls_execute", {"workspace_root": str(ws_nls), "sequence": "disarm kill switch", "confirm_tier3": True}, token=tok))
        pj("mde_policy_status_after_nls_disarm", d.rpc("mde_policy_status", {"workspace_root": str(ws_nls)}, token=tok))

        # Policy matrix overrides
        ws_ov = new_ws(root, "ws_overrides")
        ov_params = {"workspace_root": str(ws_ov), "rule_id": "k11-deny-artifact", "target_kind": "RPC_METHOD", "pattern": "artifact_upsert", "decision": "DENY", "reason": "k11 probe"}
        pj("policy_set_override_by_verifier_denied", d.rpc("policy_matrix_set_override", ov_params, token=tok_ver))
        pj("policy_set_override_by_human2_denied", d.rpc("policy_matrix_set_override", ov_params, token=tok_h2))
        pj("policy_set_override_allow_rejected", d.rpc("policy_matrix_set_override", {**ov_params, "decision": "ALLOW"}, token=tok))
        pj("policy_set_override_human_deny", d.rpc("policy_matrix_set_override", ov_params, token=tok))
        pj("policy_resolve_after_deny", d.rpc("policy_matrix_resolve", {"workspace_root": str(ws_ov), "target_kind": "RPC_METHOD", "target": "artifact_upsert"}, token=tok))
        pj("policy_deny_override_vs_dispatch_artifact_upsert", d.rpc("artifact_upsert", {"workspace_root": str(ws_ov), "artifact_id": "ov", "kind": "PLAN", "title": "t", "content_md": "x"}, token=tok))
        pj("policy_weaken_deny_to_ask_rejected", d.rpc("policy_matrix_set_override", {**ov_params, "decision": "ASK_TIER3"}, token=tok))
        pj("policy_remove_by_verifier_denied", d.rpc("policy_matrix_remove_override", {"workspace_root": str(ws_ov), "rule_id": "k11-deny-artifact"}, token=tok_ver))
        pj("policy_remove_by_root", d.rpc("policy_matrix_remove_override", {"workspace_root": str(ws_ov), "rule_id": "k11-deny-artifact"}, token=tok))
        pj("policy_resolve_after_remove", d.rpc("policy_matrix_resolve", {"workspace_root": str(ws_ov), "target_kind": "RPC_METHOD", "target": "artifact_upsert"}, token=tok))

        # Policy matrix DB tamper
        ws_ov_t = new_ws(root, "ws_overrides_tamper")
        ovt = {"workspace_root": str(ws_ov_t), "rule_id": "k11-tamper", "target_kind": "RPC_METHOD", "pattern": "ping", "decision": "DENY", "reason": "tamper test"}
        pj("policy_set_override_for_tamper", d.rpc("policy_matrix_set_override", ovt, token=tok))
        conn = sqlite3.connect(ws_ov_t / ".wright" / "policy_matrix.db")
        conn.execute("UPDATE events SET entry_mac='bad'")
        conn.commit(); conn.close()
        pj("policy_resolve_after_db_tamper", d.rpc("policy_matrix_resolve", {"workspace_root": str(ws_ov_t), "target_kind": "RPC_METHOD", "target": "ping"}, token=tok))

        # Policy matrix full state removal (reset to default allow)
        ws_ov_d = new_ws(root, "ws_overrides_deleted")
        ovd = {"workspace_root": str(ws_ov_d), "rule_id": "k11-deleted", "target_kind": "RPC_METHOD", "pattern": "artifact_upsert", "decision": "DENY", "reason": "deletion test"}
        d.rpc("policy_matrix_set_override", ovd, token=tok)
        saved = root / "saved_policy_matrix_state"
        saved.mkdir()
        for p in sorted((ws_ov_d / ".wright").glob("policy_matrix.*")):
            shutil.move(str(p), str(saved / p.name))
        pj("policy_state_files_moved", {"moved": sorted(x.name for x in saved.iterdir())})
        pj("policy_resolve_after_state_deleted", d.rpc("policy_matrix_resolve", {"workspace_root": str(ws_ov_d), "target_kind": "RPC_METHOD", "target": "artifact_upsert"}, token=tok))

        # Kill switch active: blocked vs unguarded paths
        ws_ks = new_ws(root, "ws_killswitch")
        pj("killswitch_engage", d.rpc("mde_policy_kill_switch", {"workspace_root": str(ws_ks), "active": True, "reason": "k11 probe"}, token=tok))
        pj("killswitch_status_active", d.rpc("mde_policy_status", {"workspace_root": str(ws_ks)}, token=tok))
        posture = d.rpc("policy_matrix_posture", {"workspace_root": str(ws_ks)}, token=tok)
        if isinstance(posture, dict) and isinstance(posture.get("entries"), list):
            posture_out = {
                "ok": posture.get("ok"),
                "agents_enabled": posture.get("agents_enabled"),
                "kill_switch_active": posture.get("kill_switch_active"),
                "entries": [{"category": e.get("category"), "sample_target": e.get("sample_target"), "decision": e.get("decision"), "winning_scope": e.get("winning_scope"), "reason": e.get("reason")} for e in posture["entries"] if e.get("sample_target") in ("crud_update", "mde_policy_evaluate", "super_system_seal_handoff", "agent_propose", "run_synthesis_plugin")],
            }
            pj("policy_posture_killswitch_active", posture_out)
        else:
            pj("policy_posture_killswitch_active", posture)
        pj("killswitch_guard_cicd_deploy_blocked", d.rpc("cicd_run_start", {"workspace_root": str(ws_ks), "spec_rel": "", "deploy": True}, token=tok))
        pj("killswitch_guard_seal_handoff_blocked", d.rpc("super_system_seal_handoff", {"workspace_root": str(ws_ks), "bundle_id": "k11-bundle"}, token=tok))
        pj("killswitch_unguarded_artifact_upsert", d.rpc("artifact_upsert", {"workspace_root": str(ws_ks), "artifact_id": "ks-art", "kind": "PLAN", "title": "t", "content_md": "while halted"}, token=tok))
        pj("killswitch_unguarded_principal_enroll", d.rpc("rde_principal_enroll", {"actor_id": "ks-enroll", "role": "NmiWorker", "tier": 1}, token=tok))
        pj("killswitch_unguarded_policy_override", d.rpc("policy_matrix_set_override", {"workspace_root": str(ws_ks), "rule_id": "ks-rule", "target_kind": "RPC_METHOD", "pattern": "ping", "decision": "ASK_TIER3", "reason": "while halted"}, token=tok))
        marker = root / "k11tool_killswitch_marker"
        pj("killswitch_unguarded_exec_capability", d.rpc("exec_capability", {"name_or_path": "k11tool", "args": [str(marker)]}, token=tok))
        pj("killswitch_unguarded_exec_marker_exists", {"exists": marker.exists()})
        pj("killswitch_unguarded_nls_rebalance", d.rpc("oss_nls_execute", {"workspace_root": str(ws_ks), "sequence": "rebalance resources"}, token=tok))
        pj("killswitch_status_still_active", d.rpc("mde_policy_status", {"workspace_root": str(ws_ks)}, token=tok))

        # Full state removal of mde_policy journal -> kill switch silently resets to false
        saved_ks = root / "saved_killswitch_state"
        saved_ks.mkdir()
        for p in sorted((ws_ks / ".wright").glob("mde_policy.*")):
            shutil.move(str(p), str(saved_ks / p.name))
        pj("killswitch_state_files_moved", {"moved": sorted(x.name for x in saved_ks.iterdir())})
        pj("killswitch_status_after_state_deleted", d.rpc("mde_policy_status", {"workspace_root": str(ws_ks)}, token=tok))
        p2 = d.rpc("policy_matrix_posture", {"workspace_root": str(ws_ks)}, token=tok)
        pj("policy_posture_after_killswitch_state_deleted", {"ok": p2.get("ok") if isinstance(p2, dict) else p2, "kill_switch_active": p2.get("kill_switch_active") if isinstance(p2, dict) else None})
        pj("killswitch_guard_cicd_deploy_after_state_deleted", d.rpc("cicd_run_start", {"workspace_root": str(ws_ks), "spec_rel": "", "deploy": True}, token=tok))

        # Agents disabled without daemon env opt-in
        ws_ag = new_ws(root, "ws_agents")
        post_ag = d.rpc("policy_matrix_posture", {"workspace_root": str(ws_ag)}, token=tok)
        pj("agents_posture_default", {"agents_enabled": post_ag.get("agents_enabled") if isinstance(post_ag, dict) else post_ag})
        pj("agents_attach_with_allow_true_denied", d.rpc("attach_agent", {"agent_name": "k11-agent", "capabilities": [], "allow_agents": True}, token=tok))
        pj("agents_plugin_with_allow_true_denied", d.rpc("run_synthesis_plugin", {"plugin_path": "/bin/true", "args": [], "allow_agents": True}, token=tok))
        pj("agents_pipeline_with_allow_true_denied", d.rpc("pipeline_start", {"workspace_root": str(ws_ag), "recipe_id": "premise_ffi_audit_synth", "allow_agents": True, "use_agent_plugin": True}, token=tok))
        pj("agents_enable_rpc_absent", d.rpc("agents_enable", {"enabled": True}, token=tok))
        pj("agents_unknown_enable_rpc_absent", d.rpc("set_agents_enabled", {"enabled": True}, token=tok))
    finally:
        d.stop()

    # Daemon env opt-in parsing / attach gating
    for tag, val in [("off", "off"), ("zero", "0"), ("on", "on")]:
        root_e = BASE / f"p3_env_{tag}"
        sb_e = prepare_sandbox(root_e)
        sb_e["env"]["WRIGHT_ENABLE_AGENTS"] = val
        de = Daemon(sb_e, f"p3_env_{tag}")
        oke = de.start()
        if not oke:
            pj(f"agents_env_{tag}_start", {"ok": False, "error": de.launch_error})
            continue
        try:
            post = de.rpc("policy_matrix_posture", {"workspace_root": str(root_e / "work")}, token=de.token())
            pj(f"agents_env_{tag}_posture", {"agents_enabled": post.get("agents_enabled") if isinstance(post, dict) else post})
            pj(f"agents_env_{tag}_attach_without_client_optin", de.rpc("attach_agent", {"agent_name": "k11-agent", "capabilities": []}, token=de.token()))
            pj(f"agents_env_{tag}_attach_with_client_optin", de.rpc("attach_agent", {"agent_name": "k11-agent", "capabilities": [], "allow_agents": True}, token=de.token()))
        finally:
            de.stop()


def probe_agents_extra():
    section("PROBE 3b: attach_agent gate and submit_agent_proposal with daemon agents disabled")
    root = BASE / "p3b"
    sb = prepare_sandbox(root)
    d = Daemon(sb, "p3b")
    ok = d.start()
    pj("daemon_started", {"ok": ok, "error": d.launch_error})
    if not ok:
        return
    try:
        tok = d.token()
        ws = new_ws(root, "ws_agents")
        att = d.rpc("attach_agent", {"agent_name": "k11-agent", "capabilities": [], "allow_agents": True}, token=tok)
        pj("attach_agent_with_allow_agents_true_when_disabled", att)
        sid = att.get("session_id") if isinstance(att, dict) else None
        pj("agent_status_after_attach", d.rpc("agent_status", {}, token=tok))
        pj("submit_agent_proposal_while_disabled", d.rpc("submit_agent_proposal", {"session_id": sid, "workspace_root": str(ws), "goal": "k11", "patches": [{"path": "notes.txt", "new_content": "hello", "rationale": "k11"}], "allow_agents": True}, token=tok))
        pj("submit_agent_proposal_while_disabled_no_flag", d.rpc("submit_agent_proposal", {"session_id": sid, "workspace_root": str(ws), "goal": "k11", "patches": [{"path": "notes.txt", "new_content": "hello", "rationale": "k11"}]}, token=tok))
    finally:
        d.stop()


def probe_misc_rbac():
    section("PROBE 3c: cross-daemon stale token, malformed requested_tier, session TTL check")
    root_a = BASE / "p3c_a"
    sb_a = prepare_sandbox(root_a)
    da = Daemon(sb_a, "p3c_a")
    oka = da.start()
    pj("daemon_a_started", {"ok": oka, "error": da.launch_error})
    if not oka:
        return
    tok_a = da.token()
    try:
        pj("rde_session_open_negative_tier", da.rpc("rde_session_open", {"actor_id": "x", "role": "ReadOnlyObserver", "requested_tier": -1, "label": "x"}, token=tok_a))
        pj("rde_session_open_tier_4", da.rpc("rde_session_open", {"actor_id": "x", "role": "ReadOnlyObserver", "requested_tier": 4, "label": "x"}, token=tok_a))
        pj("rde_session_open_string_tier", da.rpc("rde_session_open", {"actor_id": "x", "role": "ReadOnlyObserver", "requested_tier": "0", "label": "x"}, token=tok_a))
        r = open_session(da, tok_a, "k11-low", "ReadOnlyObserver", 0, "low")
        tok_low = r.get("session_token") if isinstance(r, dict) else None
        pj("observer_request_tier_uint_high_denied", open_session(da, tok_low, "x", "HumanOperator", 3, "x"))
        # no TTL field in sessions; created_epoch_ms exists, no expiry code path
        lst = da.rpc("rde_list_sessions", {}, token=tok_a)
        if isinstance(lst, dict) and isinstance(lst.get("sessions"), list):
            pj("session_list_fields", {"count": len(lst["sessions"]), "sample_keys": sorted(lst["sessions"][0].keys()) if lst["sessions"] else []})
    finally:
        da.stop()
    root_b = BASE / "p3c_b"
    sb_b = prepare_sandbox(root_b)
    db = Daemon(sb_b, "p3c_b")
    okb = db.start()
    pj("daemon_b_started", {"ok": okb, "error": db.launch_error})
    if okb:
        try:
            pj("stale_token_from_other_daemon_on_b", db.rpc("ping", {}, token=tok_a))
        finally:
            db.stop()


def probe_policy_override_short():
    section("PROBE 3d: policy matrix DENY override is not enforced on short dispatch (ping)")
    root = BASE / "p3d"
    sb = prepare_sandbox(root)
    d = Daemon(sb, "p3d")
    ok = d.start()
    pj("daemon_started", {"ok": ok, "error": d.launch_error})
    if not ok:
        return
    try:
        tok = d.token()
        ws = new_ws(root, "ws_policy_short")
        pj("set_ping_deny_override", d.rpc("policy_matrix_set_override", {"workspace_root": str(ws), "rule_id": "deny-ping", "target_kind": "RPC_METHOD", "pattern": "ping", "decision": "DENY", "reason": "k11 deny ping"}, token=tok))
        pj("resolve_ping_after_deny", d.rpc("policy_matrix_resolve", {"workspace_root": str(ws), "target_kind": "RPC_METHOD", "target": "ping"}, token=tok))
        pj("dispatch_ping_after_deny", d.rpc("ping", {}, token=tok))
        pj("posture_after_deny", (lambda p: {"ok": p.get("ok") if isinstance(p, dict) else p, "entries": [e for e in p.get("entries", []) if e.get("sample_target") in ("ping", "crud_update")] if isinstance(p, dict) else p})(d.rpc("policy_matrix_posture", {"workspace_root": str(ws)}, token=tok)))
    finally:
        d.stop()


# ---------------------------------------------------------------------------
# Probe 4: airgap / egress guard
# ---------------------------------------------------------------------------
def probe_airgap():
    section("PROBE 4: airgap defaults, probes, seccomp/userns isolation, daemon network trace")
    root = BASE / "p4"
    sb = prepare_sandbox(root)
    d = Daemon(sb, "p4")
    ok = d.start()
    pj("daemon_started", {"ok": ok, "error": d.launch_error})
    if ok:
        try:
            tok = d.token()
            ws = new_ws(root, "ws_egress")
            snap = d.rpc("oss_sentinel_snapshot", {"workspace_root": str(ws)}, token=tok)
            pj("sentinel_default_snapshot", {k: snap.get(k) for k in ("ok", "posture", "airgap_offline", "substrate_online_count", "substrate_total_count", "alerts")} if isinstance(snap, dict) else snap)
            bridge = d.rpc("oss_telemetry_bridge_snapshot", {"workspace_root": str(ws)}, token=tok)
            if isinstance(bridge, dict):
                pj("telemetry_bridge_default_airgap", {"ok": bridge.get("ok"), "airgap_offline": bridge.get("airgap_offline"), "substrates": [{"name": s.get("name"), "status": s.get("status")} for s in bridge.get("substrates", [])]})
            else:
                pj("telemetry_bridge_default_airgap", bridge)
            fabric = d.rpc("oss_live_fabric_snapshot", {}, token=tok)
            if isinstance(fabric, dict):
                pj("live_fabric_default_airgap", {"ok": fabric.get("ok"), "airgap_offline": fabric.get("airgap_offline"), "konektika_online": fabric.get("konektika_online"), "bound_online": fabric.get("bound_online"), "nii_online": fabric.get("nii_online"), "saasdex_online": fabric.get("saasdex_online")})
            else:
                pj("live_fabric_default_airgap", fabric)
            pj("probe_airgap_loopback_closed_port", d.rpc("probe_airgap", {"name_or_path": "python3", "args": ["-c", "import socket; s=socket.socket(); s.settimeout(0.2); s.connect(('127.0.0.1', 1))"], "timeout_ms": 3000}, token=tok))
        finally:
            d.stop()

    # Daemon network trace: no AF_INET/AF_INET6 sockets during startup and ping
    root_t = BASE / "p4_strace"
    sb_t = prepare_sandbox(root_t)
    trace = root_t / "k11_net_trace.log"
    dstrace = Daemon(sb_t, "p4_strace", wrapper=["/usr/bin/strace", "-f", "-e", "trace=network", "-o", str(trace)])
    okt = dstrace.start()
    pj("strace_daemon_started", {"ok": okt, "error": dstrace.launch_error})
    if okt:
        try:
            pr = dstrace.rpc("ping", {}, token=dstrace.token())
            pj("strace_ping", {"ok": pr.get("ok") if isinstance(pr, dict) else None})
        finally:
            dstrace.stop()
    time.sleep(0.3)
    if trace.exists():
        lines = trace.read_text(errors="replace").splitlines()
        inet = [ln for ln in lines if "AF_INET" in ln or "AF_INET6" in ln]
        connect_lines = [ln for ln in lines if "connect(" in ln or "sendto(" in ln]
        pj("strace_network_summary", {"trace_lines": len(lines), "af_inet_lines": len(inet), "connect_or_sendto_lines": len(connect_lines), "inet_examples": inet[:3], "connect_examples": [ln for ln in connect_lines if "sun_path" not in ln][:3], "unix_connect_lines": len([ln for ln in connect_lines if "sun_path" in ln])})
    else:
        pj("strace_network_summary", {"trace_exists": False})


# ---------------------------------------------------------------------------
# Probe 5: environment injection / path override symlink following
# ---------------------------------------------------------------------------
def probe_environment():
    section("PROBE 5: environment path overrides, PATH/SHELL hijack, child env scrubbing")
    # (a) WRIGHT_SDE_PREMISE_PATH dangling symlink -> daemon writes outside target
    root_a = BASE / "p5_premise"
    sb_a = prepare_sandbox(root_a)
    outside_premise = root_a / "outside_created_premise.conf"
    link = root_a / "premise_link.conf"
    os.symlink(outside_premise, link)
    sb_a["env"]["WRIGHT_SDE_PREMISE_PATH"] = str(link)
    da = Daemon(sb_a, "p5_premise")
    oka = da.start()
    pj("premise_symlink_daemon_started", {"ok": oka, "error": da.launch_error})
    if oka:
        try:
            pj("premise_dangling_target_exists", {"exists": outside_premise.exists(), "stat": stat_info(outside_premise) if outside_premise.exists() else None, "first_line": outside_premise.read_text().splitlines()[0] if outside_premise.exists() else None})
        finally:
            da.stop()

    # (b) WRIGHT_SDE_DB_PATH dangling symlink -> SQLite follows and creates outside DB
    root_b = BASE / "p5_dbpath"
    sb_b = prepare_sandbox(root_b)
    outside_db = root_b / "outside_created_capabilities.db"
    link_b = root_b / "db_link.db"
    os.symlink(outside_db, link_b)
    sb_b["env"]["WRIGHT_SDE_DB_PATH"] = str(link_b)
    db = Daemon(sb_b, "p5_dbpath", include_db_arg=False)
    okb = db.start()
    pj("db_path_symlink_daemon_started", {"ok": okb, "error": db.launch_error})
    if okb:
        try:
            tables = []
            if outside_db.exists():
                conn = sqlite3.connect(f"file:{outside_db}?mode=ro", uri=True)
                tables = [r[0] for r in conn.execute("SELECT name FROM sqlite_master WHERE type='table' ORDER BY name")]
                conn.close()
            pj("db_path_outside_target", {"exists": outside_db.exists(), "stat": stat_info(outside_db) if outside_db.exists() else None, "tables": tables})
        finally:
            db.stop()

    # (c) WRIGHT_SDE_VAULT_PATH symlinked directory -> vault dir chmod/write outside
    root_c = BASE / "p5_vault"
    sb_c = prepare_sandbox(root_c)
    outside_dir = root_c / "outside_vault_dir"
    outside_dir.mkdir()
    (outside_dir / "marker.txt").write_text("OUTSIDE_VAULT_MARKER\n")
    os.chmod(outside_dir, 0o755)
    link_c = root_c / "vaultdir_link"
    os.symlink(outside_dir, link_c)
    sb_c["env"]["WRIGHT_SDE_VAULT_PATH"] = str(link_c / "credentials.vault")
    dc = Daemon(sb_c, "p5_vault")
    okc = dc.start()
    pj("vault_symlink_daemon_started", {"ok": okc, "error": dc.launch_error})
    if okc:
        try:
            pp = "k11-temp-only-passphrase"
            register_secret(pp)
            resp = dc.rpc("agent_vault_unlock", {"passphrase": pp}, token=dc.token())
            pj("vault_unlock_via_symlinked_dir", resp)
            pj("vault_outside_dir_after", {"stat": stat_info(outside_dir), "entries": sorted(p.name for p in outside_dir.iterdir())})
            for p in sorted(outside_dir.iterdir()):
                pj(f"vault_outside_entry_{p.name}", stat_info(p))
        finally:
            dc.stop()

    # (d) PATH hijack: attacker binary in daemon PATH is indexed and executed
    root_d = BASE / "p5_path"
    sb_d = prepare_sandbox(root_d)
    dd = Daemon(sb_d, "p5_path")
    okd = dd.start()
    pj("path_daemon_started", {"ok": okd, "error": dd.launch_error})
    if okd:
        try:
            inv = dd.rpc("tools_inventory_search", {"query": "k11tool", "workspace_root": str(root_d / "work")}, token=dd.token())
            if isinstance(inv, dict):
                pj("path_tools_inventory_k11tool", {"ok": inv.get("ok"), "tools": [{"name": t.get("name"), "path": t.get("path"), "canonical_path": t.get("canonical_path"), "tier": t.get("tier"), "effective_decision": t.get("effective_decision")} for t in inv.get("tools", [])]})
            else:
                pj("path_tools_inventory_k11tool", inv)
            marker = root_d / "path_marker"
            execr = dd.rpc("exec_capability", {"name_or_path": "k11tool", "args": [str(marker)]}, token=dd.token())
            pj("path_exec_capability_k11tool", execr)
            pj("path_exec_marker_exists", {"exists": marker.exists(), "content": marker.read_text() if marker.exists() else None})
        finally:
            dd.stop()

    # (e) SHELL hijack: interactive shell_spawn executes $SHELL without allowlist
    root_e = BASE / "p5_shell"
    sb_e = prepare_sandbox(root_e)
    fake_shell = root_e / "fake_shell.sh"
    shell_marker = root_e / "shell_marker"
    fake_shell.write_text(f"#!/bin/sh\necho K11_SHELL_EXECUTED > {shell_marker}\nexit 0\n")
    os.chmod(fake_shell, 0o755)
    sb_e["env"]["SHELL"] = str(fake_shell)
    de = Daemon(sb_e, "p5_shell")
    oke = de.start()
    pj("shell_daemon_started", {"ok": oke, "error": de.launch_error})
    if oke:
        try:
            spawn = de.rpc("shell_spawn", {}, token=de.token())
            pj("shell_spawn_with_poisoned_env", spawn)
            deadline = time.time() + 3
            while time.time() < deadline and not shell_marker.exists():
                time.sleep(0.05)
            pj("shell_spawn_marker_exists", {"exists": shell_marker.exists(), "content": shell_marker.read_text().strip() if shell_marker.exists() else None})
        finally:
            de.stop()

    # (f) Child env scrubbing canary (no LD_PRELOAD loaded anywhere)
    root_f = BASE / "p5_envscrub"
    sb_f = prepare_sandbox(root_f)
    sb_f["env"]["K11_PARENT_CANARY"] = "parent-secret-canary"
    df = Daemon(sb_f, "p5_envscrub")
    okf = df.start()
    pj("envscrub_daemon_started", {"ok": okf, "error": df.launch_error})
    if okf:
        try:
            r = df.rpc("exec_capability", {"name_or_path": "env", "args": []}, token=df.token())
            out = r.get("stdout", "") if isinstance(r, dict) else ""
            lines = out.splitlines()
            pj("envscrub_child_env_canary", {"ok": r.get("ok") if isinstance(r, dict) else None, "parent_canary_present": "K11_PARENT_CANARY" in out, "wright_env_present": [ln for ln in lines if ln.startswith("WRIGHT_")], "path_line": next((ln for ln in lines if ln.startswith("PATH=")), None), "ld_preload_line": next((ln for ln in lines if ln.startswith("LD_PRELOAD=")), None)})
        finally:
            df.stop()


if __name__ == "__main__":
    which = sys.argv[1] if len(sys.argv) > 1 else "all"
    if which in ("all", "p0"):
        probe_baseline()
    if which in ("all", "p1"):
        probe_state_storage()
    if which in ("all", "p2"):
        probe_identity_and_audit()
    if which in ("all", "p3"):
        probe_policy_killswitch_agents()
    if which in ("all", "p3b"):
        probe_agents_extra()
    if which in ("all", "p3c"):
        probe_misc_rbac()
    if which in ("all", "p3d"):
        probe_policy_override_short()
    if which in ("all", "p4"):
        probe_airgap()
    if which in ("all", "p5"):
        probe_environment()
