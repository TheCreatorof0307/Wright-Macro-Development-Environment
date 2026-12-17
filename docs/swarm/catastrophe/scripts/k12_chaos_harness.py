#!/usr/bin/env python3
"""Pod K12 isolated chaos harness for Wright MDE catastrophe sweep.

Runs ONLY against temp sandboxes under /tmp/opencode/catsweep-k12-*.
Never touches the real runtime socket, real .wright directory, or host config.
Never prints or records bootstrap session tokens.
"""

from __future__ import annotations

import json
import os
import resource
import shutil
import signal
import socket
import struct
import subprocess
import sys
import threading
import time
import traceback
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Callable

import msgpack
import psutil

KERNELD = "/mnt/kira1/build/wright-sde/cargo/release/wright-kerneld"
UI = "/mnt/kira1/build/wright-sde/cmake/wright-ui"
REPO = Path("/home/kira0/wright-sde")
TMP_ROOT = Path("/tmp/opencode")
PREFIX = "catsweep-k12"
SANDBOX_BASE = TMP_ROOT / "catsweep-k12-runs"


def _pid() -> int:
    return os.getpid()


def _ts() -> int:
    return int(time.time() * 1000)


class RpcResult:
    def __init__(self, ok: bool, resp: Any = None, error: str | None = None,
                 latency_ms: float | None = None, bytes_read: int = 0):
        self.ok = ok
        self.resp = resp
        self.error = error
        self.latency_ms = latency_ms
        self.bytes_read = bytes_read

    def as_dict(self) -> dict:
        return {
            "ok": self.ok,
            "error": self.error,
            "latency_ms": None if self.latency_ms is None else round(self.latency_ms, 3),
            "bytes_read": self.bytes_read,
            "resp": _jsonable(self.resp),
        }

    def __repr__(self) -> str:
        return f"RpcResult(ok={self.ok}, error={self.error!r}, resp={_short(self.resp)})"


def _short(v: Any, n: int = 400) -> str:
    s = json.dumps(_jsonable(v), sort_keys=True, default=str)
    return s if len(s) <= n else s[:n] + "...<truncated>"


def _jsonable(v: Any) -> Any:
    if isinstance(v, bytes):
        return {"__bin_bytes__": len(v)}
    if isinstance(v, dict):
        return {str(k): _jsonable(val) for k, val in v.items()}
    if isinstance(v, (list, tuple)):
        return [_jsonable(x) for x in v]
    return v


def read_token_file(sock: Path) -> str | None:
    """Read the temp-daemon bootstrap token in-memory only; never log it."""
    tok = Path(str(sock) + ".token")
    try:
        if tok.is_symlink() or not tok.is_file():
            return None
        raw = tok.read_bytes()
        if len(raw) > 4096:
            return None
        return raw.decode("utf-8", "strict").strip()
    except Exception:
        return None


def token_meta(sock: Path) -> dict:
    tok = Path(str(sock) + ".token")
    out: dict[str, Any] = {"path": str(tok), "exists": tok.exists() or tok.is_symlink()}
    try:
        st = tok.lstat()
        out["mode"] = oct(st.st_mode & 0o777)
        out["size"] = st.st_size
        out["is_symlink"] = tok.is_symlink()
        out["is_socket"] = False
        import stat as _stat
        out["is_file"] = _stat.S_ISREG(st.st_mode)
    except FileNotFoundError:
        out["exists"] = False
    return out


def socket_meta(sock: Path) -> dict:
    import stat as _stat
    out: dict[str, Any] = {"path": str(sock), "exists": sock.exists() or sock.is_symlink()}
    try:
        st = sock.lstat()
        out["mode"] = oct(st.st_mode & 0o777)
        out["is_socket"] = _stat.S_ISSOCK(st.st_mode)
        out["is_symlink"] = sock.is_symlink()
        out["is_file"] = _stat.S_ISREG(st.st_mode)
    except FileNotFoundError:
        out["exists"] = False
    return out


def frame_bytes(obj: Any) -> bytes:
    payload = msgpack.packb(obj, use_bin_type=True)
    return struct.pack(">I", len(payload)) + payload


def recv_exact(s: socket.socket, n: int) -> bytes:
    chunks = []
    remaining = n
    while remaining > 0:
        b = s.recv(remaining)
        if not b:
            raise EOFError(f"socket closed after {n - remaining}/{n} bytes")
        chunks.append(b)
        remaining -= len(b)
    return b"".join(chunks)


def recv_frame(s: socket.socket, max_bytes: int = 17 * 1024 * 1024) -> tuple[Any, int]:
    hdr = recv_exact(s, 4)
    ln = struct.unpack(">I", hdr)[0]
    if ln > max_bytes:
        raise ValueError(f"frame length {ln} exceeds bound {max_bytes}")
    body = recv_exact(s, ln)
    return msgpack.unpackb(body, raw=False, strict_map_key=False), 4 + ln


def rpc_once(sock: Path, token: str | None, method: str, params: dict | None = None,
             timeout: float = 3.0, mutate: Callable[[dict], Any] | None = None) -> RpcResult:
    req: dict[str, Any] = {"method": method}
    if params is not None:
        req["params"] = params
    if token:
        req["session_token"] = token
    if mutate is not None:
        req = mutate(req)
    t0 = time.perf_counter()
    s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    try:
        s.settimeout(timeout)
        s.connect(str(sock))
        s.sendall(frame_bytes(req))
        resp, n = recv_frame(s)
        return RpcResult(True, resp, None, (time.perf_counter() - t0) * 1000.0, n)
    except Exception as e:
        return RpcResult(False, None, f"{type(e).__name__}: {e}", (time.perf_counter() - t0) * 1000.0)
    finally:
        try:
            s.close()
        except Exception:
            pass


def raw_once(sock: Path, data: bytes, timeout: float = 2.0, read_reply: bool = True) -> dict:
    t0 = time.perf_counter()
    s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    res: dict[str, Any] = {}
    try:
        s.settimeout(timeout)
        s.connect(str(sock))
        if data:
            s.sendall(data)
        if read_reply:
            try:
                resp, n = recv_frame(s)
                res["reply"] = _jsonable(resp)
                res["bytes"] = n
            except Exception as e:
                res["reply_error"] = f"{type(e).__name__}: {e}"
        res["ok"] = True
    except Exception as e:
        res["ok"] = False
        res["error"] = f"{type(e).__name__}: {e}"
    finally:
        try:
            s.close()
        except Exception:
            pass
    res["elapsed_ms"] = round((time.perf_counter() - t0) * 1000.0, 3)
    return res


@dataclass
class StartResult:
    ok: bool
    pid: int
    exit_code: int | None
    boot_ms: float | None
    stderr_tail: str
    log_path: str


@dataclass
class Sandbox:
    name: str
    root: Path
    runtime: Path
    home: Path
    xdg_config: Path
    xdg_cache: Path
    xdg_data: Path
    data: Path
    ws: Path
    premise: Path
    logs: Path
    # active daemon handles
    daemons: list["Daemon"] = field(default_factory=list)
    children: list[subprocess.Popen] = field(default_factory=list)

    @property
    def sock(self) -> Path:
        return self.runtime / "wright-sde.sock"

    @property
    def token_path(self) -> Path:
        return Path(str(self.sock) + ".token")

    @property
    def audit_path(self) -> Path:
        return Path(str(self.sock) + ".audit.jsonl")

    def env(self, extra: dict[str, str] | None = None) -> dict[str, str]:
        env = os.environ.copy()
        env.update({
            "HOME": str(self.home),
            "XDG_RUNTIME_DIR": str(self.runtime),
            "XDG_CONFIG_HOME": str(self.xdg_config),
            "XDG_CACHE_HOME": str(self.xdg_cache),
            "XDG_DATA_HOME": str(self.xdg_data),
            "WRIGHT_SDE_DATA_DIR": str(self.data),
            "WRIGHT_SDE_DB_PATH": str(self.data / "capabilities.db"),
            "WRIGHT_SDE_PREMISE_PATH": str(self.premise),
            "QT_QPA_PLATFORM": "offscreen",
        })
        # Never pass a caller's real session token into test children.
        env.pop("WRIGHT_SESSION_TOKEN", None)
        if extra:
            env.update({k: str(v) for k, v in extra.items()})
        return env

    def token(self) -> str | None:
        return read_token_file(self.sock)

    def rpc(self, method: str, params: dict | None = None, timeout: float = 3.0) -> RpcResult:
        return rpc_once(self.sock, self.token(), method, params, timeout)

    def raw(self, data: bytes, timeout: float = 2.0, read_reply: bool = True) -> dict:
        return raw_once(self.sock, data, timeout=timeout, read_reply=read_reply)

    def log_tail(self, path: Path, n: int = 2500) -> str:
        try:
            txt = path.read_text(errors="replace")
            return txt[-n:]
        except Exception:
            return ""

    def tree_summary(self, sub: Path | None = None) -> dict[str, Any]:
        base = sub or self.ws
        out: dict[str, Any] = {"files": [], "dirs": 0}
        if not base.exists():
            out["missing"] = True
            return out
        for p in sorted(base.rglob("*")):
            if ".wright/ecc" in str(p) or ".wright/cas" in str(p):
                continue
            try:
                rel = str(p.relative_to(base))
            except Exception:
                rel = str(p)
            if p.is_dir():
                out["dirs"] += 1
            elif p.is_file():
                st = p.stat()
                out["files"].append({"path": rel, "size": st.st_size})
        return out

    def sandbox_processes(self) -> list[dict]:
        root_s = str(self.root)
        procs = []
        for p in psutil.process_iter(["pid", "ppid", "cmdline", "status"]):
            try:
                info = p.info
                cl = " ".join(info.get("cmdline") or [])
                cwd = ""
                try:
                    cwd = p.cwd()
                except Exception:
                    pass
                if root_s in cl or root_s in cwd:
                    procs.append({
                        "pid": info["pid"],
                        "ppid": info["ppid"],
                        "status": info.get("status"),
                        "cmd": cl[:240],
                    })
            except Exception:
                continue
        return procs

    def cleanup(self) -> dict:
        for d in list(self.daemons):
            try:
                d.force_kill_group()
            except Exception:
                pass
        for p in list(self.children):
            try:
                if p.poll() is None:
                    p.kill()
                    p.wait(timeout=2)
            except Exception:
                pass
        # final sweep for processes that reference this exact sandbox root
        killed = []
        for proc in psutil.process_iter(["pid", "cmdline", "ppid"]):
            try:
                cl = " ".join(proc.info.get("cmdline") or [])
                if str(self.root) in cl and proc.pid != os.getpid():
                    killed.append({"pid": proc.pid, "cmd": cl[:200]})
                    proc.kill()
            except Exception:
                continue
        if killed:
            time.sleep(0.2)
        leftovers = self.sandbox_processes()
        return {"killed_extra": killed, "leftovers": leftovers}


class Daemon:
    def __init__(self, sb: Sandbox, tag: str = "daemon", rlimits: dict[str, tuple[int, int]] | None = None,
                 env_extra: dict[str, str] | None = None, extra_args: list[str] | None = None):
        self.sb = sb
        self.tag = tag
        self.rlimits = rlimits or {}
        self.env_extra = env_extra or {}
        self.extra_args = extra_args or []
        self.proc: subprocess.Popen | None = None
        self.pgid: int | None = None
        self.log_path: Path | None = None
        self.start_result: StartResult | None = None
        self.start_count = 0

    def _preexec(self) -> None:
        for name, (soft, hard) in self.rlimits.items():
            res = getattr(resource, name)
            resource.setrlimit(res, (soft, hard))

    def start(self, cwd: Path | None = None, wait_ready: bool = True,
              timeout: float = 15.0, extra_env: dict[str, str] | None = None) -> StartResult:
        self.start_count += 1
        pre_token = None
        try:
            if self.sb.token_path.exists() and not self.sb.token_path.is_symlink():
                pre_token = self.sb.token_path.read_bytes()
        except Exception:
            pre_token = None
        log_path = self.sb.logs / f"{self.tag}-start{self.start_count}.log"
        self.log_path = log_path
        out_f = open(log_path, "wb")
        env = self.sb.env(self.env_extra)
        if extra_env:
            env.update(extra_env)
        args = [KERNELD, "--socket", str(self.sb.sock), *self.extra_args]
        t0 = time.perf_counter()
        try:
            self.proc = subprocess.Popen(
                args,
                cwd=str(cwd or self.sb.ws),
                env=env,
                stdin=subprocess.DEVNULL,
                stdout=out_f,
                stderr=subprocess.STDOUT,
                start_new_session=True,
                preexec_fn=self._preexec if self.rlimits else None,
            )
            self.pgid = self.proc.pid
            self.sb.daemons.append(self)
        except Exception as e:
            out_f.close()
            tail = self.sb.log_tail(log_path)
            self.start_result = StartResult(False, -1, None, None, f"{type(e).__name__}: {e}\n{tail}", str(log_path))
            return self.start_result
        finally:
            try:
                out_f.close()
            except Exception:
                pass

        boot_ms = None
        if wait_ready:
            while time.perf_counter() - t0 < timeout:
                if self.proc.poll() is not None:
                    break
                if self.sb.sock.exists() and self.sb.token_path.exists():
                    # Readiness requires a newly published token plus a real
                    # authenticated ping, not stale files from a predecessor or a
                    # still-running daemon that owns the old socket.
                    fresh_token = False
                    try:
                        if not self.sb.token_path.is_symlink():
                            cur = self.sb.token_path.read_bytes()
                            fresh_token = cur != pre_token and len(cur) > 0
                    except Exception:
                        fresh_token = False
                    if fresh_token:
                        tok = read_token_file(self.sb.sock)
                        pr = rpc_once(self.sb.sock, tok, "ping", timeout=0.4)
                        if pr.ok and isinstance(pr.resp, dict) and pr.resp.get("ok") is True:
                            boot_ms = (time.perf_counter() - t0) * 1000.0
                            break
                time.sleep(0.04)
        rc = self.proc.poll()
        ok = (rc is None) and (not wait_ready or boot_ms is not None)
        tail = self.sb.log_tail(log_path)
        self.start_result = StartResult(ok, self.proc.pid, rc, boot_ms, tail, str(log_path))
        return self.start_result

    def alive(self) -> bool:
        return self.proc is not None and self.proc.poll() is None

    def wait(self, timeout: float = 5.0) -> int | None:
        if self.proc is None:
            return None
        try:
            return self.proc.wait(timeout=timeout)
        except subprocess.TimeoutExpired:
            return None

    def signal(self, sig: int) -> None:
        if self.pgid:
            try:
                os.killpg(self.pgid, sig)
            except ProcessLookupError:
                pass
            except Exception:
                try:
                    if self.proc:
                        self.proc.send_signal(sig)
                except Exception:
                    pass

    def stop_sigterm(self, timeout: float = 5.0) -> dict:
        t0 = time.perf_counter()
        self.signal(signal.SIGTERM)
        rc = self.wait(timeout)
        if rc is None:
            self.signal(signal.SIGKILL)
            rc = self.wait(2.0)
            killed = True
        else:
            killed = False
        return {"exit_code": rc, "elapsed_ms": round((time.perf_counter() - t0) * 1000, 1), "needed_sigkill": killed}

    def stop_sigkill(self) -> dict:
        t0 = time.perf_counter()
        self.signal(signal.SIGKILL)
        rc = self.wait(3.0)
        return {"exit_code": rc, "elapsed_ms": round((time.perf_counter() - t0) * 1000, 1)}

    def pause(self) -> None:
        self.signal(signal.SIGSTOP)

    def resume(self) -> None:
        self.signal(signal.SIGCONT)

    def force_kill_group(self) -> None:
        if not self.pgid:
            return
        try:
            os.killpg(self.pgid, signal.SIGKILL)
        except Exception:
            pass
        if self.proc is not None:
            try:
                self.proc.wait(timeout=2)
            except Exception:
                pass
        # also reap any descendants that moved groups but still reference sandbox
        for p in psutil.process_iter(["pid", "ppid"]):
            try:
                if p.info["pid"] == os.getpid():
                    continue
                if p.info.get("ppid") == self.proc.pid if self.proc else False:
                    p.kill()
            except Exception:
                pass


def new_sandbox(scenario: str, seed_files: bool = True) -> Sandbox:
    SANDBOX_BASE.mkdir(parents=True, exist_ok=True)
    safe = "".join(c if c.isalnum() or c in "-_" else "_" for c in scenario)[:40]
    root = SANDBOX_BASE / f"{safe}-{_pid()}-{_ts()}"
    dirs = {k: root / k for k in ["runtime", "home", "config", "cache", "xdg_data", "data", "ws", "logs"]}
    for d in dirs.values():
        d.mkdir(parents=True, exist_ok=True)
    os.chmod(root, 0o700)
    os.chmod(dirs["runtime"], 0o700)
    premise = root / "default.premise.conf"
    shutil.copyfile(REPO / "data" / "default.premise.conf", premise)
    sb = Sandbox(
        name=scenario,
        root=root,
        runtime=dirs["runtime"],
        home=dirs["home"],
        xdg_config=dirs["config"],
        xdg_cache=dirs["cache"],
        xdg_data=dirs["xdg_data"],
        data=dirs["data"],
        ws=dirs["ws"],
        premise=premise,
        logs=dirs["logs"],
    )
    if seed_files:
        (sb.ws / "README.md").write_text("# k12 temp workspace\nsample line one\nalpha beta gamma\n")
        (sb.ws / "src").mkdir(exist_ok=True)
        (sb.ws / "src" / "main.c").write_text("int main(void){return 0;}\n")
        (sb.ws / "src" / "lib.rs").write_text("pub fn add(a:i32,b:i32)->i32{a+b}\n")
        (sb.ws / "notes.txt").write_text("operator notes\n" * 8)
    (sb.xdg_config / "wright-sde" / "layouts").mkdir(parents=True, exist_ok=True)
    (sb.home / ".config" / "wright-sde").mkdir(parents=True, exist_ok=True)
    return sb


def run_cmd(args: list[str], env: dict | None = None, cwd: Path | None = None,
            timeout: float = 10.0, input_text: str | None = None) -> dict:
    t0 = time.perf_counter()
    try:
        p = subprocess.run(
            args,
            env=env,
            cwd=str(cwd) if cwd else None,
            input=input_text,
            stdin=subprocess.DEVNULL if input_text is None else None,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            timeout=timeout,
        )
        return {
            "cmd": " ".join(args),
            "rc": p.returncode,
            "stdout": p.stdout[-3000:],
            "stderr": p.stderr[-3000:],
            "timeout": False,
            "elapsed_ms": round((time.perf_counter() - t0) * 1000, 1),
        }
    except subprocess.TimeoutExpired as e:
        out = e.stdout.decode(errors="replace") if isinstance(e.stdout, bytes) else (e.stdout or "")
        err = e.stderr.decode(errors="replace") if isinstance(e.stderr, bytes) else (e.stderr or "")
        return {
            "cmd": " ".join(args),
            "rc": None,
            "stdout": out[-3000:],
            "stderr": err[-3000:],
            "timeout": True,
            "elapsed_ms": round((time.perf_counter() - t0) * 1000, 1),
        }


def wait_file(path: Path, timeout: float = 5.0) -> bool:
    t0 = time.perf_counter()
    while time.perf_counter() - t0 < timeout:
        if path.exists():
            return True
        time.sleep(0.03)
    return path.exists()


class Results:
    def __init__(self, path: Path):
        self.path = path
        self.scenarios: list[dict] = []
        self.started = time.time()

    def add(self, sid: str, title: str, event_class: str, severity: str, status: str,
            repro: str, observations: dict, raw_excerpt: list[str] | None = None,
            source_refs: list[str] | None = None, notes: str = "") -> dict:
        rec = {
            "id": sid,
            "title": title,
            "event_class": event_class,
            "severity": severity,
            "verification_status": status,
            "repro": repro,
            "observations": _jsonable(observations),
            "raw_excerpt": raw_excerpt or [],
            "source_refs": source_refs or [],
            "notes": notes,
        }
        self.scenarios.append(rec)
        print(f"[{sid}] {status} sev={severity} :: {title}", flush=True)
        self.flush()
        return rec

    def flush(self) -> None:
        self.path.parent.mkdir(parents=True, exist_ok=True)
        tmp = self.path.with_suffix(".tmp")
        tmp.write_text(json.dumps({
            "pod": "K12",
            "started_epoch": self.started,
            "updated_epoch": time.time(),
            "scenarios": self.scenarios,
        }, indent=2, sort_keys=True, default=str))
        os.replace(tmp, self.path)
