#!/usr/bin/env python3
"""Pod K4 resource-exhaustion harness helpers (bounded, sandboxed).

Only creates temp sandboxes under /tmp/opencode/catsweep-k4-*.
Never touches the real runtime socket/config/data or repo .wright.
"""
from __future__ import annotations

import os
import resource
import shutil
import signal
import socket
import sqlite3
import struct
import subprocess
import sys
import time
import msgpack

REPO = os.path.abspath(os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "..", "..", ".."))
KERNELD = "/mnt/kira1/build/wright-sde/cargo/release/wright-kerneld"
UI = "/mnt/kira1/build/wright-sde/cmake/wright-ui"
ROOT = "/tmp/opencode"


def make_sandbox(tag: str, prebuilt_db: bool = True) -> dict:
    base = os.path.join(ROOT, f"catsweep-k4-{tag}-{os.getpid()}")
    if os.path.exists(base):
        # Only our own temp sandbox; rename to archive rather than recursive rm.
        os.rename(base, base + f".old-{int(time.time())}")
    paths = {
        "base": base,
        "home": os.path.join(base, "home"),
        "run": os.path.join(base, "run"),
        "data": os.path.join(base, "data"),
        "ws": os.path.join(base, "ws"),
        "tmp": os.path.join(base, "tmp"),
    }
    for k in ("base", "home", "run", "data", "ws", "tmp"):
        os.makedirs(paths[k], exist_ok=True)
    shutil.copyfile(
        os.path.join(REPO, "data", "default.premise.conf"),
        os.path.join(paths["data"], "default.premise.conf"),
    )
    paths["db"] = os.path.join(paths["data"], "capabilities.db")
    if prebuilt_db:
        shutil.copyfile(os.path.join(REPO, "data", "capabilities.db"), paths["db"])
        conn = sqlite3.connect(paths["db"])
        conn.execute(
            "UPDATE meta SET value=? WHERE key='last_indexed_epoch'",
            (str(int(time.time())),),
        )
        conn.commit()
        conn.close()
    paths["sock"] = os.path.join(paths["run"], "wright-sde.sock")
    paths["token"] = paths["sock"] + ".token"
    paths["stdout"] = os.path.join(base, "kerneld.out")
    paths["stderr"] = os.path.join(base, "kerneld.err")
    return paths


def sandbox_env(paths: dict, extra: dict | None = None) -> dict:
    env = {
        "PATH": "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin",
        "HOME": paths["home"],
        "XDG_RUNTIME_DIR": paths["run"],
        "XDG_CONFIG_HOME": os.path.join(paths["home"], ".config"),
        "XDG_CACHE_HOME": os.path.join(paths["home"], ".cache"),
        "XDG_DATA_HOME": os.path.join(paths["home"], ".local", "share"),
        "TMPDIR": paths["tmp"],
        "WRIGHT_SDE_DATA_DIR": paths["data"],
        "WRIGHT_SDE_DB_PATH": paths["db"],
        "WRIGHT_SDE_PREMISE_PATH": os.path.join(paths["data"], "default.premise.conf"),
        "SHELL": "/usr/bin/bash",
        "LANG": "C.UTF-8",
        "TERM": "xterm-256color",
    }
    if extra:
        env.update(extra)
    return env


def start_kerneld(
    paths: dict,
    *,
    nofile: int | None = None,
    fsize: int | None = None,
    as_limit: int | None = None,
    ignore_xfsz: bool = False,
    extra_env: dict | None = None,
    wait_ready: bool = True,
    ready_timeout: float = 20.0,
    extra_args: list[str] | None = None,
):
    """Spawn temp kerneld in its own process group with optional resource limits."""

    def preexec():
        resource.setrlimit(resource.RLIMIT_CORE, (0, 0))  # never dump core files from probes
        if nofile is not None:
            resource.setrlimit(resource.RLIMIT_NOFILE, (nofile, nofile))
        if fsize is not None:
            resource.setrlimit(resource.RLIMIT_FSIZE, (fsize, fsize))
        if as_limit is not None:
            resource.setrlimit(resource.RLIMIT_AS, (as_limit, as_limit))
        if ignore_xfsz:
            signal.signal(signal.SIGXFSZ, signal.SIG_IGN)

    args = [
        KERNELD,
        "--socket",
        paths["sock"],
        "--db",
        paths["db"],
        "--shm",
        f"k4-{os.getpid()}-{int(time.time())}",
    ]
    if extra_args:
        args.extend(extra_args)
    out = open(paths["stdout"], "wb")
    err = open(paths["stderr"], "wb")
    proc = subprocess.Popen(
        args,
        cwd=paths["ws"],
        env=sandbox_env(paths, extra_env),
        stdin=subprocess.DEVNULL,
        stdout=out,
        stderr=err,
        preexec_fn=preexec,
        start_new_session=True,
    )
    paths["proc"] = proc
    token = None
    if wait_ready:
        deadline = time.time() + ready_timeout
        while time.time() < deadline:
            if proc.poll() is not None:
                break
            if os.path.exists(paths["token"]) and os.path.exists(paths["sock"]):
                try:
                    with open(paths["token"], "r", encoding="utf-8") as f:
                        token = f.read().strip()
                    if token:
                        break
                except OSError:
                    pass
            time.sleep(0.05)
    return proc, token


def read_token(paths: dict) -> str:
    with open(paths["token"], "r", encoding="utf-8") as f:
        return f.read().strip()


def stop_proc(proc, grace: float = 2.0):
    """Terminate only the process group we created for this temp kerneld."""
    if proc is None:
        return None
    rc = proc.poll()
    if rc is None:
        try:
            os.killpg(proc.pid, signal.SIGTERM)
        except (ProcessLookupError, PermissionError):
            proc.terminate()
        try:
            rc = proc.wait(timeout=grace)
        except subprocess.TimeoutExpired:
            try:
                os.killpg(proc.pid, signal.SIGKILL)
            except (ProcessLookupError, PermissionError):
                proc.kill()
            try:
                rc = proc.wait(timeout=2.0)
            except subprocess.TimeoutExpired:
                rc = None
    else:
        # reap any stray children in our own pgid
        try:
            os.killpg(proc.pid, signal.SIGKILL)
        except (ProcessLookupError, PermissionError):
            pass
        rc = proc.wait(timeout=2.0) if proc.poll() is None else rc
    return rc


def connect(sock_path: str, timeout: float = 3.0) -> socket.socket:
    s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    s.settimeout(timeout)
    s.connect(sock_path)
    return s


def pack_frame(obj) -> bytes:
    payload = msgpack.packb(obj, use_bin_type=True)
    return struct.pack(">I", len(payload)) + payload


def recv_exact(s: socket.socket, n: int) -> bytes:
    buf = bytearray()
    while len(buf) < n:
        chunk = s.recv(n - len(buf))
        if not chunk:
            raise EOFError(f"eof after {len(buf)}/{n} bytes")
        buf.extend(chunk)
    return bytes(buf)


def recv_frame(s: socket.socket) -> dict:
    hdr = recv_exact(s, 4)
    (n,) = struct.unpack(">I", hdr)
    if n > 64 * 1024 * 1024:
        raise ValueError(f"response frame too large: {n}")
    body = recv_exact(s, n)
    return msgpack.unpackb(body, raw=False, strict_map_key=False)


def call_raw(s: socket.socket, raw: bytes, timeout: float | None = None) -> dict:
    if timeout is not None:
        s.settimeout(timeout)
    s.sendall(raw)
    return recv_frame(s)


def rpc(
    conn: socket.socket,
    token: str,
    method: str,
    params: dict | None = None,
    *,
    request_id: int = 1,
    timeout: float = 10.0,
) -> dict:
    req = {
        "method": method,
        "params": params or {},
        "session_token": token,
        "request_id": request_id,
    }
    return call_raw(conn, pack_frame(req), timeout=timeout)


def rpc_once(
    paths: dict,
    token: str,
    method: str,
    params: dict | None = None,
    *,
    timeout: float = 10.0,
) -> dict:
    s = connect(paths["sock"], timeout=timeout)
    try:
        return rpc(s, token, method, params, timeout=timeout)
    finally:
        s.close()


def proc_stats(proc) -> dict:
    out = {"alive": proc.poll() is None, "rc": proc.poll()}
    if proc.poll() is None:
        try:
            with open(f"/proc/{proc.pid}/status", "r") as f:
                txt = f.read()
            fields = {}
            for line in txt.splitlines():
                if ":" in line:
                    k, v = line.split(":", 1)
                    fields[k] = v.strip()
            out["VmSize"] = fields.get("VmSize")
            out["VmRSS"] = fields.get("VmRSS")
            out["Threads"] = fields.get("Threads")
            try:
                out["fds"] = len(os.listdir(f"/proc/{proc.pid}/fd"))
            except OSError as e:
                out["fds"] = f"err:{e}"
        except FileNotFoundError:
            pass
    return out


def tail_file(path: str, limit: int = 4000) -> str:
    try:
        with open(path, "r", errors="replace") as f:
            data = f.read()
        return data[-limit:]
    except OSError as e:
        return f"<unreadable: {e}>"


def short(d, max_len: int = 600) -> str:
    """Compact representation for receipts while preserving error fields."""
    s = repr(d)
    if len(s) > max_len:
        return s[:max_len] + f"...<+{len(s)-max_len} chars>"
    return s
