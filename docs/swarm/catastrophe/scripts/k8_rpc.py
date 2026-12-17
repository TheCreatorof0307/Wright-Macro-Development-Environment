#!/usr/bin/env python3
"""Pod K8 workspace/filesystem catastrophe helpers (strictly sandboxed).

Only creates temp sandboxes under /tmp/opencode/catsweep-k8-*.
Never reads/prints secrets, never writes outside the temp sandbox, never touches
the real runtime socket/config/data or the repository working tree.
"""
from __future__ import annotations

import json
import os
import shutil
import signal
import socket
import sqlite3
import struct
import subprocess
import time

import msgpack

REPO = os.path.expanduser("~/wright-sde")
KERNELD = "/mnt/kira1/build/wright-sde/cargo/release/wright-kerneld"
UI = "/mnt/kira1/build/wright-sde/cmake/wright-ui"
ROOT = "/tmp/opencode"


def make_sandbox(tag: str) -> dict:
    base = os.path.join(ROOT, f"catsweep-k8-{tag}-{os.getpid()}-{int(time.time() * 1000)}")
    os.makedirs(base, exist_ok=False)
    paths = {
        "base": base,
        "home": os.path.join(base, "home"),
        "run": os.path.join(base, "run"),
        "data": os.path.join(base, "data"),
        "ws": os.path.join(base, "ws"),
        "outside": os.path.join(base, "outside"),
        "tmp": os.path.join(base, "tmp"),
        "shots": os.path.join(base, "shots"),
    }
    for k in ("home", "run", "data", "ws", "outside", "tmp", "shots"):
        os.makedirs(paths[k], exist_ok=True)
    shutil.copyfile(
        os.path.join(REPO, "data", "default.premise.conf"),
        os.path.join(paths["data"], "default.premise.conf"),
    )
    paths["db"] = os.path.join(paths["data"], "capabilities.db")
    try:
        shutil.copyfile(os.path.join(REPO, "data", "capabilities.db"), paths["db"])
        conn = sqlite3.connect(paths["db"])
        conn.execute(
            "UPDATE meta SET value=? WHERE key='last_indexed_epoch'",
            (str(int(time.time())),),
        )
        conn.commit()
        conn.close()
    except Exception:
        # If copy fails, drop the copied db (rename to .bad) and let daemon index fresh.
        if os.path.exists(paths["db"]):
            os.rename(paths["db"], paths["db"] + ".bad")
    paths["sock"] = os.path.join(paths["run"], "wright-sde.sock")
    paths["token"] = paths["sock"] + ".token"
    paths["stdout"] = os.path.join(base, "kerneld.out")
    paths["stderr"] = os.path.join(base, "kerneld.err")
    paths["proc"] = None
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


def start_daemon(paths: dict, *, cwd: str | None = None, extra_env: dict | None = None,
                 ready_timeout: float = 20.0):
    args = [
        KERNELD,
        "--socket", paths["sock"],
        "--db", paths["db"],
        "--shm", f"k8-{os.getpid()}-{int(time.time() * 1000)}",
    ]
    out = open(paths["stdout"], "ab")
    err = open(paths["stderr"], "ab")
    proc = subprocess.Popen(
        args,
        cwd=cwd or paths["ws"],
        env=sandbox_env(paths, extra_env),
        stdin=subprocess.DEVNULL,
        stdout=out,
        stderr=err,
        start_new_session=True,
    )
    paths["proc"] = proc
    deadline = time.time() + ready_timeout
    while time.time() < deadline:
        if proc.poll() is not None:
            break
        if os.path.exists(paths["token"]) and os.path.exists(paths["sock"]):
            try:
                r = rpc(paths, "ping", timeout=2.0)
                if r.get("ok"):
                    return proc, True
            except Exception:
                pass
        time.sleep(0.05)
    return proc, False


def daemon_alive(paths: dict) -> bool:
    proc = paths.get("proc")
    return proc is not None and proc.poll() is None


def stop_daemon(paths: dict, grace: float = 2.0):
    proc = paths.get("proc")
    if proc is None:
        return None
    rc = proc.poll()
    if rc is None:
        try:
            os.killpg(proc.pid, signal.SIGTERM)
        except (ProcessLookupError, PermissionError):
            try:
                proc.terminate()
            except Exception:
                pass
        try:
            rc = proc.wait(timeout=grace)
        except subprocess.TimeoutExpired:
            try:
                os.killpg(proc.pid, signal.SIGKILL)
            except (ProcessLookupError, PermissionError):
                try:
                    proc.kill()
                except Exception:
                    pass
            try:
                rc = proc.wait(timeout=2.0)
            except subprocess.TimeoutExpired:
                rc = None
    else:
        try:
            os.killpg(proc.pid, signal.SIGKILL)
        except (ProcessLookupError, PermissionError):
            pass
    return rc


def _read_token(paths: dict) -> str:
    with open(paths["token"], "r", encoding="utf-8") as f:
        return f.read().strip()


def _recv_exact(s: socket.socket, n: int) -> bytes:
    buf = bytearray()
    while len(buf) < n:
        chunk = s.recv(n - len(buf))
        if not chunk:
            raise EOFError(f"eof after {len(buf)}/{n} bytes")
        buf.extend(chunk)
    return bytes(buf)


def rpc(paths: dict, method: str, params: dict | None = None, *, timeout: float = 10.0) -> dict:
    token = _read_token(paths)
    req = {
        "method": method,
        "params": params or {},
        "session_token": token,
        "request_id": 1,
    }
    payload = msgpack.packb(req, use_bin_type=True)
    frame = struct.pack(">I", len(payload)) + payload
    s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    s.settimeout(timeout)
    try:
        s.connect(paths["sock"])
        s.sendall(frame)
        hdr = _recv_exact(s, 4)
        (n,) = struct.unpack(">I", hdr)
        if n > 64 * 1024 * 1024:
            return {"_transport_error": f"response frame too large: {n}"}
        body = _recv_exact(s, n)
        return msgpack.unpackb(body, raw=False, strict_map_key=False)
    except Exception as e:  # timeout / EOF / refused
        return {"_transport_error": f"{type(e).__name__}: {e}"}
    finally:
        try:
            s.close()
        except Exception:
            pass


def jdump(obj, limit: int = 4000) -> str:
    try:
        s = json.dumps(obj, ensure_ascii=False, sort_keys=True, default=lambda b: b.hex() if isinstance(b, (bytes, bytearray)) else str(b))
    except Exception as e:
        s = f"<unserializable: {e}>"
    if limit and len(s) > limit:
        return s[:limit] + f"...<truncated {len(s)-limit} chars>"
    return s


def write_file(path: str, data, mode: int | None = None):
    if isinstance(data, str):
        data = data.encode("utf-8")
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "wb") as f:
        f.write(data)
    if mode is not None:
        os.chmod(path, mode)


def chmod_safe(path: str, mode: int):
    try:
        os.chmod(path, mode)
    except OSError:
        pass
