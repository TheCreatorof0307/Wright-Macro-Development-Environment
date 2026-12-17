#!/usr/bin/env python3
"""Pod K6 concurrency/race sandbox helpers.

Only creates temp sandboxes under /tmp/opencode/catsweep-k6-*.
Never touches the real runtime socket/config/data or repo .wright.
Never prints session tokens.
"""
from __future__ import annotations

import msgpack
import os
import shutil
import signal
import socket
import sqlite3
import struct
import subprocess
import time

REPO = "/home/kira0/wright-sde"
KERNELD = "/mnt/kira1/build/wright-sde/cargo/release/wright-kerneld"
UI = "/mnt/kira1/build/wright-sde/cmake/wright-ui"
ROOT = "/tmp/opencode"


def _frame(obj) -> bytes:
    payload = msgpack.packb(obj, use_bin_type=True)
    return struct.pack(">I", len(payload)) + payload


def _recv_exact(sock: socket.socket, n: int) -> bytes:
    buf = bytearray()
    while len(buf) < n:
        chunk = sock.recv(n - len(buf))
        if not chunk:
            raise EOFError(f"EOF after {len(buf)}/{n} bytes")
        buf.extend(chunk)
    return bytes(buf)


class RpcClient:
    def __init__(self, sock_path: str, timeout: float = 5.0, token: str | None = None):
        self.sock_path = sock_path
        self.s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        self.s.settimeout(timeout)
        self.s.connect(sock_path)
        if token is None:
            with open(sock_path + ".token", "rb") as f:
                token = f.read().strip().decode()
        self.token = token
        self._next_id = 1

    def close(self):
        try:
            self.s.close()
        except OSError:
            pass

    def next_id(self) -> int:
        rid = self._next_id
        self._next_id += 1
        return rid

    def send(self, method: str, params: dict | None = None, rid: int | None = None):
        if rid is None:
            rid = self.next_id()
        obj = {"method": method, "session_token": self.token, "request_id": rid}
        if params:
            obj.update(params)
        self.s.sendall(_frame(obj))
        return rid

    def send_raw_obj(self, obj: dict):
        self.s.sendall(_frame(obj))

    def recv(self, timeout: float | None = None):
        old = self.s.gettimeout()
        if timeout is not None:
            self.s.settimeout(timeout)
        try:
            hdr = _recv_exact(self.s, 4)
            (ln,) = struct.unpack(">I", hdr)
            if ln > 16 * 1024 * 1024:
                raise ValueError(f"oversized frame {ln}")
            body = _recv_exact(self.s, ln)
            return msgpack.unpackb(body, raw=False, strict_map_key=False)
        finally:
            self.s.settimeout(old)

    def call(self, method: str, params: dict | None = None, timeout: float | None = None):
        rid = self.send(method, params)
        end = time.time() + (timeout if timeout is not None else self.s.gettimeout() or 5.0)
        while True:
            rem = end - time.time()
            if rem <= 0:
                raise TimeoutError(f"timeout waiting for {method} rid={rid}")
            obj = self.recv(timeout=rem)
            if isinstance(obj, dict) and obj.get("request_id") == rid:
                return obj
            raise RuntimeError(f"foreign/mismatched response for rid={rid}: keys={sorted(obj.keys()) if isinstance(obj, dict) else type(obj)}")


class KernelSandbox:
    """Isolated wright-kerneld with temp socket/db/HOME/XDG/workspace."""

    def __init__(self, tag: str):
        stamp = f"{int(time.time()*1000)}-{os.getpid()}-{os.urandom(2).hex()}"
        self.base = os.path.join(ROOT, f"catsweep-k6-{tag}-{stamp}")
        self.home = os.path.join(self.base, "home")
        self.run = os.path.join(self.base, "run")
        self.data = os.path.join(self.base, "data")
        self.ws = os.path.join(self.base, "ws")
        self.tmp = os.path.join(self.base, "tmp")
        for p in (self.base, self.home, self.run, self.data, self.ws, self.tmp):
            os.makedirs(p, exist_ok=True)
        shutil.copyfile(
            os.path.join(REPO, "data", "default.premise.conf"),
            os.path.join(self.data, "default.premise.conf"),
        )
        self.db = os.path.join(self.data, "capabilities.db")
        # Copy the repo capability index so startup does not spend seconds indexing PATH.
        shutil.copyfile(os.path.join(REPO, "data", "capabilities.db"), self.db)
        con = sqlite3.connect(self.db)
        try:
            con.execute("UPDATE meta SET value=? WHERE key='last_indexed_epoch'", (str(int(time.time())),))
            con.commit()
        finally:
            con.close()
        self.sock = os.path.join(self.run, "wright-sde.sock")
        self.token_path = self.sock + ".token"
        self.out_path = os.path.join(self.base, "kerneld.out")
        self.err_path = os.path.join(self.base, "kerneld.err")
        self.proc: subprocess.Popen | None = None
        self.pid: int | None = None

    def env(self, extra: dict | None = None) -> dict:
        env = {
            "PATH": "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin",
            "HOME": self.home,
            "XDG_RUNTIME_DIR": self.run,
            "XDG_CONFIG_HOME": os.path.join(self.home, ".config"),
            "XDG_CACHE_HOME": os.path.join(self.home, ".cache"),
            "XDG_DATA_HOME": os.path.join(self.home, ".local", "share"),
            "TMPDIR": self.tmp,
            "WRIGHT_SDE_DATA_DIR": self.data,
            "WRIGHT_SDE_DB_PATH": self.db,
            "WRIGHT_SDE_PREMISE_PATH": os.path.join(self.data, "default.premise.conf"),
            "SHELL": "/usr/bin/bash",
            "LANG": "C.UTF-8",
            "TERM": "xterm-256color",
        }
        if extra:
            env.update(extra)
        return env

    def start(self, wait_s: float = 12.0) -> "KernelSandbox":
        out = open(self.out_path, "ab")
        err = open(self.err_path, "ab")
        self.proc = subprocess.Popen(
            [KERNELD, "--socket", self.sock, "--db", self.db, "--shm", f"catsweep-k6-{os.getpid()}"],
            cwd=self.base,
            env=self.env(),
            stdout=out,
            stderr=err,
            stdin=subprocess.DEVNULL,
            start_new_session=True,
        )
        self.pid = self.proc.pid
        out.close()
        err.close()
        end = time.time() + wait_s
        last_err = ""
        while time.time() < end:
            if os.path.exists(self.sock) and os.path.exists(self.token_path):
                try:
                    c = RpcClient(self.sock, timeout=2.0)
                    r = c.call("ping", timeout=2.0)
                    c.close()
                    if r.get("ok") and r.get("status") == "ok":
                        return self
                except Exception as e:  # noqa: BLE001
                    last_err = repr(e)
            time.sleep(0.03)
        raise TimeoutError(f"kerneld did not become ready ({last_err}); err={self.read_err()[-800:]}")

    def stop(self, hard: bool = False, wait: float = 3.0):
        p = self.proc
        if p is None:
            return
        if p.poll() is None:
            try:
                if hard:
                    os.killpg(p.pid, signal.SIGKILL)
                else:
                    p.terminate()
            except ProcessLookupError:
                pass
            try:
                p.wait(timeout=wait)
            except subprocess.TimeoutExpired:
                try:
                    os.killpg(p.pid, signal.SIGKILL)
                except ProcessLookupError:
                    pass
                try:
                    p.wait(timeout=wait)
                except subprocess.TimeoutExpired:
                    pass
        self.proc = None

    def read_err(self) -> str:
        try:
            with open(self.err_path, "r", errors="replace") as f:
                return f.read()
        except OSError:
            return ""

    def read_out(self) -> str:
        try:
            with open(self.out_path, "r", errors="replace") as f:
                return f.read()
        except OSError:
            return ""

    def make_workspace_files(self):
        os.makedirs(os.path.join(self.ws, "src"), exist_ok=True)
        os.makedirs(os.path.join(self.ws, "pkg"), exist_ok=True)
        for i in range(40):
            d = "src" if i % 2 == 0 else "pkg"
            with open(os.path.join(self.ws, d, f"mod{i:02d}.py"), "w") as f:
                f.write(f"def fn_{i}(x):\n    return x + {i}\n\nclass C{i}:\n    pass\n")
        with open(os.path.join(self.ws, "README.md"), "w") as f:
            f.write("# K6 sandbox workspace\n")


def wait_for_socket(sock_path: str, timeout: float = 10.0):
    end = time.time() + timeout
    while time.time() < end:
        if os.path.exists(sock_path) and os.path.exists(sock_path + ".token"):
            try:
                c = RpcClient(sock_path, timeout=1.0)
                r = c.call("ping", timeout=1.5)
                c.close()
                if r.get("ok"):
                    return True
            except Exception:  # noqa: BLE001
                pass
        time.sleep(0.02)
    return False
