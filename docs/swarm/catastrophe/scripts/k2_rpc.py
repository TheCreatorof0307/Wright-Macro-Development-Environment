#!/usr/bin/env python3
"""Pod K2 state-corruption RPC probe helper.

Runs only isolated temp kerneld instances (temp socket/db/HOME/XDG under
/tmp/opencode/catsweep-k2-*). Never prints or logs session tokens.
"""
from __future__ import annotations

import os
import shutil
import signal
import socket
import struct
import subprocess
import time
from pathlib import Path

import msgpack

KERNELD = "/mnt/kira1/build/wright-sde/cargo/release/wright-kerneld"
REPO_DATA = Path("/home/kira0/wright-sde/data")
REAL_HOME = "/home/kira0"
REAL_XDG = "/home/kira0/.local/share"


def recv_exact(sock: socket.socket, n: int) -> bytes:
    buf = bytearray()
    while len(buf) < n:
        chunk = sock.recv(n - len(buf))
        if not chunk:
            raise ConnectionError(f"eof after {len(buf)}/{n} bytes")
        buf.extend(chunk)
    return bytes(buf)


class TempKernel:
    """Isolated kerneld under a private temp root."""

    def __init__(self, tag: str, *, real_anchor: bool = False, db_source: str | None = None):
        stamp = f"{int(time.time() * 1000)}-{os.getpid()}"
        self.root = Path(f"/tmp/opencode/catsweep-k2-{tag}-{stamp}")
        self.root.mkdir(parents=True, mode=0o700)
        self.sock = self.root / "wright-sde.sock"
        self.db = self.root / "capabilities.db"
        self.home = self.root / "home"
        self.xdg = self.root / "xdg"
        self.data_dir = self.root / "data"
        self.home.mkdir(mode=0o700)
        self.xdg.mkdir(mode=0o700)
        self.data_dir.mkdir(mode=0o700)
        self.premise = self.data_dir / "default.premise.conf"
        if (REPO_DATA / "default.premise.conf").exists():
            shutil.copyfile(REPO_DATA / "default.premise.conf", self.premise)
            os.chmod(self.premise, 0o600)
        if db_source:
            shutil.copyfile(db_source, self.db)
            os.chmod(self.db, 0o600)
        self.proc: subprocess.Popen | None = None
        self.stdout_path = self.root / "kerneld.stdout.log"
        self.stderr_path = self.root / "kerneld.stderr.log"
        self._stdout = None
        self._stderr = None
        env = os.environ.copy()
        if real_anchor:
            # Only reads the real machine anchor key so copied/created journals can be MACed.
            env["HOME"] = REAL_HOME
            env["XDG_DATA_HOME"] = REAL_XDG
        else:
            env["HOME"] = str(self.home)
            env["XDG_DATA_HOME"] = str(self.xdg)
        env["XDG_RUNTIME_DIR"] = str(self.root / "run")
        (self.root / "run").mkdir(mode=0o700)
        env["WRIGHT_SDE_DATA_DIR"] = str(self.data_dir)
        env["WRIGHT_SDE_DB_PATH"] = str(self.db)
        env["WRIGHT_SDE_PREMISE_PATH"] = str(self.premise)
        self.env = env
        self.real_anchor = real_anchor
        empty_bin = self.root / "empty-bin"
        empty_bin.mkdir(mode=0o700, exist_ok=True)
        self.empty_bin = empty_bin
        self.env["PATH"] = str(empty_bin)

    @property
    def audit_log(self) -> Path:
        return Path(str(self.sock) + ".audit.jsonl")

    @property
    def token_path(self) -> Path:
        return Path(str(self.sock) + ".token")

    def start(self, *, fsize_limit: int | None = None, extra_args: list[str] | None = None,
              wait: float = 10.0) -> None:
        cmd = [KERNELD, "--socket", str(self.sock), "--db", str(self.db)]
        if extra_args:
            cmd.extend(extra_args)
        self._stdout = open(self.stdout_path, "ab")
        self._stderr = open(self.stderr_path, "ab")
        preexec = None
        if fsize_limit is not None:
            import resource

            def preexec():
                resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
                resource.setrlimit(resource.RLIMIT_FSIZE, (fsize_limit, fsize_limit))
        self.proc = subprocess.Popen(
            cmd,
            env=self.env,
            cwd=str(self.root),
            stdout=self._stdout,
            stderr=self._stderr,
            stdin=subprocess.DEVNULL,
            preexec_fn=preexec,
            start_new_session=True,
        )
        deadline = time.time() + wait
        while time.time() < deadline:
            if self.proc.poll() is not None:
                break
            if self.sock.exists() and self.token_path.exists():
                # Give accept loop a moment.
                time.sleep(0.03)
                return
            time.sleep(0.02)
        if self.proc.poll() is None:
            raise TimeoutError(f"kerneld not ready in {wait}s at {self.sock}")

    def alive(self) -> bool:
        return self.proc is not None and self.proc.poll() is None

    def stop(self) -> int | None:
        if self.proc is None:
            return None
        if self.proc.poll() is None:
            self.proc.send_signal(signal.SIGTERM)
            try:
                self.proc.wait(timeout=4)
            except subprocess.TimeoutExpired:
                self.proc.kill()
                self.proc.wait(timeout=2)
        rc = self.proc.returncode
        if self._stdout:
            self._stdout.close()
            self._stdout = None
        if self._stderr:
            self._stderr.close()
            self._stderr = None
        return rc

    def kill9(self) -> None:
        if self.proc and self.proc.poll() is None:
            self.proc.kill()
            self.proc.wait(timeout=2)
        if self._stdout:
            self._stdout.close()
            self._stdout = None
        if self._stderr:
            self._stderr.close()
            self._stderr = None

    def stderr_text(self) -> str:
        try:
            return self.stderr_path.read_text(errors="replace")
        except FileNotFoundError:
            return ""

    def stdout_text(self) -> str:
        try:
            return self.stdout_path.read_text(errors="replace")
        except FileNotFoundError:
            return ""

    def call(self, method: str, timeout: float = 8.0, **params) -> dict:
        token = self.token_path.read_text().strip()
        req = {"method": method, "session_token": token}
        if params:
            req["params"] = params
        payload = msgpack.packb(req, use_bin_type=True)
        with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as s:
            s.settimeout(timeout)
            s.connect(str(self.sock))
            s.sendall(struct.pack(">I", len(payload)) + payload)
            hdr = recv_exact(s, 4)
            (n,) = struct.unpack(">I", hdr)
            if n > 64 * 1024 * 1024:
                raise ValueError(f"oversized response frame {n}")
            body = recv_exact(s, n)
        return msgpack.unpackb(body, raw=False, strict_map_key=False)


def make_workspace(root: Path, name: str) -> Path:
    ws = root / name
    ws.mkdir(parents=True, mode=0o700, exist_ok=True)
    return ws


def copy_repo_wright(ws: Path) -> None:
    src = Path("/home/kira0/wright-sde/.wright")
    dst = ws / ".wright"
    shutil.copytree(src, dst, symlinks=True, ignore=shutil.ignore_patterns("cas", "ecc"))
    os.chmod(dst, 0o700)
