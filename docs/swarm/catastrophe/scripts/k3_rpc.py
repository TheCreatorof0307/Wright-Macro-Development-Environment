#!/usr/bin/env python3
"""Pod K3 sandboxed kerneld RPC harness (temp dirs only; never prints tokens)."""
import os, shutil, socket, struct, subprocess, sys, time, pathlib, msgpack

KERNELD = "/mnt/kira1/build/wright-sde/cargo/release/wright-kerneld"
BASE = pathlib.Path("/tmp/opencode")


def frame(obj):
    payload = msgpack.packb(obj, use_bin_type=True)
    return struct.pack(">I", len(payload)) + payload


def recv_exact(sock, n):
    buf = b""
    while len(buf) < n:
        chunk = sock.recv(n - len(buf))
        if not chunk:
            raise EOFError("short read")
        buf += chunk
    return buf


def read_frame(sock):
    hdr = recv_exact(sock, 4)
    (ln,) = struct.unpack(">I", hdr)
    if ln > 16 * 1024 * 1024:
        raise ValueError(f"oversized frame {ln}")
    data = recv_exact(sock, ln)
    return msgpack.unpackb(data, raw=False, strict_map_key=False)


class Kernel:
    def __init__(self, tag, workspace=None, key_mode="temp", existing_root=None):
        BASE.mkdir(parents=True, exist_ok=True)
        if existing_root is None:
            self.root = pathlib.Path(f"/tmp/opencode/catsweep-k3-{tag}-{os.getpid()}-{int(time.time()*1000)%100000}")
            self.root.mkdir(mode=0o700)
        else:
            self.root = pathlib.Path(existing_root)
            self.root.mkdir(mode=0o700, parents=True, exist_ok=True)
        self.ws = pathlib.Path(workspace) if workspace else (self.root / "ws")
        self.ws.mkdir(parents=True, exist_ok=True)
        self.sock_dir = self.root / "run"
        self.sock_dir.mkdir(mode=0o700, exist_ok=True)
        self.sock = self.sock_dir / "k.sock"
        self.token_file = pathlib.Path(str(self.sock) + ".token")
        self.audit_log = pathlib.Path(str(self.sock) + ".audit.jsonl")
        self.db = self.root / "capabilities.db"
        self.log = self.root / "daemon.log"
        self.env = os.environ.copy()
        for k in ["WRIGHT_SDE_DB_PATH", "WRIGHT_SDE_DATA_DIR", "WRIGHT_SDE_PREMISE_PATH", "WRIGHT_ENABLE_AGENTS"]:
            self.env.pop(k, None)
        self.env["XDG_RUNTIME_DIR"] = str(self.sock_dir)
        if key_mode == "temp":
            self.env["HOME"] = str(self.root / "home")
            self.env["XDG_DATA_HOME"] = str(self.root / "xdg-data")
            (self.root / "home").mkdir(mode=0o700, exist_ok=True)
            (self.root / "xdg-data").mkdir(mode=0o700, exist_ok=True)
        elif key_mode == "real":
            self.env["HOME"] = "/home/kira0"
            self.env["XDG_DATA_HOME"] = "/home/kira0/.local/share"
        else:
            raise ValueError(key_mode)
        self.proc = None
        self.token = None

    def start(self):
        self.log_f = open(self.log, "ab")
        self.proc = subprocess.Popen(
            [KERNELD, "--socket", str(self.sock), "--db", str(self.db)],
            cwd=str(self.ws), env=self.env, stdout=self.log_f, stderr=subprocess.STDOUT,
        )
        deadline = time.time() + 8
        while time.time() < deadline:
            if self.proc.poll() is not None:
                raise RuntimeError(f"kerneld exited {self.proc.returncode}: {self.log.read_text(errors='replace')[-2000:]}")
            if self.sock.exists() and self.token_file.exists():
                self.token = self.token_file.read_text().strip()
                return self
            time.sleep(0.02)
        raise RuntimeError("kerneld startup timeout")

    def call(self, method, params=None, token="__DEFAULT__", timeout=10.0):
        if token == "__DEFAULT__":
            token = self.token
        req = {"method": method, "params": params or {}}
        if token is not None:
            req["session_token"] = token
        s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        s.settimeout(timeout)
        s.connect(str(self.sock))
        try:
            s.sendall(frame(req))
            return read_frame(s)
        finally:
            s.close()

    def stop(self):
        if self.proc and self.proc.poll() is None:
            self.proc.terminate()
            try:
                self.proc.wait(timeout=3)
            except subprocess.TimeoutExpired:
                self.proc.kill()
                self.proc.wait(timeout=3)
        try:
            self.log_f.close()
        except Exception:
            pass

    def restart(self):
        self.stop()
        return self.start()


def brief(resp, maxlen=500):
    s = repr(resp)
    return s if len(s) <= maxlen else s[:maxlen] + "...<truncated>"


if __name__ == "__main__":
    k = Kernel("smoke").start()
    try:
        print("PING", brief(k.call("ping")))
        print("NO_TOKEN", brief(k.call("ping", token=None)))
        r = k.call("rde_list_sessions")
        print("SESSIONS", brief(r))
    finally:
        k.stop()
