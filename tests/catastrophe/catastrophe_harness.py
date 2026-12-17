#!/usr/bin/env python3
"""Shared sandbox, daemon, RPC, and UI helpers for CDDRM catastrophe tests.

The harness is deliberately pytest-free and uses only the Python standard
library plus ``msgpack`` (for the kernel RPC framing).  Every test runs in its
own temporary directory with an allow-listed environment; it never touches the
operator's real runtime socket, configuration, data directory, or repository
``.wright`` state.

Secrets discipline: the bootstrap session token is read from ``<sock>.token``
only in memory for RPC calls and is never included in logs, details, or report
JSON.  Anchor-key tests inspect metadata only and never read key bytes.
"""
from __future__ import annotations

import hashlib
import json
import os
import re
import resource
import shutil
import signal
import socket
import sqlite3
import stat
import struct
import subprocess
import sys
import tempfile
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Iterable

try:  # pragma: no cover - exercised via run_catastrophe.py prerequisite check
    import msgpack  # type: ignore
except ImportError:  # pragma: no cover
    msgpack = None  # type: ignore

# ---------------------------------------------------------------------------
# Paths and binary discovery (no machine-specific paths are baked in)
# ---------------------------------------------------------------------------

REPO_ROOT = Path(__file__).resolve().parents[2]

_KERNELD_NAME = "wright-kerneld"
_UI_NAME = "wright-ui"


def _first_existing(candidates: Iterable[Path | str | None]) -> Path | None:
    for candidate in candidates:
        if not candidate:
            continue
        p = Path(candidate)
        if p.is_file() and os.access(p, os.X_OK):
            return p
    return None


def discover_kerneld_bin() -> Path | None:
    """Locate wright-kerneld via env override, PATH, or repo-local build dirs."""
    candidates: list[Path | str | None] = [
        os.environ.get("WRIGHT_KERNELD_BIN"),
        os.environ.get("WRIGHT_KERNELD"),
        shutil.which(_KERNELD_NAME),
    ]
    for base in (
        REPO_ROOT / "target",
        REPO_ROOT / "build",
        REPO_ROOT / "build" / "cargo",
        REPO_ROOT / "build" / "release",
    ):
        candidates += [
            base / "release" / _KERNELD_NAME,
            base / "debug" / _KERNELD_NAME,
            base / _KERNELD_NAME,
        ]
    cargo_target = os.environ.get("CARGO_TARGET_DIR")
    if cargo_target:
        candidates += [
            Path(cargo_target) / "release" / _KERNELD_NAME,
            Path(cargo_target) / "debug" / _KERNELD_NAME,
        ]
    return _first_existing(candidates)


def discover_ui_bin() -> Path | None:
    """Locate wright-ui via env override, PATH, or repo-local build dirs."""
    candidates: list[Path | str | None] = [
        os.environ.get("WRIGHT_UI_BIN"),
        shutil.which(_UI_NAME),
    ]
    for base in (
        REPO_ROOT / "build",
        REPO_ROOT / "build" / "cmake",
        REPO_ROOT / "build" / "bin",
        REPO_ROOT / "target" / "release",
        REPO_ROOT / "target" / "debug",
    ):
        candidates += [base / _UI_NAME, base / "release" / _UI_NAME]
    return _first_existing(candidates)


# ---------------------------------------------------------------------------
# Redaction / small utilities
# ---------------------------------------------------------------------------


def redact_text(value: str, secrets: Iterable[str] = ()) -> str:
    out = str(value)
    for secret in secrets:
        if secret and len(secret) >= 8 and secret in out:
            out = out.replace(secret, "<redacted>")
    return out


def redact_obj(obj: Any) -> Any:
    """Redact credential-looking fields from RPC responses before reporting."""
    if isinstance(obj, dict):
        out: dict[str, Any] = {}
        for k, v in obj.items():
            key = str(k).lower()
            if any(tok in key for tok in ("token", "secret", "passphrase", "mac_key")) and not isinstance(v, (bool, int, float)):
                out[str(k)] = "<redacted>"
            else:
                out[str(k)] = redact_obj(v)
        return out
    if isinstance(obj, list):
        return [redact_obj(v) for v in obj]
    if isinstance(obj, tuple):
        return [redact_obj(v) for v in obj]
    if isinstance(obj, bytes):
        return f"<{len(obj)} bytes>"
    return obj


def clip(text: Any, limit: int = 500) -> str:
    s = str(text)
    if len(s) > limit:
        return s[:limit] + f"...<+{len(s) - limit} chars>"
    return s


def safe_tail(path: Path, limit: int = 1200) -> str:
    try:
        data = path.read_text(encoding="utf-8", errors="replace")
    except OSError as exc:
        return f"<unreadable: {type(exc).__name__}>"
    return data[-limit:]


def file_meta_no_content(path: Path) -> dict[str, Any]:
    """Metadata fingerprint without reading file contents (used for anchor.key)."""
    try:
        st = os.lstat(path)
    except FileNotFoundError:
        return {"exists": False}
    except OSError as exc:
        return {"exists": False, "error": f"{type(exc).__name__}: {exc}"}
    mode = st.st_mode
    kind = (
        "symlink" if stat.S_ISLNK(mode)
        else "dir" if stat.S_ISDIR(mode)
        else "file" if stat.S_ISREG(mode)
        else "fifo" if stat.S_ISFIFO(mode)
        else "other"
    )
    return {
        "exists": True,
        "type": kind,
        "size": st.st_size,
        "mode": oct(mode & 0o7777),
        "mtime_ns": st.st_mtime_ns,
        "ino": st.st_ino,
        "uid": st.st_uid,
        "nlink": st.st_nlink,
    }


def file_fingerprint(path: Path) -> dict[str, Any]:
    """Fingerprint for synthetic test fixtures (never used for anchor.key)."""
    try:
        st = os.lstat(path)
    except FileNotFoundError:
        return {"exists": False}
    info = file_meta_no_content(path)
    if stat.S_ISREG(st.st_mode) and not stat.S_ISLNK(st.st_mode):
        info["sha256"] = hashlib.sha256(path.read_bytes()).hexdigest()
    return info


# ---------------------------------------------------------------------------
# Result structures
# ---------------------------------------------------------------------------


@dataclass
class InvariantResult:
    name: str
    passed: bool
    detail: str = ""


@dataclass
class CaseOutcome:
    case_id: str
    title: str
    tier: str
    invariants: list[InvariantResult] = field(default_factory=list)
    duration_s: float = 0.0
    setup_error: str | None = None

    @property
    def passed(self) -> bool:
        return self.setup_error is None and bool(self.invariants) and all(i.passed for i in self.invariants)

    def add(self, name: str, passed: bool, detail: str = "") -> None:
        self.invariants.append(InvariantResult(name, bool(passed), detail))

    def to_dict(self) -> dict[str, Any]:
        return {
            "case_id": self.case_id,
            "title": self.title,
            "tier": self.tier,
            "passed": self.passed,
            "duration_s": round(self.duration_s, 3),
            "setup_error": self.setup_error,
            "invariants": [
                {"name": i.name, "passed": i.passed, "detail": i.detail}
                for i in self.invariants
            ],
        }


# ---------------------------------------------------------------------------
# Sandbox
# ---------------------------------------------------------------------------


class Sandbox:
    """Private temp workspace with isolated HOME/XDG/data/runtime paths."""

    def __init__(self, tag: str):
        safe_tag = re.sub(r"[^A-Za-z0-9_.-]+", "-", tag)[:40]
        self._tempdir = tempfile.TemporaryDirectory(prefix=f"wright-cat-{safe_tag}-")
        self.root = Path(self._tempdir.name)
        os.chmod(self.root, 0o700)
        self.home = self.root / "home"
        self.xdg_config = self.root / "xdg-config"
        self.xdg_data = self.root / "xdg-data"
        self.xdg_cache = self.root / "xdg-cache"
        self.xdg_runtime = self.root / "run"
        self.tmp = self.root / "tmp"
        self.data_dir = self.root / "data"
        self.work = self.root / "work"
        self.work_ws = self.root / "workspace"
        self.empty_bin = self.root / "empty-bin"
        for d in (
            self.home,
            self.xdg_config,
            self.xdg_data,
            self.xdg_cache,
            self.xdg_runtime,
            self.tmp,
            self.data_dir,
            self.work,
            self.work_ws,
            self.empty_bin,
        ):
            d.mkdir(parents=True, exist_ok=True, mode=0o700)
            os.chmod(d, 0o700)
        self.sock = self.xdg_runtime / "wright-sde.sock"
        self.token_path = Path(str(self.sock) + ".token")
        self.audit_path = Path(str(self.sock) + ".audit.jsonl")
        self.db = self.data_dir / "capabilities.db"
        self.premise = self.data_dir / "default.premise.conf"
        self._prepare_repo_fixtures()

    def _prepare_repo_fixtures(self) -> None:
        repo_data = REPO_ROOT / "data"
        db_src = repo_data / "capabilities.db"
        premise_src = repo_data / "default.premise.conf"
        if premise_src.is_file():
            shutil.copyfile(premise_src, self.premise)
            os.chmod(self.premise, 0o600)
        if db_src.is_file():
            shutil.copyfile(db_src, self.db)
            os.chmod(self.db, 0o600)
            # Refresh the temporary copy's index timestamp so the daemon does
            # not spend startup time re-indexing the host PATH.
            try:
                conn = sqlite3.connect(str(self.db))
                try:
                    conn.execute(
                        "UPDATE meta SET value=? WHERE key='last_indexed_epoch'",
                        (str(int(time.time())),),
                    )
                    conn.commit()
                finally:
                    conn.close()
            except sqlite3.Error:
                pass

    def env(self, *, for_kerneld: bool = True, extra: dict[str, str] | None = None) -> dict[str, str]:
        env: dict[str, str] = {
            "HOME": str(self.home),
            "XDG_CONFIG_HOME": str(self.xdg_config),
            "XDG_DATA_HOME": str(self.xdg_data),
            "XDG_CACHE_HOME": str(self.xdg_cache),
            "XDG_RUNTIME_DIR": str(self.xdg_runtime),
            "TMPDIR": str(self.tmp),
            "LANG": "C.UTF-8",
            "LC_ALL": "C.UTF-8",
            "PATH": str(self.empty_bin) if for_kerneld else "/usr/bin:/bin",
        }
        if for_kerneld:
            env.update({
                "WRIGHT_SDE_DATA_DIR": str(self.data_dir),
                "WRIGHT_SDE_DB_PATH": str(self.db),
                "WRIGHT_SDE_PREMISE_PATH": str(self.premise),
                "SHELL": "/bin/sh",
            })
        else:
            env.update({
                "QT_QPA_PLATFORM": "offscreen",
                "QT_LOGGING_RULES": "*.debug=false",
            })
        if extra:
            env.update(extra)
        return env

    def new_workspace(self, name: str = "ws") -> Path:
        ws = self.root / name
        ws.mkdir(parents=True, exist_ok=True, mode=0o700)
        os.chmod(ws, 0o700)
        return ws

    def cleanup(self) -> None:
        # Python tempfile cleanup of this sandbox only; never touches any
        # operator directory and never invokes shell deletion.
        try:
            self._tempdir.cleanup()
        except OSError:
            pass


# ---------------------------------------------------------------------------
# Temp kerneld process manager
# ---------------------------------------------------------------------------


class Daemon:
    """Manage one isolated wright-kerneld process and only its own process group."""

    def __init__(self, sandbox: Sandbox, label: str = "daemon"):
        self.sb = sandbox
        self.label = label
        self.proc: subprocess.Popen[bytes] | None = None
        self._out_fh = None
        self._err_fh = None
        self.stdout_path = sandbox.root / f"{label}.stdout.log"
        self.stderr_path = sandbox.root / f"{label}.stderr.log"
        self.start_state: str | None = None

    def start(
        self,
        *,
        ready_timeout: float = 8.0,
        fsize: int | None = None,
        as_limit_kb: int | None = None,
        extra_env: dict[str, str] | None = None,
        extra_args: list[str] | None = None,
        reset_sigxfsz_to_default: bool = False,
    ) -> str:
        kerneld = discover_kerneld_bin()
        if kerneld is None:
            raise RuntimeError(
                "wright-kerneld not found; set WRIGHT_KERNELD_BIN or place binary on PATH"
            )
        cmd = [
            str(kerneld),
            "--socket", str(self.sb.sock),
            "--db", str(self.sb.db),
            "--shm", f"wright-cat-{os.getpid()}-{os.urandom(4).hex()}",
        ]
        if extra_args:
            cmd.extend(extra_args)

        def preexec() -> None:
            os.umask(0o077)
            resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
            if fsize is not None:
                resource.setrlimit(resource.RLIMIT_FSIZE, (fsize, fsize))
            if as_limit_kb is not None:
                lim = as_limit_kb * 1024
                resource.setrlimit(resource.RLIMIT_AS, (lim, lim))
            if reset_sigxfsz_to_default:
                # Ensure we test the daemon's own startup SIGXFSZ handling,
                # not an ignored disposition inherited from the test runner.
                signal.signal(signal.SIGXFSZ, signal.SIG_DFL)

        self._out_fh = open(self.stdout_path, "ab")
        self._err_fh = open(self.stderr_path, "ab")
        self.proc = subprocess.Popen(
            cmd,
            cwd=str(self.sb.work),
            env=self.sb.env(for_kerneld=True, extra=extra_env),
            stdin=subprocess.DEVNULL,
            stdout=self._out_fh,
            stderr=self._err_fh,
            preexec_fn=preexec,
            start_new_session=True,
        )
        deadline = time.monotonic() + ready_timeout
        state = "timeout"
        while time.monotonic() < deadline:
            rc = self.proc.poll()
            if rc is not None:
                state = "exited"
                break
            if self.sb.sock.exists() and self.sb.token_path.exists():
                time.sleep(0.05)
                if self.proc.poll() is None:
                    state = "ready"
                    break
                state = "exited"
                break
            time.sleep(0.02)
        self.start_state = state
        return state

    def alive(self) -> bool:
        return self.proc is not None and self.proc.poll() is None

    def returncode(self) -> int | None:
        return None if self.proc is None else self.proc.poll()

    def pid(self) -> int | None:
        return None if self.proc is None else self.proc.pid

    def stderr_tail(self, limit: int = 1200) -> str:
        return safe_tail(self.stderr_path, limit)

    def stdout_tail(self, limit: int = 1200) -> str:
        return safe_tail(self.stdout_path, limit)

    def stop(self, grace: float = 3.0) -> int | None:
        proc = self.proc
        rc: int | None = None
        if proc is not None:
            if proc.poll() is None:
                try:
                    os.killpg(proc.pid, signal.SIGTERM)
                except (ProcessLookupError, PermissionError):
                    try:
                        proc.terminate()
                    except ProcessLookupError:
                        pass
                try:
                    proc.wait(timeout=grace)
                except subprocess.TimeoutExpired:
                    try:
                        os.killpg(proc.pid, signal.SIGKILL)
                    except (ProcessLookupError, PermissionError):
                        try:
                            proc.kill()
                        except ProcessLookupError:
                            pass
                    try:
                        proc.wait(timeout=2.0)
                    except subprocess.TimeoutExpired:
                        pass
            rc = proc.poll()
            if rc is None and proc.poll() is None:
                # Last-resort reap of our own process group; never touch others.
                try:
                    os.killpg(proc.pid, signal.SIGKILL)
                except (ProcessLookupError, PermissionError):
                    pass
                try:
                    rc = proc.wait(timeout=2.0)
                except subprocess.TimeoutExpired:
                    rc = None
        for fh in (self._out_fh, self._err_fh):
            try:
                if fh is not None:
                    fh.close()
            except OSError:
                pass
        self._out_fh = None
        self._err_fh = None
        return rc

    def wait_exit(self, timeout: float) -> int | None:
        if self.proc is None:
            return None
        try:
            return self.proc.wait(timeout=timeout)
        except subprocess.TimeoutExpired:
            return None


# ---------------------------------------------------------------------------
# Msgpack RPC client (4-byte big-endian length + msgpack map)
# ---------------------------------------------------------------------------


class RpcTransportError(RuntimeError):
    pass


def _recv_exact(sock: socket.socket, n: int) -> bytes:
    buf = bytearray()
    while len(buf) < n:
        chunk = sock.recv(n - len(buf))
        if not chunk:
            raise EOFError(f"eof after {len(buf)}/{n} bytes")
        buf.extend(chunk)
    return bytes(buf)


def recv_frame(sock: socket.socket, max_bytes: int = 16 * 1024 * 1024) -> Any:
    hdr = _recv_exact(sock, 4)
    (length,) = struct.unpack(">I", hdr)
    if length > max_bytes:
        raise ValueError(f"response frame exceeds bound: {length} > {max_bytes}")
    body = _recv_exact(sock, length)
    if msgpack is None:
        raise RuntimeError("python msgpack module is required for RPC tests")
    return msgpack.unpackb(body, raw=False, strict_map_key=False)


def pack_frame(obj: Any) -> bytes:
    if msgpack is None:
        raise RuntimeError("python msgpack module is required for RPC tests")
    payload = msgpack.packb(obj, use_bin_type=True)
    return struct.pack(">I", len(payload)) + payload


class RpcClient:
    """Minimal msgpack RPC client. Never logs or returns the bootstrap token."""

    def __init__(self, sandbox: Sandbox):
        self.sb = sandbox
        self._token: str | None = None
        self._request_id = 0

    def _load_token(self) -> str:
        if self._token is None:
            try:
                self._token = self.sb.token_path.read_text(encoding="utf-8").strip()
            except OSError as exc:
                raise RpcTransportError(f"token read failed: {type(exc).__name__}") from exc
            if not self._token:
                raise RpcTransportError("bootstrap token file is empty")
        return self._token

    def call(self, method: str, params: dict[str, Any] | None = None, *, timeout: float = 5.0) -> dict[str, Any]:
        if msgpack is None:
            raise RpcTransportError("python msgpack module is required for RPC tests")
        token = self._load_token()
        self._request_id += 1
        req = {
            "method": method,
            "params": params if params is not None else {},
            "session_token": token,
            "request_id": self._request_id,
        }
        frame = pack_frame(req)
        try:
            with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as sock:
                sock.settimeout(timeout)
                sock.connect(str(self.sb.sock))
                sock.sendall(frame)
                resp = recv_frame(sock)
        except Exception as exc:  # noqa: BLE001 - transport failures become assertions
            raise RpcTransportError(f"{type(exc).__name__}: {exc}") from exc
        if not isinstance(resp, dict):
            return {"_unexpected_response_type": type(resp).__name__}
        return resp

    def try_call(
        self,
        method: str,
        params: dict[str, Any] | None = None,
        *,
        timeout: float = 5.0,
    ) -> tuple[dict[str, Any] | None, str | None]:
        try:
            return self.call(method, params, timeout=timeout), None
        except Exception as exc:  # noqa: BLE001
            return None, f"{type(exc).__name__}: {exc}"


def summarize_response(resp: Any, limit: int = 260) -> str:
    if not isinstance(resp, dict):
        return f"resp={clip(resp, limit)}"
    safe = redact_obj(resp)
    picked = {k: safe.get(k) for k in ("ok", "code", "status", "error", "kill_switch_active", "status_text") if k in safe}
    if not picked:
        picked = {"keys": sorted(safe.keys())[:8]}
    return clip(json.dumps(picked, sort_keys=True, ensure_ascii=False), limit)


# ---------------------------------------------------------------------------
# UI offscreen capture helper
# ---------------------------------------------------------------------------


def run_ui_capture(
    sandbox: Sandbox,
    out_png: Path,
    *,
    timeout: float = 12.0,
    as_limit_kb: int = 1_500_000,
) -> dict[str, Any]:
    ui_bin = discover_ui_bin()
    if ui_bin is None:
        raise RuntimeError("wright-ui not found; set WRIGHT_UI_BIN or place binary on PATH")
    cmd = [str(ui_bin), "--socket", str(sandbox.sock), "--capture-layout", str(out_png)]

    def preexec() -> None:
        os.umask(0o077)
        resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
        if as_limit_kb:
            lim = as_limit_kb * 1024
            resource.setrlimit(resource.RLIMIT_AS, (lim, lim))

    t0 = time.monotonic()
    proc = subprocess.Popen(
        cmd,
        cwd=str(sandbox.home),
        env=sandbox.env(for_kerneld=False),
        stdin=subprocess.DEVNULL,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        preexec_fn=preexec,
        start_new_session=True,
    )
    timed_out = False
    out_b = b""
    err_b = b""
    try:
        out_b, err_b = proc.communicate(timeout=timeout)
    except subprocess.TimeoutExpired:
        timed_out = True
        try:
            os.killpg(proc.pid, signal.SIGTERM)
        except (ProcessLookupError, PermissionError):
            pass
        try:
            proc.wait(timeout=1.5)
        except subprocess.TimeoutExpired:
            try:
                os.killpg(proc.pid, signal.SIGKILL)
            except (ProcessLookupError, PermissionError):
                pass
            try:
                proc.wait(timeout=2.0)
            except subprocess.TimeoutExpired:
                pass
        try:
            out_b, err_b = proc.communicate(timeout=2.0)
        except Exception:  # noqa: BLE001
            pass
    elapsed = time.monotonic() - t0
    out = out_b.decode("utf-8", errors="replace") if isinstance(out_b, bytes) else (out_b or "")
    err = err_b.decode("utf-8", errors="replace") if isinstance(err_b, bytes) else (err_b or "")
    png_exists = out_png.is_file()
    png_size = out_png.stat().st_size if png_exists else 0
    return {
        "rc": proc.returncode,
        "timed_out": timed_out,
        "elapsed_s": round(elapsed, 2),
        "stdout": out,
        "stderr": err,
        "png_exists": png_exists,
        "png_size": png_size,
    }


def write_ui_config_sandbox(sandbox: Sandbox) -> tuple[Path, Path]:
    """Create temp config directory layout and return (settings_path, layout_path)."""
    settings_dir = sandbox.home / ".config" / "wright-sde"
    settings_dir.mkdir(parents=True, exist_ok=True, mode=0o700)
    settings_path = settings_dir / "settings.json"
    layout_dir = sandbox.xdg_config / "wright-sde" / "layouts"
    layout_dir.mkdir(parents=True, exist_ok=True, mode=0o700)
    layout_path = layout_dir / "last_session.json"
    return settings_path, layout_path
