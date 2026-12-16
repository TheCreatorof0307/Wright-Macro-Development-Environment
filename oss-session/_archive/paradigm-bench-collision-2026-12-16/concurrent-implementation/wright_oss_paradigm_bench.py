#!/usr/bin/env python3
"""Wright OSS v5.0 - live hardware-verified paradigm attestation harness.

Attests the four pillars of the Wright Operational Super System paradigm:

1. Sovereign Micro-IPC & Workspace Footprint -- release ``wright-kerneld`` and
   ``wright-ui`` ELF presence, byte size and SHA-256, plus an optional bounded
   ``wright-kerneld`` UDS ping (``--socket``) that reuses the MessagePack
   framing from :mod:`wright_oss_bench`.
2. Native Cognitive Loop (Konektika SEI) -- bounded repeated HTTP probes of
   ``127.0.0.1:8767/api/health``, ``127.0.0.1:8767/api/nlg/health`` (KRE-first
   routing check), ``127.0.0.1:8766/health`` and ``127.0.0.1:9111/health``,
   summarized with Kahan-compensated means and exact p50/p95/p99.
3. Active Immune & Tool Mesh -- read-only TENSA SHM status snapshot, read-only
   Countersign SQLite ledger counts and a bounded BOUND gateway health probe.
4. Cgroup v2 Lane-B Containment -- bounded ``systemd-run --user --scope``
   launches (``CPUQuota=50%``, ``MemoryHigh=128M``) with Kahan launch-overhead
   statistics.

Safety boundary: ``--airgap`` (the default) opens zero sockets and only reads
local files. ``--live`` opts into the loopback probes above. ``--with-cgroup``
and ``--with-qemu`` are additional opt-ins that require ``--live``. Non-loopback
hosts, the NIM proxy port 8030 and the TENSA decoy honeypot ports
2222/3307/5433/6380 are refused before any socket exists. All SQLite access
uses ``mode=ro`` plus ``PRAGMA query_only=ON``. The only file ever written is
one ephemeral initrd under ``/tmp`` for the optional QEMU boot check; the
Wright firmware ELF itself is read strictly read-only and the QEMU check never
touches any other file under ``/home/kira0/wright-oss/``.

``attestation_sha256`` is a deterministic receipt over the policy constants,
per-pillar verdicts and structural facts (artifact SHA-256s, routing verdicts,
availability verdicts) -- volatile timestamps and latency samples are excluded.

Exit codes: 0 success, 2 usage error.
"""

import argparse
import hashlib
import json
import math
import os
import sqlite3
import subprocess
import sys
import time
import urllib.request
from dataclasses import dataclass, field
from pathlib import Path

TOOL_NAME = "wright_oss_paradigm_bench"
TOOL_VERSION = "5.0.0"

LOOPBACK_HOST = "127.0.0.1"
FORBIDDEN_NIM_PORT = 8030
HONEYPOT_PORT_ORDER = (2222, 3307, 5433, 6380)
HONEYPOT_PORTS = frozenset(HONEYPOT_PORT_ORDER)

DEFAULT_TIMEOUT_S = 2.0
MAX_TIMEOUT_S = 5.0
DEFAULT_SAMPLES = 5
MAX_SAMPLES = 50
MAX_BODY_BYTES = 1024 * 1024
MAX_JSON_BYTES = 8 * 1024 * 1024

NLG_HEALTH_PATH = "/api/nlg/health"

STATUS_PASS = "pass"
STATUS_WARN = "warn"
STATUS_SKIP = "skip"
STATUS_FAIL = "fail"

HEALTHY_STRINGS = frozenset({"Ok", "OK", "ok", "Healthy", "healthy"})

S_IFMT = 0o170000
S_IFSOCK = 0o140000

CGROUP_PROPS = ("CPUQuota=50%", "MemoryHigh=128M")
CGROUP_LAUNCHES = 3

QEMU_BINARY_NAME = "qemu-system-x86_64"
QEMU_TIMEOUT_S = 10.0
QEMU_BOOT_MARKER = "WRIGHT_PARADIGM_BOOT_OK"
QEMU_APPEND = "console=ttyS0 quiet"

WRIGHT_KERNEL_ELF = Path("/home/kira0/wright-oss/build/wright-oss.elf")
DEFAULT_TENSA_STATUS = Path("/dev/shm/tensa-status.json")
DEFAULT_COUNTERSIGN_DB = Path.home() / ".qwen" / "countersign.db"


@dataclass(frozen=True)
class Endpoint:
    """One loopback HTTP probe target (host, port, path)."""

    name: str
    host: str
    port: int
    path: str


@dataclass(frozen=True)
class ArtifactSpec:
    """One release artifact to attest (name plus absolute path)."""

    name: str
    path: Path


KONEKTIKA_ENDPOINTS = (
    Endpoint("konektika-go-gateway", LOOPBACK_HOST, 8767, "/api/health"),
    Endpoint("konektika-nlg-gateway", LOOPBACK_HOST, 8767, NLG_HEALTH_PATH),
    Endpoint("konektika-governance-proxy", LOOPBACK_HOST, 8766, "/health"),
    Endpoint("konektika-kre", LOOPBACK_HOST, 9111, "/health"),
)

BOUND_ENDPOINT = Endpoint(
    "bound-http-gateway", LOOPBACK_HOST, 8792, "/api/bound/health"
)

ARTIFACTS = (
    ArtifactSpec(
        "wright-kerneld", Path("/mnt/kira1/build/cargo/release/wright-kerneld")
    ),
    ArtifactSpec("wright-ui", Path("/mnt/kira1/build/wright-sde/cmake/wright-ui")),
)

POLICY = {
    "scope": "read-only probe",
    "writes": "none",
    "nim_proxy_port": FORBIDDEN_NIM_PORT,
    "honeypot_ports": list(HONEYPOT_PORT_ORDER),
    "refused": "non-loopback hosts, NIM proxy, TENSA decoy honeypots",
    "sqlite": "mode=ro + PRAGMA query_only=ON",
    "konektika_db": "not accessed",
    "saas_dex": "not accessed",
    "deletion": "no recursive deletion, no privilege escalation",
}


# ---------------------------------------------------------------------------
# Kahan compensated statistics and exact percentiles
# ---------------------------------------------------------------------------


def kahan_sum(values) -> float:
    """Compensated summation (Kahan-Babuska-Neumaier) on f64.

    The Neumaier branch keeps the running compensation exact even when a
    later addend is larger than the accumulator, so ``[1e16, 1.0, -1e16]``
    sums to exactly ``1.0`` instead of drifting to ``0.0``.
    """
    total = 0.0
    compensation = 0.0
    for value in values:
        y = float(value)
        t = total + y
        if abs(total) >= abs(y):
            compensation += (total - t) + y
        else:
            compensation += (y - t) + total
        total = t
    return total + compensation


def naive_sum(values) -> float:
    """Plain left-to-right f64 summation used only as a precision reference."""
    total = 0.0
    for value in values:
        total += float(value)
    return total


def kahan_mean(values) -> float:
    """Arithmetic mean whose numerator uses compensated summation."""
    materialized = [float(value) for value in values]
    if not materialized:
        raise ValueError("mean of empty sequence")
    return kahan_sum(materialized) / len(materialized)


def exact_percentile(values, percentile: float) -> float:
    """Exact percentile with linear interpolation (no histogram approximation)."""
    if not 0.0 <= percentile <= 100.0:
        raise ValueError(f"percentile must be within [0, 100], got {percentile}")
    ordered = sorted(float(value) for value in values)
    if not ordered:
        raise ValueError("percentile of empty sequence")
    if len(ordered) == 1:
        return ordered[0]
    rank = (len(ordered) - 1) * (percentile / 100.0)
    lower = int(rank)
    upper = min(lower + 1, len(ordered) - 1)
    fraction = rank - lower
    return ordered[lower] + (ordered[upper] - ordered[lower]) * fraction


@dataclass(frozen=True)
class LatencySummary:
    """Kahan-compensated latency summary in milliseconds."""

    samples: int
    min_ms: float
    max_ms: float
    mean_ms: float
    p50_ms: float
    p95_ms: float
    p99_ms: float

    def to_dict(self) -> dict:
        return {
            "samples": self.samples,
            "min_ms": round(self.min_ms, 3),
            "max_ms": round(self.max_ms, 3),
            "mean_ms": round(self.mean_ms, 3),
            "p50_ms": round(self.p50_ms, 3),
            "p95_ms": round(self.p95_ms, 3),
            "p99_ms": round(self.p99_ms, 3),
        }


def summarize_ms(samples_ms) -> LatencySummary:
    """Summarize millisecond samples with Kahan mean and exact percentiles."""
    values = [float(sample) for sample in samples_ms]
    if not values:
        raise ValueError("cannot summarize zero samples")
    for value in values:
        if not math.isfinite(value):
            raise ValueError("latency samples must be finite")
    return LatencySummary(
        samples=len(values),
        min_ms=min(values),
        max_ms=max(values),
        mean_ms=kahan_mean(values),
        p50_ms=exact_percentile(values, 50.0),
        p95_ms=exact_percentile(values, 95.0),
        p99_ms=exact_percentile(values, 99.0),
    )


def kahan_precision_check() -> dict:
    """The cancellation vector that exposes naive float drift."""
    values = [1e16, 1.0, -1e16]
    exact = 1.0
    compensated = kahan_sum(values)
    naive = naive_sum(values)
    return {
        "values": values,
        "compensated_sum": compensated,
        "naive_sum": naive,
        "exact": exact,
        "cancellation_ok": compensated == exact,
        "naive_drift": naive != exact,
    }


# ---------------------------------------------------------------------------
# Target policy: loopback only, never NIM, never a honeypot
# ---------------------------------------------------------------------------


class UnsafeTargetError(ValueError):
    """A probe target is non-loopback or points at a NIM/honeypot port."""


def _is_loopback_ipv4(host: str) -> bool:
    octets = host.split(".")
    if len(octets) != 4:
        return False
    if not all(octet.isdigit() and 0 <= int(octet) <= 255 for octet in octets):
        return False
    return int(octets[0]) == 127


def validate_endpoint(host: str, port: int) -> tuple:
    """Normalize a loopback endpoint or raise ``UnsafeTargetError``.

    Refuses the TENSA decoy honeypot ports, the NIM proxy port and every
    non-loopback host before any socket could be created.
    """
    if isinstance(port, bool) or not isinstance(port, int):
        raise UnsafeTargetError(f"invalid port: {port!r}")
    if not 0 < port < 65536:
        raise UnsafeTargetError(f"invalid port: {port!r}")
    if port in HONEYPOT_PORTS:
        raise UnsafeTargetError(
            f"refusing honeypot port {port} (TENSA decoy layer)"
        )
    if port == FORBIDDEN_NIM_PORT:
        raise UnsafeTargetError(f"refusing NIM proxy port {port}")
    if not isinstance(host, str) or not host:
        raise UnsafeTargetError(f"invalid host: {host!r}")
    candidate = host.strip().strip("[]").lower()
    if candidate == "localhost":
        return LOOPBACK_HOST, port
    if candidate == "::1":
        return "::1", port
    if not _is_loopback_ipv4(candidate):
        raise UnsafeTargetError(f"non-loopback host refused: {host!r}")
    return candidate, port


def endpoint_url(host: str, port: int, path: str) -> str:
    """Validated ``http://host:port/path`` URL; never dials anything."""
    host, port = validate_endpoint(host, port)
    if not path.startswith("/"):
        raise UnsafeTargetError(f"path must start with '/': {path!r}")
    if any(character.isspace() for character in path):
        raise UnsafeTargetError(f"path must not contain whitespace: {path!r}")
    display = f"[{host}]" if ":" in host else host
    return f"http://{display}:{port}{path}"


# ---------------------------------------------------------------------------
# HTTP probing (urllib.request only, bounded)
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class HttpResult:
    """One bounded HTTP exchange outcome."""

    host: str
    port: int
    path: str
    status: int | None
    latency_ms: float
    body: bytes = field(repr=False, default=b"")
    error: str | None = None

    @property
    def ok(self) -> bool:
        return self.error is None and self.status is not None


def http_probe(
    host: str, port: int, path: str, timeout_s: float = DEFAULT_TIMEOUT_S
) -> HttpResult:
    """One bounded HTTP GET against a validated loopback endpoint.

    Proxies are explicitly disabled so a loopback probe can never be routed
    through an environment-configured proxy to another host.
    """
    if not 0 < timeout_s <= MAX_TIMEOUT_S:
        raise ValueError(f"timeout out of range: {timeout_s}")
    url = endpoint_url(host, port, path)
    request = urllib.request.Request(
        url,
        headers={
            "User-Agent": f"{TOOL_NAME}/{TOOL_VERSION}",
            "Accept": "application/json",
        },
        method="GET",
    )
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    started = time.perf_counter()
    try:
        with opener.open(request, timeout=timeout_s) as response:
            body = response.read(MAX_BODY_BYTES)
            status = int(response.status)
    except OSError as exc:
        latency_ms = (time.perf_counter() - started) * 1000.0
        code = getattr(exc, "code", None)
        if isinstance(code, int):
            reader = getattr(exc, "read", None)
            body = reader(MAX_BODY_BYTES) if callable(reader) else b""
            return HttpResult(
                host=host,
                port=port,
                path=path,
                status=code,
                latency_ms=latency_ms,
                body=body,
            )
        return HttpResult(
            host=host,
            port=port,
            path=path,
            status=None,
            latency_ms=latency_ms,
            error=f"{exc.__class__.__name__}: {exc}",
        )
    latency_ms = (time.perf_counter() - started) * 1000.0
    return HttpResult(
        host=host,
        port=port,
        path=path,
        status=status,
        latency_ms=latency_ms,
        body=body,
    )


def parse_json_body(body) -> object:
    """Best-effort JSON decode; returns ``None`` for invalid payloads."""
    try:
        return json.loads(bytes(body).decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError):
        return None


# ---------------------------------------------------------------------------
# KRE-first routing
# ---------------------------------------------------------------------------


def select_kre_first_backend(priority, healthy) -> str | None:
    """KRE-first selection: a healthy KRE wins, else gateway priority order."""
    healthy_set = set(healthy)
    if "kre" in healthy_set:
        return "kre"
    for name in priority:
        if name in healthy_set:
            return name
    return None


def parse_nlg_routing(payload) -> dict | None:
    """Parse ``/api/nlg/health`` into a KRE-first routing decision."""
    if not isinstance(payload, dict):
        return None
    backends = payload.get("backends")
    if not isinstance(backends, list):
        return None
    healthy = []
    for item in backends:
        if isinstance(item, dict) and item.get("healthy") is True:
            name = item.get("name")
            if isinstance(name, str) and name:
                healthy.append(name)
    raw_priority = payload.get("priority")
    priority = (
        [name for name in raw_priority if isinstance(name, str)]
        if isinstance(raw_priority, list)
        else []
    )
    selected = select_kre_first_backend(priority, healthy)
    return {
        "healthy": sorted(healthy),
        "priority": priority,
        "selected": selected,
        "kre_healthy": "kre" in healthy,
        "kre_first_ok": selected == "kre",
    }


# ---------------------------------------------------------------------------
# Release artifacts (Pillar 1)
# ---------------------------------------------------------------------------


def sha256_file(path: Path) -> str:
    """Streaming SHA-256 over a file (1 MiB chunks, read-only)."""
    digest = hashlib.sha256()
    with Path(path).open("rb") as handle:
        while True:
            chunk = handle.read(1024 * 1024)
            if not chunk:
                break
            digest.update(chunk)
    return digest.hexdigest()


def _elf_magic(path: Path) -> bool:
    with Path(path).open("rb") as handle:
        return handle.read(4) == b"\x7fELF"


def inspect_artifact(spec: ArtifactSpec) -> dict:
    """Attest one release artifact: presence, ELF magic, size, SHA-256."""
    path = Path(spec.path)
    result = {
        "name": spec.name,
        "path": str(path),
        "present": False,
        "regular": False,
        "elf": False,
        "size_bytes": 0,
        "sha256": None,
        "error": None,
    }
    if not path.exists():
        result["error"] = "missing"
        return result
    try:
        if not path.is_file():
            result["error"] = "not a regular file"
            return result
        result["regular"] = True
        result["size_bytes"] = path.stat().st_size
        result["elf"] = _elf_magic(path)
        result["sha256"] = sha256_file(path)
        result["present"] = True
    except OSError as exc:
        result["error"] = f"unreadable: {exc.strerror or exc}"
    return result


# ---------------------------------------------------------------------------
# TENSA SHM snapshot and Countersign ledger (Pillar 3, read-only)
# ---------------------------------------------------------------------------


def _as_int(value) -> int | None:
    if isinstance(value, bool):
        return None
    if isinstance(value, int):
        return value
    if isinstance(value, float) and math.isfinite(value):
        return int(value)
    return None


def load_tensa_status(path: Path) -> dict:
    """Parse the TENSA SHM snapshot; never raises for missing/corrupt data."""
    path = Path(path)
    result = {
        "path": str(path),
        "available": False,
        "error": None,
        "overall_health": None,
        "seq_no": None,
        "daemon_uptime_s": None,
        "monitors": 0,
        "monitor_statuses": {},
    }
    try:
        with path.open("rb") as handle:
            raw = handle.read(MAX_JSON_BYTES)
    except OSError as exc:
        result["error"] = f"unreadable: {exc.strerror or exc}"
        return result
    try:
        payload = json.loads(raw)
    except (json.JSONDecodeError, UnicodeDecodeError) as exc:
        result["error"] = f"invalid JSON: {exc}"
        return result
    if not isinstance(payload, dict):
        result["error"] = "top-level JSON is not an object"
        return result
    monitors = payload.get("monitors")
    monitors = monitors if isinstance(monitors, dict) else {}
    statuses: dict = {}
    for monitor in monitors.values():
        if not isinstance(monitor, dict):
            continue
        status = monitor.get("status")
        key = status if isinstance(status, str) and status else "Unknown"
        statuses[key] = statuses.get(key, 0) + 1
    overall = payload.get("overall_health")
    uptime = payload.get("daemon_uptime_secs")
    result.update(
        available=True,
        overall_health=overall if isinstance(overall, str) else "Unknown",
        seq_no=_as_int(payload.get("seq_no")),
        daemon_uptime_s=(
            round(float(uptime), 3)
            if isinstance(uptime, (int, float)) and not isinstance(uptime, bool)
            else None
        ),
        monitors=len(monitors),
        monitor_statuses=dict(sorted(statuses.items())),
    )
    return result


def inspect_countersign(db_path: Path) -> dict:
    """Count the Countersign ledger via ``mode=ro`` + ``PRAGMA query_only=ON``."""
    path = Path(db_path)
    result = {
        "path": str(path),
        "available": False,
        "error": None,
        "total_entries": 0,
        "claims": 0,
        "verdicts": 0,
        "countersigned": 0,
        "rejected": 0,
    }
    if not path.exists():
        result["error"] = "missing"
        return result
    try:
        connection = sqlite3.connect(
            path.resolve().as_uri() + "?mode=ro", uri=True
        )
    except sqlite3.Error as exc:
        result["error"] = f"unreadable: {exc}"
        return result
    try:
        connection.execute("PRAGMA query_only=ON")
        columns = {
            row[1] for row in connection.execute("PRAGMA table_info(entries)")
        }
        required = {"id", "kind", "verdict", "entry_hash"}
        missing = sorted(required - columns)
        if missing:
            result["error"] = (
                f"unsupported schema, missing columns: {', '.join(missing)}"
            )
            return result
        total = 0
        for (count,) in connection.execute("SELECT COUNT(*) FROM entries"):
            total += _as_int(count) or 0
        kind_counts: dict = {}
        for kind, count in connection.execute(
            "SELECT kind, COUNT(*) FROM entries GROUP BY kind"
        ):
            key = kind if isinstance(kind, str) and kind else "unknown"
            kind_counts[key] = kind_counts.get(key, 0) + (_as_int(count) or 0)
        verdict_counts: dict = {}
        for verdict, count in connection.execute(
            "SELECT verdict, COUNT(*) FROM entries GROUP BY verdict"
        ):
            key = verdict if isinstance(verdict, str) and verdict else "none"
            verdict_counts[key] = verdict_counts.get(key, 0) + (
                _as_int(count) or 0
            )
    except sqlite3.Error as exc:
        result["error"] = f"query failed: {exc}"
        return result
    finally:
        connection.close()
    result.update(
        available=True,
        total_entries=total,
        claims=kind_counts.get("claim", 0),
        verdicts=kind_counts.get("verdict", 0),
        countersigned=verdict_counts.get("countersign", 0),
        rejected=verdict_counts.get("reject", 0),
    )
    return result


# ---------------------------------------------------------------------------
# Optional wright-kerneld UDS ping (Pillar 1, reuses wright_oss_bench codec)
# ---------------------------------------------------------------------------


def probe_socket_ping(
    sock_path, samples: int = DEFAULT_SAMPLES, timeout_s: float = 5.0
) -> dict:
    """Bounded read-only ``ping`` RPCs; skips gracefully when anything is absent.

    The session token is read in memory only and never appears in the result.
    """
    if samples < 1:
        raise ValueError("samples must be >= 1")
    path = Path(sock_path)
    result = {
        "status": STATUS_SKIP,
        "reason": None,
        "socket": str(path),
        "samples_requested": samples,
        "responses_ok": 0,
        "responses_failed": 0,
        "errors": [],
        "latency_ms": None,
    }
    if not path.exists():
        result["reason"] = "socket missing"
        return result
    try:
        mode = os.stat(path).st_mode
    except OSError as exc:
        result["reason"] = f"socket unreadable: {exc.strerror or exc}"
        return result
    if (mode & S_IFMT) != S_IFSOCK:
        result["reason"] = "path is not a unix domain socket"
        return result
    token_path = Path(f"{path}.token")
    if not token_path.is_file():
        result["reason"] = "session token file missing"
        return result
    try:
        import wright_oss_bench as wob
    except ImportError:
        result["reason"] = "wright_oss_bench MessagePack framing unavailable"
        return result
    try:
        token = wob.read_session_token(path)
    except wob.TokenError as exc:
        result["status"] = STATUS_WARN
        result["reason"] = str(exc)
        return result
    samples_ns = []
    for _ in range(samples):
        try:
            latency_ns, ok = wob.call_uds_method(path, "ping", token, timeout_s)
        except (OSError, wob.WireError) as exc:
            result["errors"].append(exc.__class__.__name__)
            result["responses_failed"] += 1
            continue
        samples_ns.append(latency_ns)
        if ok:
            result["responses_ok"] += 1
        else:
            result["responses_failed"] += 1
    if samples_ns:
        summary = summarize_ms([ns / 1e6 for ns in samples_ns])
        result["latency_ms"] = summary.to_dict()
    if result["responses_ok"] == samples and not result["errors"]:
        result["status"] = STATUS_PASS
    else:
        result["status"] = STATUS_WARN
        result["reason"] = result["reason"] or "incomplete ping round-trips"
    return result


# ---------------------------------------------------------------------------
# Cgroup v2 Lane-B containment (Pillar 4)
# ---------------------------------------------------------------------------


def _which(name: str) -> str | None:
    for directory in os.environ.get("PATH", "").split(os.pathsep):
        if not directory:
            continue
        candidate = Path(directory) / name
        if candidate.is_file() and os.access(candidate, os.X_OK):
            return str(candidate)
    return None


def cgroup_v2_available() -> bool:
    """True when the unified cgroup v2 hierarchy exposes controllers."""
    try:
        text = Path("/sys/fs/cgroup/cgroup.controllers").read_text(
            encoding="ascii"
        )
    except (OSError, UnicodeDecodeError):
        return False
    return bool(text.split())


def probe_cgroup(
    launches: int = CGROUP_LAUNCHES,
    timeout_s: float = 5.0,
    systemd_run: str | None = None,
) -> dict:
    """Run bounded ``systemd-run --user --scope`` launches and time them."""
    if launches < 1:
        raise ValueError("launches must be >= 1")
    result = {
        "status": STATUS_SKIP,
        "reason": None,
        "cgroup_v2": cgroup_v2_available(),
        "launches_requested": launches,
        "launches_completed": 0,
        "samples_ms": [],
        "latency_ms": None,
        "errors": [],
    }
    if not result["cgroup_v2"]:
        result["reason"] = "cgroup v2 unified hierarchy not detected"
        return result
    binary = systemd_run if systemd_run is not None else _which("systemd-run")
    if binary is None:
        result["reason"] = "systemd-run not installed"
        return result
    command = [
        str(binary),
        "--user",
        "--scope",
        "-p",
        CGROUP_PROPS[0],
        "-p",
        CGROUP_PROPS[1],
        "/usr/bin/true",
    ]
    samples_ms = []
    for _ in range(launches):
        started = time.perf_counter()
        try:
            completed = subprocess.run(
                command,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
                timeout=timeout_s,
            )
        except (OSError, subprocess.TimeoutExpired) as exc:
            result["errors"].append(f"{exc.__class__.__name__}: {exc}")
            continue
        elapsed_ms = (time.perf_counter() - started) * 1000.0
        if completed.returncode != 0:
            stderr = (completed.stderr or "").strip().splitlines()
            detail = stderr[-1][:160] if stderr else "no stderr"
            result["errors"].append(f"exit {completed.returncode}: {detail}")
            continue
        samples_ms.append(elapsed_ms)
    result["samples_ms"] = [round(value, 3) for value in samples_ms]
    if samples_ms:
        result["latency_ms"] = summarize_ms(samples_ms).to_dict()
    result["launches_completed"] = len(samples_ms)
    if len(samples_ms) == launches:
        result["status"] = STATUS_PASS
    else:
        result["status"] = STATUS_WARN
        result["reason"] = result["reason"] or "not every launch completed"
    return result


# ---------------------------------------------------------------------------
# Optional QEMU boot check (read-only firmware, ephemeral /tmp initrd)
# ---------------------------------------------------------------------------


def _cpio_entry(name: str, mode: int, data: bytes, inode: int) -> bytes:
    name_bytes = name.encode("ascii") + b"\0"
    fields = (
        inode,
        mode,
        0,
        0,
        1,
        0,
        len(data),
        0,
        0,
        0,
        0,
        len(name_bytes),
        0,
    )
    header = ("070701" + "".join(f"{value:08x}" for value in fields)).encode(
        "ascii"
    )
    name_pad = b"\0" * ((-(len(header) + len(name_bytes))) % 4)
    data_pad = b"\0" * ((-len(data)) % 4)
    return header + name_bytes + name_pad + data + data_pad


def build_initrd() -> bytes:
    """Deterministic newc cpio initrd that prints a marker and powers off."""
    init = (
        b"#!/bin/sh\n"
        b"mount -t proc proc /proc 2>/dev/null\n"
        + f"echo {QEMU_BOOT_MARKER}\n".encode("ascii")
        + b"poweroff -f\n"
    )
    return b"".join(
        (
            _cpio_entry(".", 0o040755, b"", 1),
            _cpio_entry("init", 0o100755, init, 2),
            _cpio_entry("TRAILER!!!", 0, b"", 0),
        )
    )


def probe_qemu(
    kernel_path: Path = WRIGHT_KERNEL_ELF,
    timeout_s: float = QEMU_TIMEOUT_S,
    qemu_binary: str | None = None,
) -> dict:
    """Bounded QEMU boot of the Wright firmware; strictly read-only on it."""
    result = {
        "status": STATUS_SKIP,
        "reason": None,
        "kernel": str(kernel_path),
        "kernel_sha256": None,
        "timed_out": False,
        "returncode": None,
        "marker_seen": False,
        "halt_reason": None,
        "serial_tail": [],
    }
    binary = (
        qemu_binary if qemu_binary is not None else _which(QEMU_BINARY_NAME)
    )
    if binary is None:
        result["reason"] = f"{QEMU_BINARY_NAME} not installed"
        return result
    kernel = Path(kernel_path)
    if not kernel.is_file():
        result["reason"] = f"kernel ELF missing: {kernel}"
        return result
    try:
        if not _elf_magic(kernel):
            result["reason"] = "kernel is not an ELF image"
            return result
        result["kernel_sha256"] = sha256_file(kernel)
    except OSError as exc:
        result["reason"] = f"kernel unreadable: {exc.strerror or exc}"
        return result
    workdir = Path("/tmp") / f"wright-oss-paradigm-qemu-{os.getpid()}"
    initrd = workdir / "initrd.cpio"
    command = [
        str(binary),
        "-m",
        "128M",
        "-nographic",
        "-no-reboot",
        "-monitor",
        "none",
        "-kernel",
        str(kernel),
        "-initrd",
        str(initrd),
        "-append",
        QEMU_APPEND,
    ]
    output = ""
    returncode = None
    timed_out = False
    try:
        workdir.mkdir(parents=True, exist_ok=True)
        initrd.write_bytes(build_initrd())
        process = subprocess.Popen(
            command,
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            text=True,
        )
        try:
            output, _ = process.communicate(timeout=timeout_s)
        except subprocess.TimeoutExpired:
            timed_out = True
            process.kill()
            output, _ = process.communicate()
        returncode = process.returncode
    except OSError as exc:
        result["reason"] = f"qemu launch failed: {exc}"
        return result
    finally:
        try:
            initrd.unlink()
        except OSError:
            pass
        try:
            workdir.rmdir()
        except OSError:
            pass
    text = output or ""
    result["timed_out"] = timed_out
    result["returncode"] = returncode
    result["marker_seen"] = QEMU_BOOT_MARKER in text
    halt_reason = None
    for line in text.splitlines():
        if '"event":"halt"' in line:
            start = line.find('"reason":"')
            if start >= 0:
                end = line.find('"', start + 10)
                if end > start:
                    halt_reason = line[start + 10 : end]
            break
    result["halt_reason"] = halt_reason
    tail = [line.strip() for line in text.splitlines() if line.strip()]
    result["serial_tail"] = [line[:160] for line in tail[-3:]]
    if result["marker_seen"]:
        result["status"] = STATUS_PASS
    else:
        result["status"] = STATUS_WARN
        if halt_reason:
            result["reason"] = (
                f"firmware halted: {halt_reason} "
                "(initrd is not a signed bundle)"
            )
        elif timed_out:
            result["reason"] = "bounded boot timed out without the marker"
        else:
            result["reason"] = "boot finished without the marker"
    return result


# ---------------------------------------------------------------------------
# Pillars
# ---------------------------------------------------------------------------


def _one_line(text: str, limit: int = 72) -> str:
    flat = " ".join(str(text).replace("\r", " ").replace("\n", " ").split())
    return flat if len(flat) <= limit else flat[: limit - 3] + "..."


def run_pillar1(config: "BenchConfig") -> dict:
    """Pillar 1: release ELF artifacts plus optional UDS ping latency."""
    artifacts = [inspect_artifact(spec) for spec in config.artifacts]
    socket_ping = {
        "status": STATUS_SKIP,
        "reason": "no --socket (optional)",
        "socket": None,
        "samples_requested": 0,
        "responses_ok": 0,
        "responses_failed": 0,
        "errors": [],
        "latency_ms": None,
    }
    if config.socket_path is not None:
        socket_ping = probe_socket_ping(
            config.socket_path, config.samples, config.timeout_s
        )
    status = (
        STATUS_PASS
        if all(item["present"] and item["elf"] for item in artifacts)
        else STATUS_WARN
    )
    if socket_ping["status"] == STATUS_WARN:
        status = STATUS_WARN
    present = sum(1 for item in artifacts if item["present"] and item["elf"])
    return {
        "title": "Sovereign Micro-IPC & Workspace Footprint",
        "short_title": "1 Sovereign Micro-IPC",
        "status": status,
        "summary": _one_line(
            f"{present}/{len(artifacts)} ELF artifacts; "
            f"socket ping {socket_ping['status']}"
        ),
        "artifacts": artifacts,
        "artifacts_total_bytes": sum(
            item["size_bytes"] for item in artifacts
        ),
        "socket_ping": socket_ping,
        "attestation": {
            "artifacts": [
                {
                    "name": item["name"],
                    "present": item["present"],
                    "elf": item["elf"],
                    "sha256": item["sha256"],
                }
                for item in artifacts
            ],
            "socket_ping": socket_ping["status"],
        },
    }


def run_pillar2(config: "BenchConfig") -> dict:
    """Pillar 2: sampled Konektika SEI loopback probes with KRE-first check."""
    if not config.live:
        return {
            "title": "Native Cognitive Loop (Konektika SEI)",
            "short_title": "2 Native Cognitive Loop",
            "status": STATUS_SKIP,
            "summary": _one_line("air-gap mode (--live required)"),
            "reason": "air-gap mode (--live required)",
            "endpoints": {},
            "kre_first": None,
            "attestation": {"mode": "airgap"},
        }
    endpoints: dict = {}
    all_reachable = True
    routing = None
    for endpoint in KONEKTIKA_ENDPOINTS:
        validate_endpoint(endpoint.host, endpoint.port)
        samples_ms = []
        http_ok = 0
        errors = []
        last_status = None
        for _ in range(config.samples):
            exchange = http_probe(
                endpoint.host, endpoint.port, endpoint.path, config.timeout_s
            )
            if exchange.error is not None:
                errors.append(exchange.error)
                continue
            samples_ms.append(exchange.latency_ms)
            last_status = exchange.status
            if exchange.status == 200:
                http_ok += 1
                if endpoint.path == NLG_HEALTH_PATH:
                    parsed = parse_nlg_routing(parse_json_body(exchange.body))
                    if parsed is not None:
                        routing = parsed
        summary = summarize_ms(samples_ms) if samples_ms else None
        endpoints[endpoint.name] = {
            "name": endpoint.name,
            "url": endpoint_url(endpoint.host, endpoint.port, endpoint.path),
            "samples_requested": config.samples,
            "responded": len(samples_ms),
            "http_ok": http_ok,
            "http_status_last": last_status,
            "errors": errors,
            "latency_ms": summary.to_dict() if summary else None,
        }
        if not samples_ms or http_ok == 0:
            all_reachable = False
    kre_first_ok = None if routing is None else routing["kre_first_ok"]
    status = (
        STATUS_PASS
        if all_reachable and kre_first_ok is True
        else STATUS_WARN
    )
    worst_p95 = max(
        (
            entry["latency_ms"]["p95_ms"]
            for entry in endpoints.values()
            if entry["latency_ms"] is not None
        ),
        default=0.0,
    )
    return {
        "title": "Native Cognitive Loop (Konektika SEI)",
        "short_title": "2 Native Cognitive Loop",
        "status": status,
        "summary": _one_line(
            f"{len(endpoints)} endpoints; kre-first="
            f"{'yes' if kre_first_ok else 'no'}; worst p95={worst_p95:.3f}ms"
        ),
        "samples": config.samples,
        "endpoints": endpoints,
        "kre_first": routing,
        "attestation": {
            "targets": [
                endpoint_url(
                    endpoint.host, endpoint.port, endpoint.path
                )
                for endpoint in KONEKTIKA_ENDPOINTS
            ],
            "kre_first_ok": kre_first_ok,
        },
    }


def probe_bound_health(
    endpoint: Endpoint = BOUND_ENDPOINT, timeout_s: float = DEFAULT_TIMEOUT_S
) -> dict:
    """One bounded BOUND gateway health probe with backend tally."""
    validate_endpoint(endpoint.host, endpoint.port)
    result = {
        "status": STATUS_WARN,
        "reason": None,
        "url": endpoint_url(endpoint.host, endpoint.port, endpoint.path),
        "http_status": None,
        "latency_ms": None,
        "backends_total": 0,
        "healthy": 0,
        "degraded": 0,
        "down": 0,
        "other": 0,
    }
    exchange = http_probe(
        endpoint.host, endpoint.port, endpoint.path, timeout_s
    )
    result["latency_ms"] = round(exchange.latency_ms, 3)
    if exchange.error is not None:
        result["reason"] = exchange.error
        return result
    result["http_status"] = exchange.status
    if exchange.status != 200:
        result["reason"] = f"HTTP {exchange.status}"
        return result
    payload = parse_json_body(exchange.body)
    if not isinstance(payload, dict):
        result["reason"] = "invalid JSON health payload"
        return result
    for value in payload.values():
        state = value
        if isinstance(value, dict):
            state = value.get("status")
        if not isinstance(state, str):
            result["other"] += 1
        elif state == "healthy":
            result["healthy"] += 1
        elif state == "degraded":
            result["degraded"] += 1
        elif state == "down":
            result["down"] += 1
        else:
            result["other"] += 1
    result["backends_total"] = len(payload)
    if result["healthy"] > 0:
        result["status"] = STATUS_PASS
    else:
        result["reason"] = "no healthy BOUND backend"
    return result


def run_pillar3(config: "BenchConfig") -> dict:
    """Pillar 3: TENSA SHM snapshot, Countersign ledger, BOUND tool mesh."""
    tensa = load_tensa_status(config.tensa_status)
    countersign = inspect_countersign(config.countersign_db)
    if config.live:
        bound = probe_bound_health(BOUND_ENDPOINT, config.timeout_s)
    else:
        bound = {
            "status": STATUS_SKIP,
            "reason": "air-gap mode (--live required)",
        }
    problems = []
    if not tensa["available"]:
        problems.append(f"tensa unavailable ({tensa['error']})")
    elif tensa["overall_health"] not in HEALTHY_STRINGS:
        problems.append(f"tensa overall_health={tensa['overall_health']}")
    if not countersign["available"]:
        problems.append(f"countersign unavailable ({countersign['error']})")
    if bound["status"] == STATUS_WARN:
        problems.append(f"bound: {bound.get('reason') or 'unhealthy'}")
    status = STATUS_PASS if not problems else STATUS_WARN
    countersign_display = (
        f"{countersign['total_entries']} entries"
        if countersign["available"]
        else "unavailable"
    )
    return {
        "title": "Active Immune & Tool Mesh",
        "short_title": "3 Active Immune & Tool Mesh",
        "status": status,
        "summary": _one_line(
            f"tensa={tensa['overall_health'] or 'n/a'}; "
            f"countersign={countersign_display}; bound={bound['status']}"
        ),
        "problems": problems,
        "tensa": tensa,
        "countersign": countersign,
        "bound": bound,
        "attestation": {
            "tensa_available": tensa["available"],
            "countersign_available": countersign["available"],
            "bound": bound["status"],
        },
    }


def run_pillar4(config: "BenchConfig") -> dict:
    """Pillar 4: bounded cgroup v2 Lane-B launches when requested."""
    if not config.with_cgroup:
        return {
            "title": "Cgroup v2 Lane-B Containment",
            "short_title": "4 Cgroup v2 Lane-B",
            "status": STATUS_SKIP,
            "summary": _one_line("--with-cgroup not requested"),
            "reason": "--with-cgroup not requested",
            "cgroup_v2": cgroup_v2_available(),
            "launches_requested": 0,
            "launches_completed": 0,
            "samples_ms": [],
            "latency_ms": None,
            "errors": [],
            "attestation": {
                "cgroup_v2": cgroup_v2_available(),
                "requested": False,
            },
        }
    probe = probe_cgroup(CGROUP_LAUNCHES, config.timeout_s)
    summary = probe["latency_ms"]
    return {
        "title": "Cgroup v2 Lane-B Containment",
        "short_title": "4 Cgroup v2 Lane-B",
        "status": probe["status"],
        "summary": _one_line(
            probe["reason"]
            if probe["status"] == STATUS_SKIP
            else (
                f"{probe['launches_completed']}/{probe['launches_requested']}"
                f" launches; mean="
                f"{summary['mean_ms'] if summary else 0.0:.3f}ms"
                f" p95={summary['p95_ms'] if summary else 0.0:.3f}ms"
            )
        ),
        "reason": probe["reason"],
        "cgroup_v2": probe["cgroup_v2"],
        "launches_requested": probe["launches_requested"],
        "launches_completed": probe["launches_completed"],
        "samples_ms": probe["samples_ms"],
        "latency_ms": summary,
        "errors": probe["errors"],
        "attestation": {
            "cgroup_v2": probe["cgroup_v2"],
            "launches_requested": probe["launches_requested"],
            "launches_completed": probe["launches_completed"],
        },
    }


# ---------------------------------------------------------------------------
# Report, attestation and CLI
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class BenchConfig:
    """Immutable run configuration (defaults are the air-gap posture)."""

    live: bool = False
    samples: int = DEFAULT_SAMPLES
    socket_path: Path | None = None
    with_cgroup: bool = False
    with_qemu: bool = False
    artifacts: tuple = ARTIFACTS
    tensa_status: Path = DEFAULT_TENSA_STATUS
    countersign_db: Path = DEFAULT_COUNTERSIGN_DB
    timeout_s: float = DEFAULT_TIMEOUT_S


def _canonical_json(payload) -> bytes:
    return json.dumps(
        payload,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=True,
        allow_nan=False,
    ).encode("ascii")


def _attestation_receipt(report: dict) -> dict:
    receipt = {
        "tool": report["tool"],
        "version": report["version"],
        "mode": report["mode"],
        "samples": report["samples"],
        "policy": report["policy"],
        "kahan": {
            "cancellation_ok": report["kahan_precision"]["cancellation_ok"],
            "exact": report["kahan_precision"]["exact"],
        },
        "pillars": {
            key: {"status": pillar["status"], **pillar["attestation"]}
            for key, pillar in report["pillars"].items()
        },
    }
    if "qemu_boot" in report:
        receipt["qemu_boot"] = report["qemu_boot"]["attestation"]
    return receipt


def compute_attestation(report: dict) -> str:
    """Deterministic SHA-256 over verdicts and structural facts only."""
    return hashlib.sha256(
        _canonical_json(_attestation_receipt(report))
    ).hexdigest()


def build_report(config: BenchConfig) -> dict:
    """Run every requested pillar and assemble the attested report."""
    pillars = {
        "sovereign_micro_ipc": run_pillar1(config),
        "native_cognitive_loop": run_pillar2(config),
        "active_immune_tool_mesh": run_pillar3(config),
        "cgroup_lane_b": run_pillar4(config),
    }
    report = {
        "tool": TOOL_NAME,
        "version": TOOL_VERSION,
        "mode": "live" if config.live else "airgap",
        "samples": config.samples,
        "started_at": time.strftime(
            "%Y-%m-%dT%H:%M:%S%z", time.localtime()
        ),
        "policy": POLICY,
        "kahan_precision": kahan_precision_check(),
        "pillars": pillars,
    }
    if config.with_qemu:
        qemu = probe_qemu(timeout_s=QEMU_TIMEOUT_S)
        report["qemu_boot"] = {
            **qemu,
            "summary": _one_line(
                qemu["reason"]
                or (
                    f"marker={qemu['marker_seen']} rc={qemu['returncode']}"
                    f" timeout={qemu['timed_out']}"
                )
            ),
            "attestation": {
                "status": qemu["status"],
                "kernel_sha256": qemu["kernel_sha256"],
                "marker_seen": qemu["marker_seen"],
                "halt_reason": qemu["halt_reason"],
            },
        }
    report["attestation_sha256"] = compute_attestation(report)
    return report


def _render_table(headers, rows) -> list:
    widths = [len(header) for header in headers]
    for row in rows:
        for index, cell in enumerate(row):
            widths[index] = max(widths[index], len(cell))
    border = "+" + "+".join("-" * (width + 2) for width in widths) + "+"

    def render(cells):
        return (
            "| "
            + " | ".join(cell.ljust(width) for cell, width in zip(cells, widths))
            + " |"
        )

    lines = [border, render(headers), border]
    lines.extend(render(row) for row in rows)
    lines.append(border)
    return lines


def _format_pillar_detail(key: str, pillar: dict) -> list:
    lines = [f"  [{pillar['short_title']}] {pillar['title']}"]
    if key == "sovereign_micro_ipc":
        for item in pillar["artifacts"]:
            lines.append(
                f"      {item['name']:<16} present="
                f"{'yes' if item['present'] else 'no '} "
                f"elf={'yes' if item['elf'] else 'no '} "
                f"bytes={item['size_bytes']:<9} sha256={item['sha256'] or 'n/a'}"
            )
        ping = pillar["socket_ping"]
        if ping["status"] == STATUS_SKIP:
            lines.append(f"      socket ping: skip ({ping['reason']})")
        else:
            summary = ping["latency_ms"] or {}
            lines.append(
                f"      socket ping: {ping['status']} ok={ping['responses_ok']}"
                f" failed={ping['responses_failed']} "
                f"mean={summary.get('mean_ms', 0.0):.3f}ms "
                f"p95={summary.get('p95_ms', 0.0):.3f}ms"
            )
    elif key == "native_cognitive_loop":
        if pillar["status"] == STATUS_SKIP:
            lines.append(f"      {pillar['reason']}")
        else:
            for entry in pillar["endpoints"].values():
                summary = entry["latency_ms"] or {}
                lines.append(
                    f"      {entry['name']:<26} {entry['url']:<44} "
                    f"http={entry['http_status_last']} "
                    f"n={summary.get('samples', 0)} "
                    f"mean={summary.get('mean_ms', 0.0):.3f}ms "
                    f"p50={summary.get('p50_ms', 0.0):.3f}ms "
                    f"p95={summary.get('p95_ms', 0.0):.3f}ms "
                    f"p99={summary.get('p99_ms', 0.0):.3f}ms"
                )
            routing = pillar["kre_first"]
            if routing is not None:
                lines.append(
                    f"      kre-first routing: selected="
                    f"{routing['selected']} kre_healthy="
                    f"{routing['kre_healthy']} priority="
                    f"{','.join(routing['priority']) or 'none'}"
                )
    elif key == "active_immune_tool_mesh":
        tensa = pillar["tensa"]
        lines.append(
            f"      tensa      : {tensa['path']} available="
            f"{tensa['available']} overall={tensa['overall_health']} "
            f"seq={tensa['seq_no']} monitors={tensa['monitors']} "
            f"statuses={tensa['monitor_statuses']}"
        )
        countersign = pillar["countersign"]
        lines.append(
            f"      countersign: {countersign['path']} available="
            f"{countersign['available']} entries="
            f"{countersign['total_entries']} claims={countersign['claims']} "
            f"verdicts={countersign['verdicts']} "
            f"countersigned={countersign['countersigned']} "
            f"rejected={countersign['rejected']}"
        )
        bound = pillar["bound"]
        if bound["status"] == STATUS_SKIP:
            lines.append(f"      bound      : skip ({bound['reason']})")
        else:
            lines.append(
                f"      bound      : {bound['url']} status={bound['status']} "
                f"backends={bound.get('backends_total', 0)} "
                f"healthy={bound.get('healthy', 0)} "
                f"degraded={bound.get('degraded', 0)} "
                f"down={bound.get('down', 0)}"
            )
        for problem in pillar["problems"]:
            lines.append(f"      problem    : {problem}")
    elif key == "cgroup_lane_b":
        summary = pillar["latency_ms"] or {}
        lines.append(
            f"      cgroup v2={pillar['cgroup_v2']} launches="
            f"{pillar['launches_completed']}/{pillar['launches_requested']} "
            f"samples_ms={pillar['samples_ms']} "
            f"mean={summary.get('mean_ms', 0.0):.3f}ms "
            f"p50={summary.get('p50_ms', 0.0):.3f}ms "
            f"p95={summary.get('p95_ms', 0.0):.3f}ms"
        )
        if pillar["reason"]:
            lines.append(f"      reason     : {pillar['reason']}")
        for error in pillar["errors"]:
            lines.append(f"      error      : {error}")
    return lines


def format_report_text(report: dict) -> str:
    """Crisp institutional ASCII summary plus per-pillar receipts."""
    lines = [
        f"{report['tool']} {report['version']} - "
        "Wright Operational Super System paradigm attestation",
        "",
        f"mode: {report['mode']}   samples: {report['samples']}   "
        f"started_at: {report['started_at']}",
        "policy: read-only; zero writes; NIM :8030 and honeypots "
        "2222/3307/5433/6380 refused",
        "",
    ]
    rows = [
        (pillar["short_title"], pillar["status"].upper(), pillar["summary"])
        for pillar in report["pillars"].values()
    ]
    if "qemu_boot" in report:
        qemu = report["qemu_boot"]
        rows.append(("QEMU boot (read-only)", qemu["status"].upper(), qemu["summary"]))
    lines.extend(_render_table(("pillar", "status", "evidence"), rows))
    lines.append("")
    lines.append("detail:")
    for key, pillar in report["pillars"].items():
        lines.extend(_format_pillar_detail(key, pillar))
    if "qemu_boot" in report:
        qemu = report["qemu_boot"]
        lines.append("  [QEMU] read-only firmware boot check")
        lines.append(
            f"      kernel sha256={qemu['kernel_sha256']} "
            f"marker={qemu['marker_seen']} rc={qemu['returncode']} "
            f"timeout={qemu['timed_out']} tail={qemu['serial_tail']}"
        )
    lines.append("")
    precision = report["kahan_precision"]
    lines.append(
        f"kahan precision: ok={precision['cancellation_ok']} "
        f"kahan={precision['compensated_sum']!r} "
        f"naive={precision['naive_sum']!r} "
        f"exact={precision['exact']!r}"
    )
    lines.append(f"attestation_sha256: {report['attestation_sha256']}")
    return "\n".join(lines)


def _bounded_samples(raw: str) -> int:
    try:
        value = int(raw)
    except ValueError:
        raise argparse.ArgumentTypeError(f"invalid integer: {raw!r}") from None
    if not 1 <= value <= MAX_SAMPLES:
        raise argparse.ArgumentTypeError(
            f"samples must be within 1..{MAX_SAMPLES}"
        )
    return value


def _bounded_timeout(raw: str) -> float:
    try:
        value = float(raw)
    except ValueError:
        raise argparse.ArgumentTypeError(f"invalid number: {raw!r}") from None
    if not 0 < value <= MAX_TIMEOUT_S:
        raise argparse.ArgumentTypeError(
            f"timeout must be within (0, {MAX_TIMEOUT_S}] seconds"
        )
    return value


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="wright_oss_paradigm_bench",
        description=(
            "Wright OSS v5.0 live hardware-verified paradigm attestation and "
            "benchmark harness (read-only)."
        ),
        epilog="exit codes: 0 success, 2 usage",
    )
    parser.add_argument(
        "--airgap",
        action="store_true",
        help="offline mode: zero sockets, local artifact/Kahan/policy checks only (default)",
    )
    parser.add_argument(
        "--live",
        action="store_true",
        help=(
            "opt into bounded loopback probes on 127.0.0.1:8767, :8766, "
            ":9111 and :8792"
        ),
    )
    parser.add_argument(
        "--samples",
        type=_bounded_samples,
        default=DEFAULT_SAMPLES,
        help=f"samples per probe target (default: {DEFAULT_SAMPLES})",
    )
    parser.add_argument(
        "--socket",
        metavar="PATH",
        default=None,
        help="optional wright-kerneld UDS ping (requires --live)",
    )
    parser.add_argument(
        "--with-cgroup",
        action="store_true",
        help=(
            "run 3 bounded systemd-run --user --scope launches "
            "(CPUQuota=50%%, MemoryHigh=128M) and time them (requires --live)"
        ),
    )
    parser.add_argument(
        "--with-qemu",
        action="store_true",
        help=(
            "bounded read-only QEMU boot of the Wright firmware ELF with an "
            "ephemeral /tmp initrd (requires --live)"
        ),
    )
    parser.add_argument(
        "--tensa-status",
        type=Path,
        default=DEFAULT_TENSA_STATUS,
        metavar="PATH",
        help=f"TENSA SHM snapshot (default: {DEFAULT_TENSA_STATUS})",
    )
    parser.add_argument(
        "--countersign-db",
        type=Path,
        default=DEFAULT_COUNTERSIGN_DB,
        metavar="PATH",
        help=f"Countersign SQLite ledger (default: {DEFAULT_COUNTERSIGN_DB})",
    )
    parser.add_argument(
        "--timeout",
        type=_bounded_timeout,
        default=DEFAULT_TIMEOUT_S,
        help=f"per-exchange timeout seconds (default: {DEFAULT_TIMEOUT_S})",
    )
    parser.add_argument(
        "--json",
        action="store_true",
        help="emit the machine-readable JSON report",
    )
    return parser


def _eprint(message: str) -> None:
    print(message, file=sys.stderr)


def main(argv=None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    if args.airgap and args.live:
        parser.error("--airgap and --live are mutually exclusive")
    if not args.live and (args.socket or args.with_cgroup or args.with_qemu):
        parser.error("--socket/--with-cgroup/--with-qemu require --live")
    config = BenchConfig(
        live=bool(args.live),
        samples=args.samples,
        socket_path=Path(args.socket) if args.socket else None,
        with_cgroup=bool(args.with_cgroup),
        with_qemu=bool(args.with_qemu),
        tensa_status=args.tensa_status,
        countersign_db=args.countersign_db,
        timeout_s=args.timeout,
    )
    try:
        report = build_report(config)
    except UnsafeTargetError as exc:
        _eprint(f"{TOOL_NAME}: unsafe target: {exc}")
        return 2
    if args.json:
        print(json.dumps(report, indent=2, sort_keys=True))
    else:
        print(format_report_text(report))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
