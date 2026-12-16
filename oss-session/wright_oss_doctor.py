#!/usr/bin/env python3
"""Wright OSS Sovereign Ecosystem Health Doctor.

Read-mostly health probe for the Wright OSS desktop session and the sovereign
stack it lives in on PolyARCH.

Postures
--------
airgap (default)
    Reads local files, Unix domain sockets, shared memory, ``/proc`` and
    ``/sys`` only. No TCP socket is ever created in this mode.
loopback (``--probe-loopback``)
    Additionally issues bounded HTTP GET health probes to ``127.0.0.1`` only,
    with a 500 ms timeout. Every target passes
    :func:`validate_loopback_target`, which refuses non-loopback hosts,
    honeypot ports and the NIM proxy port.

Exit codes
----------
0   Report produced. Critical failures only matter with ``--strict``.
1   ``--strict`` was given and at least one critical check failed
    (a check with status ``fail`` is critical by definition).
2   Usage error (argparse).
"""

from __future__ import annotations

import argparse
import dataclasses
import hashlib
import http.client
import ipaddress
import json
import os
import sqlite3
import stat
import sys
import time
from collections.abc import Callable, Sequence
from dataclasses import dataclass
from pathlib import Path
from urllib.parse import quote

AIRGAP_MODE = "airgap"
LOOPBACK_MODE = "loopback"

STATUS_OK = "ok"
STATUS_WARN = "warn"
STATUS_FAIL = "fail"
STATUS_SKIP = "skip"

_STATUS_RANK = {STATUS_FAIL: 0, STATUS_SKIP: 1, STATUS_WARN: 2, STATUS_OK: 3}

HONEYPOT_PORTS = frozenset({2222, 3307, 5433, 6380})
FORBIDDEN_NIM_PORT = 8030
LOOPBACK_HOST = "127.0.0.1"
PROBE_TIMEOUT_S = 0.5
MAX_PROBE_BODY = 64 * 1024
USER_AGENT = "wright-oss-doctor/1.0"

THERMAL_WARN_C = 85.0
THERMAL_FAIL_C = 95.0
MEM_AVAIL_WARN_PCT = 15.0
MEM_AVAIL_FAIL_PCT = 5.0
SEVERITY_WARN = 7

MANTA_RAY_MAX_DEPTH = 5


# ---------------------------------------------------------------------------
# Dataclasses
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class ProbeResult:
    """Outcome of one health check."""

    component: str
    category: str
    status: str
    latency_ms: float
    detail: str
    endpoint: str | None = None


@dataclass(frozen=True)
class HostSnapshot:
    """Volatile host metrics read from /proc and /sys."""

    mem_total_mib: float
    mem_avail_mib: float
    peak_temp_c: float
    load_1m: float


@dataclass(frozen=True)
class DoctorReport:
    """Full doctor report with a canonical content hash."""

    mode: str
    posture: str
    host: HostSnapshot
    checks: tuple[ProbeResult, ...]
    summary: dict[str, int]
    report_sha256: str


@dataclass(frozen=True)
class TensaPosture:
    """Condensed view of the TENSA shared-memory status document."""

    health: str
    monitors: int
    degraded: tuple[str, ...]
    peak_severity: int
    campaigns: tuple[str, ...]


@dataclass(frozen=True)
class LoopbackProbe:
    """One bounded loopback HTTP health probe definition."""

    component: str
    port: int
    path: str
    fallback_path: str | None = None


# Seven sovereign services; the Konektika Go gateway exposes two health paths
# and SaaS.Dex falls back from /api/health to /.
SOVEREIGN_PROBES: tuple[LoopbackProbe, ...] = (
    LoopbackProbe("konektika-go-gateway", 8767, "/api/health"),
    LoopbackProbe("konektika-nlg-gateway", 8767, "/api/nlg/health"),
    LoopbackProbe("konektika-governance-proxy", 8766, "/health"),
    LoopbackProbe("konektika-kre", 9111, "/health"),
    LoopbackProbe("bound-gateway", 8792, "/api/bound/health"),
    LoopbackProbe("nii-orchestrator", 9000, "/api/v1/health"),
    LoopbackProbe("manta-ray-gateway", 8794, "/health"),
    LoopbackProbe("saasdex-enterprise", 8089, "/api/health", fallback_path="/"),
)


@dataclass(frozen=True)
class DoctorPaths:
    """Every filesystem location the doctor touches, injectable for tests."""

    kerneld_candidates: tuple[Path, ...]
    ui_candidates: tuple[Path, ...]
    session_socket: Path
    tensa_status: Path
    countersign_db: Path
    decoy_alert_files: tuple[Path, ...]
    decoy_fallback_dir: Path
    wheatml_venvs: tuple[Path, ...]
    manta_ray_root: Path
    meminfo: Path
    thermal_root: Path
    loadavg: Path


def _env_candidate(name: str) -> tuple[str, ...]:
    value = os.environ.get(name, "").strip()
    return (value,) if value else ()


def default_paths() -> DoctorPaths:
    """Resolve the live PolyARCH locations for the current operator."""
    home = Path.home()
    runtime_dir = Path(
        os.environ.get("XDG_RUNTIME_DIR") or f"/run/user/{os.getuid()}"
    )
    kerneld = tuple(
        Path(entry)
        for entry in (
            *_env_candidate("WRIGHT_KERNELD"),
            "/opt/wright-oss/wright-kerneld",
            "/mnt/kira1/build/cargo/release/wright-kerneld",
            "/mnt/kira1/build/wright-sde/cmake/wright-kerneld",
        )
    )
    ui = tuple(
        Path(entry)
        for entry in (
            *_env_candidate("WRIGHT_UI"),
            "/opt/wright-oss/wright-ui",
            "/mnt/kira1/build/wright-sde/cmake/wright-ui",
        )
    )
    return DoctorPaths(
        kerneld_candidates=kerneld,
        ui_candidates=ui,
        session_socket=runtime_dir / "wright-oss-v5.sock",
        tensa_status=Path("/dev/shm/tensa-status.json"),
        countersign_db=home / ".qwen" / "countersign.db",
        decoy_alert_files=(
            home / ".local" / "share" / "tensa-decoy" / "decoy_alerts.jsonl",
            Path("/home/kira0/decoy_layer/decoy_alerts.jsonl"),
        ),
        decoy_fallback_dir=Path("/home/kira0/decoy_layer"),
        wheatml_venvs=(
            Path("/home/kira0/konektika-unified/wheatml/.venv"),
            Path("/home/kira0/konektika-unified/.venv"),
            home / "WheatML" / ".venv",
        ),
        manta_ray_root=Path("/home/kira0/konektika-unified/manta"),
        meminfo=Path("/proc/meminfo"),
        thermal_root=Path("/sys/class/thermal"),
        loadavg=Path("/proc/loadavg"),
    )


# ---------------------------------------------------------------------------
# Loopback guard and bounded HTTP probing
# ---------------------------------------------------------------------------


def validate_loopback_target(host: str, port: int) -> tuple[str, int]:
    """Normalize a loopback target or raise ``ValueError``.

    Refuses honeypot ports, the NIM proxy port and every non-loopback host.
    """
    if isinstance(port, bool) or not isinstance(port, int) or not 0 < port < 65536:
        raise ValueError(f"invalid port: {port!r}")
    if port in HONEYPOT_PORTS:
        raise ValueError(f"refusing honeypot port {port} (TENSA decoy layer)")
    if port == FORBIDDEN_NIM_PORT:
        raise ValueError(f"refusing NIM proxy port {port}")
    candidate = host.strip()
    if candidate.startswith("[") and candidate.endswith("]"):
        candidate = candidate[1:-1]
    if candidate == "localhost":
        return LOOPBACK_HOST, port
    try:
        address = ipaddress.ip_address(candidate)
    except ValueError as exc:
        raise ValueError(f"non-loopback host refused: {host!r}") from exc
    if not address.is_loopback:
        raise ValueError(f"non-loopback host refused: {host!r}")
    return str(address), port


def classify_http_response(code: int, body: bytes) -> tuple[str, str]:
    """Map an HTTP response to a doctor status plus a compact detail string."""
    text = body.decode("utf-8", "replace").strip()
    payload_status = ""
    try:
        payload = json.loads(text) if text else None
    except ValueError:
        payload = None
    if isinstance(payload, dict):
        for key in ("status", "health", "state", "result"):
            value = payload.get(key)
            if isinstance(value, str) and value.strip():
                payload_status = value.strip()
                break
    lowered = payload_status.lower()
    if code >= 500:
        status = STATUS_FAIL
    elif code >= 400:
        status = STATUS_WARN
    elif lowered in {"error", "failed", "fail", "unhealthy", "critical", "down"}:
        status = STATUS_FAIL
    elif lowered in {"degraded", "warning", "warn"}:
        status = STATUS_WARN
    else:
        status = STATUS_OK
    snippet = " ".join(text.split())[:120]
    detail = f"HTTP {code}"
    if payload_status:
        detail += f" status={payload_status}"
    if snippet:
        detail += f" body={snippet}"
    return status, detail


def probe_http_endpoint(
    component: str,
    host: str,
    port: int,
    path: str,
    timeout_s: float = PROBE_TIMEOUT_S,
) -> ProbeResult:
    """Bounded HTTP GET health probe; loopback targets only."""
    host, port = validate_loopback_target(host, port)
    endpoint = f"{host}:{port}{path}"
    started = time.perf_counter()
    connection: http.client.HTTPConnection | None = None
    failure = "unreachable"
    try:
        connection = http.client.HTTPConnection(host, port, timeout=timeout_s)
        connection.request(
            "GET",
            path,
            headers={"User-Agent": USER_AGENT, "Accept": "application/json"},
        )
        response = connection.getresponse()
        body = response.read(MAX_PROBE_BODY)
        latency_ms = round((time.perf_counter() - started) * 1000.0, 3)
        status, detail = classify_http_response(response.status, body)
        return ProbeResult(
            component=component,
            category="service",
            status=status,
            latency_ms=latency_ms,
            detail=detail,
            endpoint=endpoint,
        )
    except TimeoutError:
        failure = f"timeout after {timeout_s * 1000.0:.0f} ms"
    except ConnectionRefusedError:
        failure = "connection refused"
    except OSError as exc:
        failure = f"unreachable: {exc.__class__.__name__}: {exc}"
    except http.client.HTTPException as exc:
        failure = f"protocol error: {exc.__class__.__name__}: {exc}"
    finally:
        if connection is not None:
            connection.close()
    latency_ms = round((time.perf_counter() - started) * 1000.0, 3)
    return ProbeResult(
        component=component,
        category="service",
        status=STATUS_FAIL,
        latency_ms=latency_ms,
        detail=failure,
        endpoint=endpoint,
    )


def collect_loopback_probes(
    prober: Callable[..., ProbeResult] | None = None,
) -> list[ProbeResult]:
    """Probe every sovereign service; each target is validated first."""
    active = prober if prober is not None else probe_http_endpoint
    results: list[ProbeResult] = []
    for probe in SOVEREIGN_PROBES:
        host, port = validate_loopback_target(LOOPBACK_HOST, probe.port)
        result = active(
            component=probe.component, host=host, port=port, path=probe.path
        )
        if probe.fallback_path and result.status != STATUS_OK:
            fallback = active(
                component=probe.component,
                host=host,
                port=port,
                path=probe.fallback_path,
            )
            if _STATUS_RANK.get(fallback.status, 0) > _STATUS_RANK.get(
                result.status, 0
            ):
                result = fallback
        results.append(result)
    return results


# ---------------------------------------------------------------------------
# Local checks: files, sockets, SHM, SQLite (read-only), /proc and /sys
# ---------------------------------------------------------------------------


def read_host_snapshot(paths: DoctorPaths) -> HostSnapshot:
    """Extract memory, peak thermal and load figures without any network I/O."""
    mem_total = 0.0
    mem_avail = 0.0
    try:
        for line in paths.meminfo.read_text(
            encoding="utf-8", errors="replace"
        ).splitlines():
            key, _, rest = line.partition(":")
            fields = rest.strip().split()
            if not fields:
                continue
            if key == "MemTotal":
                mem_total = int(fields[0]) / 1024.0
            elif key == "MemAvailable":
                mem_avail = int(fields[0]) / 1024.0
    except (OSError, ValueError):
        pass  # Unreadable meminfo; keep the 0.0 defaults and degrade.
    peak_temp = 0.0
    try:
        zones = sorted(paths.thermal_root.glob("thermal_zone*"))
    except OSError:
        zones = []
    for zone in zones:
        try:
            raw = int((zone / "temp").read_text(encoding="utf-8").strip())
        except (OSError, ValueError):
            continue
        celsius = raw / 1000.0
        if -50.0 <= celsius <= 200.0:
            peak_temp = max(peak_temp, celsius)
    load_1m = 0.0
    try:
        load_1m = float(paths.loadavg.read_text(encoding="utf-8").split()[0])
    except (OSError, ValueError, IndexError):
        pass  # Unreadable loadavg; keep the 0.0 load default and degrade.
    return HostSnapshot(
        mem_total_mib=round(mem_total, 1),
        mem_avail_mib=round(mem_avail, 1),
        peak_temp_c=round(peak_temp, 1),
        load_1m=round(load_1m, 2),
    )


def check_host(snapshot: HostSnapshot, cpu_count: int | None = None) -> ProbeResult:
    """Verify memory headroom, thermal headroom and load on the host."""
    cpus = cpu_count if cpu_count is not None else (os.cpu_count() or 1)
    avail_pct = (
        100.0 * snapshot.mem_avail_mib / snapshot.mem_total_mib
        if snapshot.mem_total_mib > 0
        else 0.0
    )
    if snapshot.peak_temp_c >= THERMAL_FAIL_C or (
        snapshot.mem_total_mib > 0 and avail_pct < MEM_AVAIL_FAIL_PCT
    ):
        status = STATUS_FAIL
    elif (
        snapshot.peak_temp_c >= THERMAL_WARN_C
        or (snapshot.mem_total_mib > 0 and avail_pct < MEM_AVAIL_WARN_PCT)
        or snapshot.load_1m > cpus
    ):
        status = STATUS_WARN
    else:
        status = STATUS_OK
    detail = (
        f"mem_available={snapshot.mem_avail_mib:.0f}/"
        f"{snapshot.mem_total_mib:.0f} MiB ({avail_pct:.1f}%), "
        f"peak_temp={snapshot.peak_temp_c:.1f} C, "
        f"load_1m={snapshot.load_1m:.2f} (cpus={cpus})"
    )
    return ProbeResult("host", "host", status, 0.0, detail, None)


def check_binary(component: str, candidates: Sequence[Path]) -> ProbeResult:
    """Report the first executable release binary among the candidates."""
    searched = [str(candidate) for candidate in candidates]
    for candidate in candidates:
        if candidate.is_file() and os.access(candidate, os.X_OK):
            return ProbeResult(
                component,
                "binary",
                STATUS_OK,
                0.0,
                f"executable: {candidate}",
                str(candidate),
            )
    return ProbeResult(
        component,
        "binary",
        STATUS_FAIL,
        0.0,
        "not found or not executable; searched: " + ", ".join(searched),
        None,
    )


def check_unix_socket(path: Path) -> ProbeResult:
    """Verify the Wright OSS session socket exists and really is a socket."""
    try:
        info = path.lstat()
    except FileNotFoundError:
        return ProbeResult(
            "wright-session-socket",
            "socket",
            STATUS_WARN,
            0.0,
            f"Unix socket absent: {path} (Wright OSS session not running)",
            str(path),
        )
    except OSError as exc:
        return ProbeResult(
            "wright-session-socket",
            "socket",
            STATUS_FAIL,
            0.0,
            f"cannot stat {path}: {exc}",
            str(path),
        )
    if stat.S_ISSOCK(info.st_mode):
        return ProbeResult(
            "wright-session-socket",
            "socket",
            STATUS_OK,
            0.0,
            f"Unix socket live: {path}",
            str(path),
        )
    return ProbeResult(
        "wright-session-socket",
        "socket",
        STATUS_FAIL,
        0.0,
        f"{path} exists but is not a Unix socket "
        f"(mode {stat.S_IFMT(info.st_mode):#o})",
        str(path),
    )


def parse_tensa_status(data: object) -> TensaPosture:
    """Condense a TENSA status document into health, severity and campaigns."""
    if not isinstance(data, dict):
        raise ValueError("TENSA status payload is not a JSON object")
    health = str(data.get("overall_health") or "Unknown")
    monitors_raw = data.get("monitors")
    if not isinstance(monitors_raw, dict):
        raise ValueError("TENSA status payload has no 'monitors' object")
    degraded: list[str] = []
    campaigns: set[str] = set()
    peak_severity = 0
    for name in sorted(monitors_raw):
        monitor = monitors_raw[name]
        if not isinstance(monitor, dict):
            degraded.append(str(name))
            continue
        state = str(monitor.get("status") or "Unknown").lower()
        if state not in {"ok", "healthy"}:
            degraded.append(str(name))
        payload = monitor.get("payload")
        findings = payload.get("findings") if isinstance(payload, dict) else None
        if not isinstance(findings, list):
            continue
        for finding in findings:
            if not isinstance(finding, dict):
                continue
            severity = finding.get("severity")
            if (
                isinstance(severity, (int, float))
                and not isinstance(severity, bool)
            ):
                peak_severity = max(peak_severity, int(severity))
            kind = finding.get("type")
            if kind:
                campaigns.add(str(kind))
    return TensaPosture(
        health=health,
        monitors=len(monitors_raw),
        degraded=tuple(degraded),
        peak_severity=peak_severity,
        campaigns=tuple(sorted(campaigns)),
    )


def check_tensa_status(path: Path) -> ProbeResult:
    """Parse /dev/shm/tensa-status.json and report the security posture."""
    if not path.is_file():
        return ProbeResult(
            "tensa-status",
            "security-state",
            STATUS_WARN,
            0.0,
            f"TENSA status absent: {path} (tensa-s not running?)",
            str(path),
        )
    try:
        posture = parse_tensa_status(
            json.loads(path.read_text(encoding="utf-8"))
        )
    except (OSError, ValueError) as exc:
        return ProbeResult(
            "tensa-status",
            "security-state",
            STATUS_FAIL,
            0.0,
            f"TENSA status unreadable: {exc}",
            str(path),
        )
    health = posture.health.lower()
    if health in {"critical", "error", "failing", "unhealthy"}:
        status = STATUS_FAIL
    elif (
        health in {"warning", "warn", "degraded"}
        or posture.degraded
        or posture.peak_severity >= SEVERITY_WARN
    ):
        status = STATUS_WARN
    else:
        status = STATUS_OK
    detail = (
        f"health={posture.health} monitors={posture.monitors} "
        f"degraded={len(posture.degraded)} "
        f"peak_severity={posture.peak_severity} "
        f"campaigns={','.join(posture.campaigns) or 'none'}"
    )
    return ProbeResult(
        "tensa-status", "security-state", status, 0.0, detail, str(path)
    )


def readonly_sqlite_uri(path: Path) -> str:
    """Build a percent-encoded, strictly read-only SQLite URI."""
    return f"file:{quote(str(path))}?mode=ro"


def check_countersign(path: Path) -> ProbeResult:
    """Count entries, claims and verdicts in countersign.db read-only."""
    if not path.is_file():
        return ProbeResult(
            "countersign",
            "database",
            STATUS_WARN,
            0.0,
            f"countersign database absent: {path}",
            str(path),
        )
    try:
        connection = sqlite3.connect(readonly_sqlite_uri(path), uri=True)
    except sqlite3.Error as exc:
        return ProbeResult(
            "countersign",
            "database",
            STATUS_FAIL,
            0.0,
            f"cannot open read-only: {exc}",
            str(path),
        )
    try:
        tables = {
            row[0]
            for row in connection.execute(
                "SELECT name FROM sqlite_master WHERE type = 'table'"
            )
        }
        if "entries" not in tables:
            return ProbeResult(
                "countersign",
                "database",
                STATUS_FAIL,
                0.0,
                "table 'entries' missing",
                str(path),
            )
        entries = connection.execute(
            "SELECT COUNT(*) FROM entries"
        ).fetchone()[0]
        claims = connection.execute(
            "SELECT COUNT(*) FROM entries WHERE kind = 'claim'"
        ).fetchone()[0]
        verdicts = connection.execute(
            "SELECT COUNT(*) FROM entries "
            "WHERE verdict IS NOT NULL AND verdict != ''"
        ).fetchone()[0]
    except sqlite3.Error as exc:
        return ProbeResult(
            "countersign",
            "database",
            STATUS_FAIL,
            0.0,
            f"read failed: {exc}",
            str(path),
        )
    finally:
        connection.close()
    return ProbeResult(
        "countersign",
        "database",
        STATUS_OK,
        0.0,
        f"entries={entries} claims={claims} verdicts={verdicts}",
        str(path),
    )


def check_decoy_alerts(
    alert_files: Sequence[Path], fallback_dir: Path
) -> ProbeResult:
    """Count decoy alert JSONL records, falling back to the decoy directory."""
    for path in alert_files:
        if not path.is_file():
            continue
        total = 0
        valid = 0
        last_timestamp = ""
        try:
            with path.open("r", encoding="utf-8", errors="replace") as handle:
                for line in handle:
                    line = line.strip()
                    if not line:
                        continue
                    total += 1
                    try:
                        record = json.loads(line)
                    except ValueError:
                        continue
                    valid += 1
                    if isinstance(record, dict):
                        stamp = (
                            record.get("timestamp")
                            or record.get("ts")
                            or record.get("time")
                        )
                        if stamp:
                            last_timestamp = str(stamp)
        except OSError as exc:
            return ProbeResult(
                "decoy-alerts",
                "decoy",
                STATUS_FAIL,
                0.0,
                f"unreadable: {path}: {exc}",
                str(path),
            )
        status = STATUS_OK if valid == total else STATUS_WARN
        detail = f"alerts={valid} lines={total} file={path.name}"
        if last_timestamp:
            detail += f" last={last_timestamp}"
        return ProbeResult(
            "decoy-alerts", "decoy", status, 0.0, detail, str(path)
        )
    if fallback_dir.is_dir():
        names = sorted(
            entry.name for entry in fallback_dir.iterdir() if entry.is_file()
        )
        return ProbeResult(
            "decoy-alerts",
            "decoy",
            STATUS_WARN,
            0.0,
            "alerts JSONL absent; decoy layer present at "
            f"{fallback_dir} (files: {', '.join(names[:6]) or 'none'})",
            str(fallback_dir),
        )
    return ProbeResult(
        "decoy-alerts",
        "decoy",
        STATUS_WARN,
        0.0,
        "decoy layer not found (no alerts JSONL, no decoy directory)",
        None,
    )


def check_wheatml_venv(candidates: Sequence[Path]) -> ProbeResult:
    """Verify a real WheatML virtual environment (pyvenv.cfg) is present."""
    searched = [str(candidate) for candidate in candidates]
    for candidate in candidates:
        if (candidate / "pyvenv.cfg").is_file():
            return ProbeResult(
                "wheatml-venv",
                "ml",
                STATUS_OK,
                0.0,
                f"virtual environment present: {candidate}",
                str(candidate),
            )
    return ProbeResult(
        "wheatml-venv",
        "ml",
        STATUS_WARN,
        0.0,
        "no WheatML virtual environment (pyvenv.cfg) at: "
        + ", ".join(searched),
        None,
    )


def find_manta_ray_libraries(root: Path, max_depth: int = MANTA_RAY_MAX_DEPTH) -> list[Path]:
    """Find Manta-Ray shared libraries under the tree without following links."""
    if not root.is_dir():
        return []
    found: list[Path] = []
    root_depth = len(root.parts)
    for dirpath, dirnames, filenames in os.walk(root):
        current = Path(dirpath)
        if len(current.parts) - root_depth >= max_depth:
            dirnames[:] = []
            continue
        dirnames[:] = sorted(name for name in dirnames if not name.startswith("."))
        for name in sorted(filenames):
            if name.endswith(".so") and (
                name.startswith("libmanta") or name.startswith("libmanifold")
            ):
                found.append(current / name)
    return sorted(found)


def check_manta_ray_libraries(root: Path) -> ProbeResult:
    """Verify Manta-Ray numerics/renderer shared libraries are built."""
    if not root.is_dir():
        return ProbeResult(
            "manta-ray-libraries",
            "ml",
            STATUS_FAIL,
            0.0,
            f"Manta-Ray tree absent: {root}",
            str(root),
        )
    libraries = find_manta_ray_libraries(root)
    if not libraries:
        return ProbeResult(
            "manta-ray-libraries",
            "ml",
            STATUS_WARN,
            0.0,
            f"no Manta-Ray shared libraries found under {root}",
            str(root),
        )
    shown = ", ".join(library.name for library in libraries[:6])
    suffix = ", ..." if len(libraries) > 6 else ""
    return ProbeResult(
        "manta-ray-libraries",
        "ml",
        STATUS_OK,
        0.0,
        f"{len(libraries)} shared libraries under {root}: {shown}{suffix}",
        str(root),
    )


def _measure(check: Callable[[], ProbeResult]) -> ProbeResult:
    """Attach a measured wall-clock latency in milliseconds to a check."""
    started = time.perf_counter()
    result = check()
    elapsed_ms = round((time.perf_counter() - started) * 1000.0, 3)
    return dataclasses.replace(result, latency_ms=elapsed_ms)


def collect_local_checks(
    paths: DoctorPaths, host: HostSnapshot | None = None
) -> list[ProbeResult]:
    """Run every air-gap-safe check (zero TCP sockets)."""
    snapshot = host if host is not None else read_host_snapshot(paths)
    return [
        _measure(
            lambda: check_binary("wright-kerneld", paths.kerneld_candidates)
        ),
        _measure(lambda: check_binary("wright-ui", paths.ui_candidates)),
        _measure(lambda: check_unix_socket(paths.session_socket)),
        _measure(lambda: check_tensa_status(paths.tensa_status)),
        _measure(lambda: check_countersign(paths.countersign_db)),
        _measure(
            lambda: check_decoy_alerts(
                paths.decoy_alert_files, paths.decoy_fallback_dir
            )
        ),
        _measure(lambda: check_wheatml_venv(paths.wheatml_venvs)),
        _measure(lambda: check_manta_ray_libraries(paths.manta_ray_root)),
        _measure(lambda: check_host(snapshot)),
    ]


# ---------------------------------------------------------------------------
# Report assembly
# ---------------------------------------------------------------------------


def summarize_checks(checks: Sequence[ProbeResult]) -> dict[str, int]:
    """Count checks per status; ``critical`` equals the ``fail`` count."""
    summary = {
        "total": len(checks),
        "ok": 0,
        "warn": 0,
        "fail": 0,
        "skip": 0,
        "critical": 0,
    }
    for check in checks:
        if check.status in summary:
            summary[check.status] += 1
    summary["critical"] = summary["fail"]
    return summary


def report_payload(report: DoctorReport) -> dict[str, object]:
    """Canonical content of a report, excluding its own hash."""
    return {
        "mode": report.mode,
        "posture": report.posture,
        "host": dataclasses.asdict(report.host),
        "checks": [dataclasses.asdict(check) for check in report.checks],
        "summary": dict(sorted(report.summary.items())),
    }


def canonical_json(payload: object) -> str:
    """Stable JSON encoding used for hashing."""
    return json.dumps(
        payload, sort_keys=True, separators=(",", ":"), ensure_ascii=True
    )


def compute_report_sha256(report: DoctorReport) -> str:
    """SHA-256 over the canonical report payload."""
    return hashlib.sha256(
        canonical_json(report_payload(report)).encode("utf-8")
    ).hexdigest()


def run_doctor(
    probe_loopback: bool = False,
    paths: DoctorPaths | None = None,
    prober: Callable[..., ProbeResult] | None = None,
) -> DoctorReport:
    """Collect checks, assemble the report and seal it with its hash."""
    resolved = paths if paths is not None else default_paths()
    host = read_host_snapshot(resolved)
    checks = collect_local_checks(resolved, host)
    mode = AIRGAP_MODE
    posture = (
        "AIRGAP (local files, SHM, UDS, /proc and /sys only; zero TCP)"
    )
    if probe_loopback:
        mode = LOOPBACK_MODE
        posture = (
            "LOOPBACK (bounded 127.0.0.1 HTTP GET health probes, "
            "500 ms timeout)"
        )
        checks.extend(collect_loopback_probes(prober))
    report = DoctorReport(
        mode=mode,
        posture=posture,
        host=host,
        checks=tuple(checks),
        summary=summarize_checks(checks),
        report_sha256="",
    )
    return dataclasses.replace(
        report, report_sha256=compute_report_sha256(report)
    )


def report_to_dict(report: DoctorReport) -> dict[str, object]:
    """Report payload plus its hash, ready for JSON rendering."""
    payload = report_payload(report)
    payload["report_sha256"] = report.report_sha256
    return payload


def render_json(report: DoctorReport) -> str:
    """Deterministic, sorted JSON rendering with a trailing newline."""
    return json.dumps(report_to_dict(report), indent=2, sort_keys=True) + "\n"


def format_text_report(report: DoctorReport) -> str:
    """Institutional plain-text table (no emojis, no color)."""
    host = report.host
    avail_pct = (
        100.0 * host.mem_avail_mib / host.mem_total_mib
        if host.mem_total_mib
        else 0.0
    )
    lines = [
        "Wright OSS Sovereign Ecosystem Health Doctor",
        f"mode: {report.mode}",
        f"posture: {report.posture}",
        f"host: mem_available={host.mem_avail_mib:.0f}/"
        f"{host.mem_total_mib:.0f} MiB ({avail_pct:.1f}%), "
        f"peak_temp={host.peak_temp_c:.1f} C, "
        f"load_1m={host.load_1m:.2f}",
        "",
    ]
    columns = ("STATUS", "COMPONENT", "CATEGORY", "LATENCY", "DETAIL", "ENDPOINT")
    rows = [columns]
    for check in report.checks:
        rows.append(
            (
                check.status.upper(),
                check.component,
                check.category,
                f"{check.latency_ms:.1f}ms",
                check.detail,
                check.endpoint or "-",
            )
        )
    widths = [
        max(len(row[index]) for row in rows)
        for index in range(len(columns) - 1)
    ]
    table: list[str] = []
    for row in rows:
        cells = [
            row[index].ljust(widths[index]) for index in range(len(widths))
        ]
        cells.append(row[-1])
        table.append("  ".join(cells).rstrip())
    table.insert(1, "-" * 120)
    summary = report.summary
    footer = [
        "",
        f"checks: {summary.get('total', 0)} total, "
        f"{summary.get('ok', 0)} ok, {summary.get('warn', 0)} warn, "
        f"{summary.get('fail', 0)} fail, {summary.get('skip', 0)} skip",
        f"critical failures: {summary.get('critical', 0)}",
        f"report_sha256: {report.report_sha256}",
    ]
    return "\n".join(lines + table + footer)


# ---------------------------------------------------------------------------
# CLI
# ---------------------------------------------------------------------------


def build_parser() -> argparse.ArgumentParser:
    """Command line interface for the doctor."""
    parser = argparse.ArgumentParser(
        prog="wright_oss_doctor",
        description=(
            "Wright OSS Sovereign Ecosystem Health Doctor. "
            "Air-gap by default: zero TCP sockets."
        ),
    )
    parser.add_argument(
        "--probe-loopback",
        action="store_true",
        help=(
            "enable bounded 127.0.0.1 HTTP health probes "
            "(500 ms timeout) for the sovereign stack"
        ),
    )
    parser.add_argument(
        "--json",
        action="store_true",
        help=(
            "emit deterministic JSON with report_sha256 "
            "instead of the text table"
        ),
    )
    parser.add_argument(
        "--strict",
        action="store_true",
        help="exit non-zero when any critical check fails",
    )
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    """Entry point; returns the process exit code."""
    args = build_parser().parse_args(argv)
    report = run_doctor(probe_loopback=args.probe_loopback)
    if args.json:
        sys.stdout.write(render_json(report))
    else:
        sys.stdout.write(format_text_report(report))
        sys.stdout.write("\n")
    if args.strict and report.summary.get("critical", 0) > 0:
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
