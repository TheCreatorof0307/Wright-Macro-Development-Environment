#!/usr/bin/env python3
"""Wright OSS v5.0 Unified Immune Probe.

One read-only sweep across the local immune evidence sources:

1. TENSA shared-memory status snapshot (``/dev/shm/tensa-status.json``):
   overall health, per-monitor status and the ``immune`` monitor findings.
2. Countersign SQLite ledger (``~/.qwen/countersign.db``): claim/verdict
   counts and rejected verdicts, opened strictly ``mode=ro`` with
   ``PRAGMA query_only=ON``.
3. Decoy-layer alert spool (JSONL, written by ``tensa-decoy``): severity,
   service and event-type distribution.
4. NII orchestrator (``127.0.0.1:9000``): GET ``/api/v1/health`` and
   ``/api/v1/alerts`` only, and ONLY when ``--probe-nii`` is passed.

The sweep condenses into one posture (``NOMINAL`` / ``GUARDED`` /
``ELEVATED`` / ``CRITICAL``) and a deterministic ``immune_sha256`` receipt
(canonical JSON, no timestamps, no filesystem paths).

Security invariants
-------------------
- Air-gap by default: in air-gap mode this process never creates a socket.
- The NII target is validated before any connection: loopback only, never a
  honeypot port (2222/3307/5433/6380), never the NIM proxy port (8030).
- Redirects are refused so a local server cannot bounce the GET elsewhere.
- SQLite is opened read-only; nothing is ever written to any database.
- Secret-like paths are refused before being opened.

Exit codes
----------
0   Probe completed (posture reported).
1   Operational error (unsafe target, secret-like path, unreadable input).
2   Posture is CRITICAL and ``--fail-on-critical`` was passed.

Operator: M. Host: PolyARCH.
"""

import argparse
import hashlib
import json
import sqlite3
import sys
import urllib.request
from dataclasses import dataclass
from pathlib import Path

PROG = "wright_oss_immune_probe.py"
SCHEMA_VERSION = "wright-oss-immune-probe-v1"
GENERATOR = PROG

EXIT_OK = 0
EXIT_ERROR = 1
EXIT_CRITICAL = 2

DEFAULT_TENSA_STATUS = Path("/dev/shm/tensa-status.json")
DEFAULT_COUNTERSIGN_DB = Path.home() / ".qwen" / "countersign.db"
DEFAULT_DECOY_ALERTS = Path.home() / "decoy_layer" / "logs" / "decoy_alerts.jsonl"
DEFAULT_NII_HOST = "127.0.0.1"
DEFAULT_NII_PORT = 9000
DEFAULT_NII_TIMEOUT = 2.0

NII_MAX_RESPONSE_BYTES = 64 * 1024
NII_ALLOWED_PATHS = ("/api/v1/health", "/api/v1/alerts")
MAX_DECOY_BYTES = 8 * 1024 * 1024

LOOPBACK_HOSTS = frozenset(
    {"127.0.0.1", "localhost", "::1", "0:0:0:0:0:0:0:1"}
)
HONEYPOT_PORTS = frozenset({2222, 3307, 5433, 6380})
FORBIDDEN_NIM_PORT = 8030

POSTURE_NOMINAL = "NOMINAL"
POSTURE_GUARDED = "GUARDED"
POSTURE_ELEVATED = "ELEVATED"
POSTURE_CRITICAL = "CRITICAL"
POSTURE_ORDER = {
    POSTURE_NOMINAL: 0,
    POSTURE_GUARDED: 1,
    POSTURE_ELEVATED: 2,
    POSTURE_CRITICAL: 3,
}

HEALTHY_WORDS = frozenset({"ok", "healthy", "nominal", "pass", "up"})
WARNING_WORDS = frozenset({"warning", "warn", "degraded"})
CRITICAL_WORDS = frozenset({"critical", "failed", "down"})

SECRET_EXACT_NAMES = frozenset(
    {
        ".env",
        ".secrets.env",
        ".redis_password",
        ".konektika_db_env",
        ".tensa_env",
        ".npmrc",
        ".autonomous_secret.key",
        "usb_passwords.txt",
        "tensa_config.json.gpg",
        "id_rsa",
        "id_dsa",
        "id_ecdsa",
        "id_ed25519",
    }
)
SECRET_SUFFIXES = (
    ".env",
    ".key",
    ".gpg",
    ".pem",
    ".p12",
    ".pfx",
    ".jks",
    ".keystore",
    ".secret",
    ".secrets",
)


class ProbeError(RuntimeError):
    """An input is unusable or a requested target is unsafe."""


class UnsafeTargetError(ProbeError):
    """A probe target is not loopback or points at a honeypot/NIM port."""


# ---------------------------------------------------------------------------
# Small coercion and path helpers
# ---------------------------------------------------------------------------


def is_secret_path(path):
    """Return True when a path's basename looks like a credential store."""

    name = Path(path).name.lower()
    if not name:
        return False
    if name in SECRET_EXACT_NAMES:
        return True
    return name.endswith(SECRET_SUFFIXES)


def _as_int(value, default=0):
    if isinstance(value, bool):
        return default
    if isinstance(value, int):
        return value
    try:
        return int(value)
    except (TypeError, ValueError):
        return default


def _as_optional_int(value):
    if value is None or isinstance(value, bool):
        return None
    if isinstance(value, int):
        return value
    try:
        return int(value)
    except (TypeError, ValueError):
        return None


def _as_str(value, default=""):
    return value if isinstance(value, str) else default


def _canonical_json(payload):
    return json.dumps(payload, sort_keys=True, separators=(",", ":"))


# ---------------------------------------------------------------------------
# TENSA shared-memory status
# ---------------------------------------------------------------------------


@dataclass(frozen=True, slots=True)
class Finding:
    """One entry of ``monitors.immune.payload.findings[]``."""

    kind: str
    severity: int
    adaptive: bool
    failed_logins: int | None

    def to_dict(self):
        return {
            "type": self.kind,
            "severity": self.severity,
            "adaptive": self.adaptive,
            "failed_logins": self.failed_logins,
        }


@dataclass(frozen=True, slots=True)
class TensaSnapshot:
    """Parsed view of the TENSA shared-memory status snapshot."""

    path: str
    available: bool
    error: str | None
    overall_health: str
    wal_seq_high: int | None
    seq_no: int | None
    monitor_count: int
    monitor_statuses: tuple[tuple[str, int], ...]
    immune_status: str | None
    immune_findings: tuple[Finding, ...]
    immune_threats: int
    immune_stage: str | None
    immune_patrol_mode: str | None
    immune_inflammation: str | None
    warnings: tuple[str, ...]

    @property
    def max_finding_severity(self):
        return max((finding.severity for finding in self.immune_findings), default=0)

    def to_dict(self):
        return {
            "path": self.path,
            "available": self.available,
            "error": self.error,
            "overall_health": self.overall_health,
            "wal_seq_high": self.wal_seq_high,
            "seq_no": self.seq_no,
            "monitor_count": self.monitor_count,
            "monitor_statuses": dict(self.monitor_statuses),
            "immune_status": self.immune_status,
            "immune_findings": [item.to_dict() for item in self.immune_findings],
            "immune_threats": self.immune_threats,
            "immune_stage": self.immune_stage,
            "immune_patrol_mode": self.immune_patrol_mode,
            "immune_inflammation": self.immune_inflammation,
            "warnings": list(self.warnings),
        }

    def receipt_view(self):
        return {
            "available": self.available,
            "error": self.error,
            "overall_health": self.overall_health,
            "wal_seq_high": self.wal_seq_high,
            "seq_no": self.seq_no,
            "monitor_count": self.monitor_count,
            "monitor_statuses": dict(self.monitor_statuses),
            "immune_status": self.immune_status,
            "immune_findings": [item.to_dict() for item in self.immune_findings],
            "immune_threats": self.immune_threats,
            "immune_stage": self.immune_stage,
            "immune_patrol_mode": self.immune_patrol_mode,
            "immune_inflammation": self.immune_inflammation,
            "warnings": list(self.warnings),
        }


def _empty_tensa(path, error):
    return TensaSnapshot(
        path=str(path),
        available=False,
        error=error,
        overall_health="UNKNOWN",
        wal_seq_high=None,
        seq_no=None,
        monitor_count=0,
        monitor_statuses=(),
        immune_status=None,
        immune_findings=(),
        immune_threats=0,
        immune_stage=None,
        immune_patrol_mode=None,
        immune_inflammation=None,
        warnings=(),
    )


def load_tensa_status(path):
    """Parse the real TENSA SHM schema; never raises for missing/corrupt data."""

    path = Path(path)
    if is_secret_path(path):
        raise ProbeError(f"refusing secret-like path: {path}")
    try:
        raw = path.read_text(encoding="utf-8")
    except OSError as exc:
        return _empty_tensa(path, f"unreadable: {exc.strerror or exc}")
    try:
        data = json.loads(raw)
    except json.JSONDecodeError as exc:
        return _empty_tensa(path, f"invalid JSON: {exc}")
    if not isinstance(data, dict):
        return _empty_tensa(path, "top-level JSON is not an object")

    warnings = []
    monitors = data.get("monitors")
    if not isinstance(monitors, dict):
        warnings.append("monitors is missing or not an object")
        monitors = {}

    status_counts = {}
    for monitor_id, monitor in monitors.items():
        if not isinstance(monitor, dict):
            warnings.append(f"monitor {monitor_id!r} is not an object")
            continue
        status = _as_str(monitor.get("status"), "Unknown") or "Unknown"
        status_counts[status] = status_counts.get(status, 0) + 1

    immune = monitors.get("immune")
    immune = immune if isinstance(immune, dict) else {}
    payload = immune.get("payload")
    payload = payload if isinstance(payload, dict) else {}
    adaptive = payload.get("adaptive")
    adaptive = adaptive if isinstance(adaptive, dict) else {}

    findings = []
    raw_findings = payload.get("findings")
    if isinstance(raw_findings, list):
        for index, item in enumerate(raw_findings):
            if not isinstance(item, dict):
                warnings.append(f"immune finding {index} is not an object")
                continue
            failed = item.get("failed_logins")
            findings.append(
                Finding(
                    kind=_as_str(item.get("type"), "unknown") or "unknown",
                    severity=_as_int(item.get("severity")),
                    adaptive=bool(item.get("adaptive", False)),
                    failed_logins=(
                        _as_int(failed) if failed is not None else None
                    ),
                )
            )
    elif raw_findings is not None:
        warnings.append("immune findings is not a list")

    return TensaSnapshot(
        path=str(path),
        available=True,
        error=None,
        overall_health=_as_str(data.get("overall_health"), "Unknown")
        or "Unknown",
        wal_seq_high=_as_optional_int(data.get("wal_seq_high")),
        seq_no=_as_optional_int(data.get("seq_no")),
        monitor_count=len(monitors),
        monitor_statuses=tuple(sorted(status_counts.items())),
        immune_status=(
            _as_str(immune.get("status")) or None if immune else None
        ),
        immune_findings=tuple(findings),
        immune_threats=_as_int(payload.get("threats_found")),
        immune_stage=_as_str(adaptive.get("stage")) or None,
        immune_patrol_mode=_as_str(adaptive.get("patrol_mode")) or None,
        immune_inflammation=_as_str(adaptive.get("inflammation")) or None,
        warnings=tuple(warnings),
    )


# ---------------------------------------------------------------------------
# Countersign SQLite ledger (strictly read-only)
# ---------------------------------------------------------------------------


@dataclass(frozen=True, slots=True)
class CountersignSnapshot:
    """Read-only summary of the Countersign ``entries`` ledger."""

    path: str
    available: bool
    error: str | None
    total_entries: int
    claims: int
    verdicts: int
    countersigned: int
    rejected: int
    other_kinds: tuple[tuple[str, int], ...]
    tail_id: int | None
    tail_hash: str | None

    @property
    def reject_ratio(self):
        return self.rejected / self.verdicts if self.verdicts else 0.0

    def to_dict(self):
        return {
            "path": self.path,
            "available": self.available,
            "error": self.error,
            "total_entries": self.total_entries,
            "claims": self.claims,
            "verdicts": self.verdicts,
            "countersigned": self.countersigned,
            "rejected": self.rejected,
            "other_kinds": dict(self.other_kinds),
            "tail_id": self.tail_id,
            "tail_hash": self.tail_hash,
            "reject_ratio": round(self.reject_ratio, 6),
        }

    def receipt_view(self):
        return {
            "available": self.available,
            "error": self.error,
            "total_entries": self.total_entries,
            "claims": self.claims,
            "verdicts": self.verdicts,
            "countersigned": self.countersigned,
            "rejected": self.rejected,
            "other_kinds": dict(self.other_kinds),
            "tail_id": self.tail_id,
            "tail_hash": self.tail_hash,
        }


def _empty_countersign(path, error):
    return CountersignSnapshot(
        path=str(path),
        available=False,
        error=error,
        total_entries=0,
        claims=0,
        verdicts=0,
        countersigned=0,
        rejected=0,
        other_kinds=(),
        tail_id=None,
        tail_hash=None,
    )


def open_countersign_readonly(db_path):
    """Open a SQLite ledger with ``mode=ro`` plus ``PRAGMA query_only=ON``."""

    path = Path(db_path)
    if is_secret_path(path):
        raise ProbeError(f"refusing secret-like path: {path}")
    uri = path.resolve().as_uri() + "?mode=ro"
    connection = sqlite3.connect(uri, uri=True)
    connection.execute("PRAGMA query_only=ON")
    return connection


def inspect_countersign(db_path):
    """Summarize the Countersign ledger without ever writing to it."""

    path = Path(db_path)
    if not path.exists():
        return _empty_countersign(path, "missing")
    try:
        connection = open_countersign_readonly(path)
    except sqlite3.Error as exc:
        return _empty_countersign(path, f"unreadable: {exc}")
    try:
        columns = {row[1] for row in connection.execute("PRAGMA table_info(entries)")}
        required = {"id", "kind", "verdict", "entry_hash"}
        missing = sorted(required - columns)
        if missing:
            return _empty_countersign(
                path, f"unsupported schema, missing columns: {', '.join(missing)}"
            )

        total = 0
        for (count,) in connection.execute("SELECT COUNT(*) FROM entries"):
            total = _as_int(count)

        kind_counts = {}
        for kind, count in connection.execute(
            "SELECT kind, COUNT(*) FROM entries GROUP BY kind"
        ):
            key = _as_str(kind, "unknown") or "unknown"
            kind_counts[key] = kind_counts.get(key, 0) + _as_int(count)

        verdict_counts = {}
        for verdict, count in connection.execute(
            "SELECT verdict, COUNT(*) FROM entries GROUP BY verdict"
        ):
            key = _as_str(verdict, "none") or "none"
            verdict_counts[key] = verdict_counts.get(key, 0) + _as_int(count)

        tail = connection.execute(
            "SELECT id, entry_hash FROM entries ORDER BY id DESC LIMIT 1"
        ).fetchone()
    except sqlite3.Error as exc:
        return _empty_countersign(path, f"query failed: {exc}")
    finally:
        connection.close()

    known_kinds = {"claim", "verdict"}
    return CountersignSnapshot(
        path=str(path),
        available=True,
        error=None,
        total_entries=total,
        claims=kind_counts.get("claim", 0),
        verdicts=kind_counts.get("verdict", 0),
        countersigned=verdict_counts.get("countersign", 0),
        rejected=verdict_counts.get("reject", 0),
        other_kinds=tuple(
            sorted(
                (kind, count)
                for kind, count in kind_counts.items()
                if kind not in known_kinds
            )
        ),
        tail_id=_as_optional_int(tail[0]) if tail else None,
        tail_hash=_as_str(tail[1]) or None if tail else None,
    )


# ---------------------------------------------------------------------------
# Decoy alert spool (JSONL)
# ---------------------------------------------------------------------------


@dataclass(frozen=True, slots=True)
class DecoySnapshot:
    """Summary of the tensa-decoy JSONL alert spool."""

    path: str
    available: bool
    error: str | None
    total_alerts: int
    severity_counts: tuple[tuple[str, int], ...]
    service_counts: tuple[tuple[str, int], ...]
    event_type_counts: tuple[tuple[str, int], ...]
    malformed_lines: tuple[int, ...]
    latest_timestamp: str | None
    truncated: bool

    def to_dict(self):
        return {
            "path": self.path,
            "available": self.available,
            "error": self.error,
            "total_alerts": self.total_alerts,
            "severity_counts": dict(self.severity_counts),
            "service_counts": dict(self.service_counts),
            "event_type_counts": dict(self.event_type_counts),
            "malformed_lines": list(self.malformed_lines),
            "latest_timestamp": self.latest_timestamp,
            "truncated": self.truncated,
        }

    def receipt_view(self):
        return {
            "available": self.available,
            "error": self.error,
            "total_alerts": self.total_alerts,
            "severity_counts": dict(self.severity_counts),
            "service_counts": dict(self.service_counts),
            "event_type_counts": dict(self.event_type_counts),
            "malformed_count": len(self.malformed_lines),
            "truncated": self.truncated,
        }


def _empty_decoy(path, error):
    return DecoySnapshot(
        path=str(path),
        available=False,
        error=error,
        total_alerts=0,
        severity_counts=(),
        service_counts=(),
        event_type_counts=(),
        malformed_lines=(),
        latest_timestamp=None,
        truncated=False,
    )


def inspect_decoy_alerts(path):
    """Count decoy alert severities from the bounded JSONL tail."""

    path = Path(path)
    if is_secret_path(path):
        raise ProbeError(f"refusing secret-like path: {path}")
    if not path.exists():
        return _empty_decoy(path, "missing")
    try:
        with open(path, "rb") as handle:
            handle.seek(0, 2)
            size = handle.tell()
            truncated = size > MAX_DECOY_BYTES
            handle.seek(max(0, size - MAX_DECOY_BYTES))
            blob = handle.read()
    except OSError as exc:
        return _empty_decoy(path, f"unreadable: {exc.strerror or exc}")
    if truncated:
        # Drop the partial first line of the tail window.
        blob = blob.split(b"\n", 1)[-1]
    text = blob.decode("utf-8", errors="replace")

    severity_counts = {}
    service_counts = {}
    event_counts = {}
    malformed = []
    latest = None
    total = 0
    for line_no, line in enumerate(text.splitlines(), start=1):
        if not line.strip():
            continue
        try:
            record = json.loads(line)
        except json.JSONDecodeError:
            malformed.append(line_no)
            continue
        if not isinstance(record, dict):
            malformed.append(line_no)
            continue
        total += 1
        severity = _as_str(record.get("severity"), "UNKNOWN").upper()
        severity = severity or "UNKNOWN"
        severity_counts[severity] = severity_counts.get(severity, 0) + 1
        service = _as_str(record.get("service"), "unknown") or "unknown"
        service_counts[service] = service_counts.get(service, 0) + 1
        event_type = _as_str(record.get("event_type"), "unknown") or "unknown"
        event_counts[event_type] = event_counts.get(event_type, 0) + 1
        stamp = _as_str(record.get("timestamp"))
        if stamp and (latest is None or stamp > latest):
            latest = stamp

    return DecoySnapshot(
        path=str(path),
        available=True,
        error=None,
        total_alerts=total,
        severity_counts=tuple(sorted(severity_counts.items())),
        service_counts=tuple(sorted(service_counts.items())),
        event_type_counts=tuple(sorted(event_counts.items())),
        malformed_lines=tuple(malformed),
        latest_timestamp=latest,
        truncated=truncated,
    )


# ---------------------------------------------------------------------------
# NII loopback probe (opt-in, bounded, GET only)
# ---------------------------------------------------------------------------


@dataclass(frozen=True, slots=True)
class NiiSnapshot:
    """Outcome of the opt-in NII health/alerts GET probe."""

    target: str
    reachable: bool
    error: str | None
    health: dict | None
    alerts: dict | None

    def to_dict(self):
        return {
            "target": self.target,
            "reachable": self.reachable,
            "error": self.error,
            "health": self.health,
            "alerts": self.alerts,
        }

    def receipt_view(self):
        return {
            "target": self.target,
            "reachable": self.reachable,
            "error": self.error,
            "health": self.health,
            "alerts": self.alerts,
        }


def validate_probe_target(host, port):
    """Validate a loopback, non-honeypot, non-NIM TCP target."""

    host = str(host).strip()
    if host not in LOOPBACK_HOSTS:
        raise UnsafeTargetError(
            f"probe target must be loopback, got {host!r}"
        )
    try:
        port = int(port)
    except (TypeError, ValueError):
        raise UnsafeTargetError(f"invalid port {port!r}") from None
    if not 1 <= port <= 65535:
        raise UnsafeTargetError(f"port out of range: {port}")
    if port in HONEYPOT_PORTS:
        raise UnsafeTargetError(f"refusing honeypot port {port}")
    if port == FORBIDDEN_NIM_PORT:
        raise UnsafeTargetError(f"refusing NIM proxy port {port}")
    return host, port


class _RefuseRedirects(urllib.request.HTTPRedirectHandler):
    """Refuse every redirect so a local server cannot bounce the GET away."""

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        raise urllib.request.HTTPError(
            req.full_url, code, f"redirect to {newurl!r} refused", headers, fp
        )


def _fetch_json(opener, url, timeout):
    request = urllib.request.Request(
        url, method="GET", headers={"Accept": "application/json"}
    )
    with opener.open(request, timeout=timeout) as response:
        status = getattr(response, "status", 200)
        if status != 200:
            raise ProbeError(f"{url}: HTTP {status}")
        blob = response.read(NII_MAX_RESPONSE_BYTES + 1)
    if len(blob) > NII_MAX_RESPONSE_BYTES:
        raise ProbeError(
            f"{url}: response exceeds {NII_MAX_RESPONSE_BYTES} bytes"
        )
    try:
        payload = json.loads(blob.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise ProbeError(f"{url}: invalid JSON: {exc}") from exc
    if not isinstance(payload, dict):
        raise ProbeError(f"{url}: JSON body is not an object")
    return payload


def probe_nii(host=DEFAULT_NII_HOST, port=DEFAULT_NII_PORT, timeout=DEFAULT_NII_TIMEOUT):
    """GET /api/v1/health and /api/v1/alerts from a validated loopback NII."""

    host, port = validate_probe_target(host, port)
    try:
        timeout = min(max(float(timeout), 0.1), 10.0)
    except (TypeError, ValueError):
        raise ProbeError(f"invalid timeout {timeout!r}") from None
    opener = urllib.request.build_opener(
        urllib.request.ProxyHandler({}), _RefuseRedirects()
    )
    base = f"http://{host}:{port}"
    health = None
    alerts = None
    errors = []
    for path in NII_ALLOWED_PATHS:
        try:
            payload = _fetch_json(opener, base + path, timeout)
        except (OSError, ProbeError) as exc:
            errors.append(f"{path}: {exc}")
            continue
        if path == "/api/v1/health":
            health = payload
        else:
            alerts = payload
    return NiiSnapshot(
        target=f"{host}:{port}",
        reachable=health is not None or alerts is not None,
        error="; ".join(errors) or None,
        health=health,
        alerts=alerts,
    )


# ---------------------------------------------------------------------------
# Unified posture and deterministic receipt
# ---------------------------------------------------------------------------


def _rank(posture):
    return POSTURE_ORDER.get(posture, 0)


def _escalate(current, candidate):
    return candidate if _rank(candidate) > _rank(current) else current


def compute_posture(tensa, countersign, decoy, nii):
    """Fold every evidence source into one posture plus ordered reasons."""

    posture = POSTURE_NOMINAL
    reasons = []

    def note(candidate, reason):
        nonlocal posture
        posture = _escalate(posture, candidate)
        reasons.append(f"{candidate}: {reason}")

    # TENSA SHM
    if not tensa.available:
        note(POSTURE_GUARDED, f"TENSA status unavailable ({tensa.error})")
    else:
        health = tensa.overall_health.strip().lower()
        if health in CRITICAL_WORDS:
            note(POSTURE_ELEVATED, f"TENSA overall health {tensa.overall_health}")
        elif health not in HEALTHY_WORDS:
            note(POSTURE_GUARDED, f"TENSA overall health {tensa.overall_health}")
        statuses = dict(tensa.monitor_statuses)
        failed = sum(
            count for status, count in statuses.items()
            if status.lower() in {"failed", "error"}
        )
        degraded = sum(
            count for status, count in statuses.items()
            if status.lower() in {"degraded", "warning"}
        )
        if failed:
            note(POSTURE_CRITICAL, f"{failed} TENSA monitor(s) failed")
        if degraded:
            note(POSTURE_GUARDED, f"{degraded} TENSA monitor(s) degraded")
        severity = tensa.max_finding_severity
        if severity >= 9:
            note(POSTURE_ELEVATED, f"TENSA immune finding severity {severity}")
        elif severity >= 5:
            note(POSTURE_GUARDED, f"TENSA immune finding severity {severity}")

    # Countersign ledger
    if not countersign.available:
        note(POSTURE_GUARDED, f"Countersign unavailable ({countersign.error})")
    else:
        if countersign.rejected:
            note(
                POSTURE_GUARDED,
                f"{countersign.rejected} rejected countersign verdict(s)",
            )
        if countersign.reject_ratio > 0.10:
            note(
                POSTURE_ELEVATED,
                f"countersign reject ratio {countersign.reject_ratio:.1%}",
            )

    # Decoy alert spool
    if decoy.available:
        counts = dict(decoy.severity_counts)
        critical = counts.get("CRITICAL", 0)
        high = counts.get("HIGH", 0)
        if critical >= 3:
            note(POSTURE_CRITICAL, f"{critical} decoy CRITICAL alerts")
        elif critical:
            note(POSTURE_ELEVATED, f"{critical} decoy CRITICAL alert(s)")
        if high:
            note(POSTURE_GUARDED, f"{high} decoy HIGH alert(s)")
        if decoy.malformed_lines:
            note(
                POSTURE_GUARDED,
                f"{len(decoy.malformed_lines)} malformed decoy line(s)",
            )
    elif decoy.error not in (None, "missing"):
        note(POSTURE_GUARDED, f"decoy spool unreadable ({decoy.error})")

    # NII (only present when explicitly probed)
    if nii is not None:
        if not nii.reachable:
            note(POSTURE_GUARDED, f"NII unreachable ({nii.error})")
        health = nii.health or {}
        status = _as_str(health.get("status")).lower()
        if status in CRITICAL_WORDS:
            note(POSTURE_ELEVATED, f"NII health {status}")
        elif status and status not in HEALTHY_WORDS:
            note(POSTURE_GUARDED, f"NII health {status}")
        active = _as_int((nii.alerts or {}).get("active_high_critical"))
        if active >= 1000:
            note(POSTURE_CRITICAL, f"NII {active} active high/critical alerts")
        elif active >= 100:
            note(POSTURE_ELEVATED, f"NII {active} active high/critical alerts")

    return posture, tuple(reasons)


def compute_immune_sha256(airgap, tensa, countersign, decoy, nii, posture):
    """Deterministic receipt over normalized evidence (no paths, no clocks)."""

    payload = {
        "schema_version": SCHEMA_VERSION,
        "airgap": airgap,
        "posture": posture,
        "tensa": tensa.receipt_view(),
        "countersign": countersign.receipt_view(),
        "decoy": decoy.receipt_view(),
        "nii": nii.receipt_view() if nii is not None else None,
    }
    return hashlib.sha256(_canonical_json(payload).encode("utf-8")).hexdigest()


@dataclass(frozen=True, slots=True)
class ProbeConfig:
    """Inputs for one immune sweep."""

    tensa_status: Path = DEFAULT_TENSA_STATUS
    countersign_db: Path = DEFAULT_COUNTERSIGN_DB
    decoy_alerts: Path = DEFAULT_DECOY_ALERTS
    probe_nii: bool = False
    nii_host: str = DEFAULT_NII_HOST
    nii_port: int = DEFAULT_NII_PORT
    nii_timeout: float = DEFAULT_NII_TIMEOUT


@dataclass(frozen=True, slots=True)
class ImmuneReport:
    """Complete immune sweep result."""

    airgap: bool
    tensa: TensaSnapshot
    countersign: CountersignSnapshot
    decoy: DecoySnapshot
    nii: NiiSnapshot | None
    posture: str
    reasons: tuple[str, ...]
    immune_sha256: str

    def to_dict(self):
        return {
            "schema_version": SCHEMA_VERSION,
            "generator": GENERATOR,
            "airgap": self.airgap,
            "posture": self.posture,
            "reasons": list(self.reasons),
            "tensa": self.tensa.to_dict(),
            "countersign": self.countersign.to_dict(),
            "decoy": self.decoy.to_dict(),
            "nii": self.nii.to_dict() if self.nii is not None else None,
            "immune_sha256": self.immune_sha256,
        }


def build_report(config):
    """Run one sweep and return the posture plus receipt."""

    tensa = load_tensa_status(config.tensa_status)
    countersign = inspect_countersign(config.countersign_db)
    decoy = inspect_decoy_alerts(config.decoy_alerts)
    nii = None
    if config.probe_nii:
        nii = probe_nii(config.nii_host, config.nii_port, config.nii_timeout)
    posture, reasons = compute_posture(tensa, countersign, decoy, nii)
    digest = compute_immune_sha256(
        airgap=not config.probe_nii,
        tensa=tensa,
        countersign=countersign,
        decoy=decoy,
        nii=nii,
        posture=posture,
    )
    return ImmuneReport(
        airgap=not config.probe_nii,
        tensa=tensa,
        countersign=countersign,
        decoy=decoy,
        nii=nii,
        posture=posture,
        reasons=reasons,
        immune_sha256=digest,
    )


# ---------------------------------------------------------------------------
# Rendering
# ---------------------------------------------------------------------------


def render_json(report):
    return json.dumps(report.to_dict(), indent=2, sort_keys=True)


def _row(label, value):
    return f"{label:<14} {value}"


def render_table(report):
    lines = []
    mode = "airgap" if report.airgap else "nii-probe"
    lines.append(f"Wright OSS Immune Probe [{mode}]")
    lines.append("-" * 78)

    tensa = report.tensa
    if tensa.available:
        lines.append(_row("TENSA SHM", tensa.path))
        lines.append(
            _row(
                "  health",
                f"{tensa.overall_health} "
                f"({tensa.monitor_count} monitors, "
                f"wal_seq_high={tensa.wal_seq_high})",
            )
        )
        if tensa.immune_status is not None:
            lines.append(
                _row(
                    "  immune",
                    f"{tensa.immune_status}, "
                    f"{len(tensa.immune_findings)} finding(s), "
                    f"max severity {tensa.max_finding_severity}",
                )
            )
            lines.append(
                _row(
                    "  adaptive",
                    f"stage={tensa.immune_stage} "
                    f"mode={tensa.immune_patrol_mode} "
                    f"inflammation={tensa.immune_inflammation}",
                )
            )
        statuses = ", ".join(
            f"{status}={count}" for status, count in tensa.monitor_statuses
        )
        lines.append(_row("  monitors", statuses))
    else:
        lines.append(_row("TENSA SHM", f"{tensa.path} unavailable ({tensa.error})"))

    countersign = report.countersign
    if countersign.available:
        lines.append(_row("Countersign", countersign.path))
        lines.append(
            _row(
                "  entries",
                f"{countersign.total_entries} "
                f"(claims={countersign.claims}, "
                f"verdicts={countersign.verdicts})",
            )
        )
        lines.append(
            _row(
                "  verdicts",
                f"countersign={countersign.countersigned}, "
                f"reject={countersign.rejected}, "
                f"reject_ratio={countersign.reject_ratio:.2%}",
            )
        )
        lines.append(
            _row("  tail", f"id={countersign.tail_id} hash={countersign.tail_hash}")
        )
    else:
        lines.append(
            _row("Countersign", f"{countersign.path} unavailable ({countersign.error})")
        )

    decoy = report.decoy
    if decoy.available:
        lines.append(_row("Decoy alerts", decoy.path))
        severities = ", ".join(
            f"{severity}={count}" for severity, count in decoy.severity_counts
        )
        lines.append(
            _row("  alerts", f"{decoy.total_alerts} ({severities or 'none'})")
        )
        if decoy.malformed_lines:
            lines.append(
                _row(
                    "  malformed",
                    f"{len(decoy.malformed_lines)} line(s): "
                    f"{list(decoy.malformed_lines)}",
                )
            )
    else:
        lines.append(_row("Decoy alerts", f"{decoy.path} unavailable ({decoy.error})"))

    nii = report.nii
    if nii is None:
        lines.append(_row("NII", "air-gapped (pass --probe-nii to opt in)"))
    elif nii.reachable:
        status = _as_str((nii.health or {}).get("status"), "n/a") or "n/a"
        active = (nii.alerts or {}).get("active_high_critical", "n/a")
        lines.append(
            _row(
                "NII",
                f"{nii.target} status={status} active_high_critical={active}",
            )
        )
    else:
        lines.append(_row("NII", f"{nii.target} unreachable ({nii.error})"))

    lines.append("-" * 78)
    lines.append(_row("POSTURE", report.posture))
    for reason in report.reasons:
        level, _, detail = reason.partition(": ")
        lines.append(_row(f"  {level}", detail))
    lines.append(_row("immune_sha256", report.immune_sha256))
    return "\n".join(lines)


# ---------------------------------------------------------------------------
# CLI
# ---------------------------------------------------------------------------


def build_parser():
    parser = argparse.ArgumentParser(
        prog=PROG,
        description=(
            "Unified immune probe: TENSA SHM, Countersign ledger, decoy "
            "alerts, optional loopback NII GET."
        ),
        epilog=(
            "Exit codes: 0 probe completed; 1 operational error; "
            "2 CRITICAL posture with --fail-on-critical."
        ),
    )
    parser.add_argument(
        "--tensa-status",
        type=Path,
        default=DEFAULT_TENSA_STATUS,
        help=f"TENSA SHM snapshot (default: {DEFAULT_TENSA_STATUS})",
    )
    parser.add_argument(
        "--countersign-db",
        type=Path,
        default=DEFAULT_COUNTERSIGN_DB,
        help=f"Countersign SQLite ledger (default: {DEFAULT_COUNTERSIGN_DB})",
    )
    parser.add_argument(
        "--decoy-alerts",
        type=Path,
        default=DEFAULT_DECOY_ALERTS,
        help=f"decoy alert JSONL spool (default: {DEFAULT_DECOY_ALERTS})",
    )
    parser.add_argument(
        "--airgap",
        action="store_true",
        help="force strict air-gap mode (the default unless --probe-nii)",
    )
    parser.add_argument(
        "--probe-nii",
        action="store_true",
        help="opt in to bounded GET /api/v1/health and /api/v1/alerts on NII",
    )
    parser.add_argument(
        "--nii-host",
        default=DEFAULT_NII_HOST,
        help=f"NII host, loopback only (default: {DEFAULT_NII_HOST})",
    )
    parser.add_argument(
        "--nii-port",
        type=int,
        default=DEFAULT_NII_PORT,
        help=f"NII port (default: {DEFAULT_NII_PORT})",
    )
    parser.add_argument(
        "--nii-timeout",
        type=float,
        default=DEFAULT_NII_TIMEOUT,
        help=f"NII GET timeout seconds (default: {DEFAULT_NII_TIMEOUT})",
    )
    parser.add_argument(
        "--json", action="store_true", help="emit canonical JSON instead of a table"
    )
    parser.add_argument(
        "--fail-on-critical",
        action="store_true",
        help="exit 2 when the unified posture is CRITICAL",
    )
    return parser


def main(argv=None):
    parser = build_parser()
    args = parser.parse_args(argv)
    if args.airgap and args.probe_nii:
        parser.error("--airgap conflicts with --probe-nii")

    config = ProbeConfig(
        tensa_status=args.tensa_status,
        countersign_db=args.countersign_db,
        decoy_alerts=args.decoy_alerts,
        probe_nii=args.probe_nii,
        nii_host=args.nii_host,
        nii_port=args.nii_port,
        nii_timeout=args.nii_timeout,
    )
    try:
        report = build_report(config)
    except ProbeError as exc:
        print(f"{PROG}: error: {exc}", file=sys.stderr)
        return EXIT_ERROR

    print(render_json(report) if args.json else render_table(report))
    if args.fail_on_critical and report.posture == POSTURE_CRITICAL:
        return EXIT_CRITICAL
    return EXIT_OK


if __name__ == "__main__":
    sys.exit(main())
