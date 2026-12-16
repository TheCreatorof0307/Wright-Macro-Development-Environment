#!/usr/bin/env python3
"""Wright OSS BOUND Local Tool Gateway Health & Capability Discovery Probe.

Read-only probe for the BOUND MCP tool router on PolyARCH. It parses
``GET /api/bound/health`` (backend status map) and, optionally,
``GET /api/bound/find?capability=...`` (read-only tool discovery).

Postures
--------
airgap (default)
    No socket is ever created. The report states that BOUND was not
    contacted and seals an air-gap receipt.
loopback (``--probe-loopback``)
    Issues bounded, read-only HTTP GET requests to ``127.0.0.1:8792`` only.
    Every target passes :func:`validate_bound_target`, which refuses
    non-loopback hosts, the NIM proxy port and the TENSA decoy honeypot
    ports. Redirects are never followed.

Determinism
-----------
``bound_sha256`` is the SHA-256 of the canonical JSON of the report payload
with volatile fields (latencies, durations, timestamps, uptimes) stripped.
Identical BOUND state always yields an identical receipt.

Exit codes
----------
0   Report produced (an unreachable BOUND is reported gracefully).
1   ``--strict`` was given, a loopback probe was requested and BOUND could
    not be reached.
2   Usage error, or a forbidden target (NIM port, honeypot port,
    non-loopback host).

Operator: M. Host: PolyARCH.
"""

from __future__ import annotations

import argparse
import dataclasses
import hashlib
import json
import sys
import urllib.parse
import urllib.request
from dataclasses import dataclass

SCHEMA_VERSION = "wright-oss-bound-probe-v1"
GENERATOR = "wright_oss_bound_probe.py"

AIRGAP_MODE = "airgap"
LOOPBACK_MODE = "loopback"

LOOPBACK_HOST = "127.0.0.1"
BOUND_PORT = 8792
HEALTH_PATH = "/api/bound/health"
FIND_PATH = "/api/bound/find"

FORBIDDEN_NIM_PORT = 8030
HONEYPOT_PORTS = frozenset({2222, 3307, 5433, 6380})

PROBE_TIMEOUT_S = 2.0
MAX_PROBE_BODY = 1_048_576
USER_AGENT = "wright-oss-bound-probe/1.0"

MANTA_CONTROL_BACKEND = "manta-control"

AIRGAP_POSTURE = "AIRGAP (zero sockets; BOUND is never contacted)"

# Fields that are volatile between runs and therefore never hashed.
VOLATILE_KEYS = frozenset(
    {"latency_ms", "elapsed_ms", "duration_ms", "timestamp", "uptime_s"}
)


# ---------------------------------------------------------------------------
# Dataclasses
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class BoundHealth:
    """Parsed ``/api/bound/health`` backend status map."""

    backends: tuple[tuple[str, str], ...]
    healthy: int
    degraded: int
    down: int
    total: int
    manta_control: str | None


@dataclass(frozen=True)
class BoundTool:
    """One tool discovered through ``/api/bound/find``."""

    name: str
    backend: str
    capability: str
    enabled: bool


@dataclass(frozen=True)
class BoundFind:
    """Parsed capability discovery result."""

    capability: str
    tools: tuple[BoundTool, ...]
    enabled: int
    backends: tuple[str, ...]


@dataclass(frozen=True)
class BoundProbeReport:
    """Full probe report sealed with its canonical content hash."""

    mode: str
    posture: str
    target: str | None
    reachable: bool
    requested_capability: str | None
    health: BoundHealth | None
    find: BoundFind | None
    errors: tuple[str, ...]
    bound_sha256: str


# ---------------------------------------------------------------------------
# Target guard
# ---------------------------------------------------------------------------


def _is_loopback_host(host: str) -> bool:
    """True only for ``::1`` or an IPv4 literal in ``127.0.0.0/8``."""
    if host.lower() == "::1":
        return True
    parts = host.split(".")
    if len(parts) != 4 or not all(part.isdigit() for part in parts):
        return False
    octets = [int(part) for part in parts]
    if any(octet > 255 for octet in octets):
        return False
    return octets[0] == 127


def validate_bound_target(host: str, port: int) -> tuple[str, int]:
    """Normalize a loopback target or raise ``ValueError``.

    Refuses honeypot ports, the NIM proxy port and every non-loopback host,
    so no probe can ever dial the TENSA decoy layer, the NIM proxy or a
    remote machine.
    """
    if isinstance(port, bool) or not isinstance(port, int) or not 0 < port < 65536:
        raise ValueError(f"invalid port: {port!r}")
    if port in HONEYPOT_PORTS:
        raise ValueError(f"refusing honeypot port {port} (TENSA decoy layer)")
    if port == FORBIDDEN_NIM_PORT:
        raise ValueError(f"refusing NIM proxy port {port}")
    candidate = str(host).strip()
    if candidate.startswith("[") and candidate.endswith("]"):
        candidate = candidate[1:-1]
    if candidate.lower() == "localhost":
        return LOOPBACK_HOST, port
    if not _is_loopback_host(candidate):
        raise ValueError(f"non-loopback host refused: {host!r}")
    return candidate, port


# ---------------------------------------------------------------------------
# Bounded read-only HTTP access
# ---------------------------------------------------------------------------


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    """Refuse every redirect so a probe can never leave the target."""

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


def build_bound_url(host: str, port: int, path: str) -> str:
    """Assemble an HTTP URL, bracketing IPv6 literals."""
    authority = f"[{host}]" if ":" in host else host
    return f"http://{authority}:{port}{path}"


def find_path(capability: str) -> str:
    """Encoded read-only discovery path for one capability."""
    query = urllib.parse.urlencode({"capability": capability})
    return f"{FIND_PATH}?{query}"


def fetch_json(
    host: str, port: int, path: str, timeout_s: float = PROBE_TIMEOUT_S
) -> object:
    """GET one JSON document; the target is validated before any socket."""
    host, port = validate_bound_target(host, port)
    if (
        isinstance(timeout_s, bool)
        or not isinstance(timeout_s, (int, float))
        or not timeout_s > 0
    ):
        raise ValueError(f"invalid timeout: {timeout_s!r}")
    url = build_bound_url(host, port, path)
    opener = urllib.request.build_opener(_NoRedirect())
    request = urllib.request.Request(
        url,
        headers={"User-Agent": USER_AGENT, "Accept": "application/json"},
        method="GET",
    )
    with opener.open(request, timeout=timeout_s) as response:
        body = response.read(MAX_PROBE_BODY)
    text = body.decode("utf-8", "replace")
    try:
        return json.loads(text)
    except ValueError as exc:
        raise ValueError(f"invalid JSON from {path}: {exc}") from exc


# ---------------------------------------------------------------------------
# Parsing
# ---------------------------------------------------------------------------


def parse_health(payload: object) -> BoundHealth:
    """Parse the backend status map (flat, or wrapped in ``backends``)."""
    raw = payload
    if isinstance(raw, dict) and isinstance(raw.get("backends"), dict):
        raw = raw["backends"]
    if not isinstance(raw, dict):
        raise ValueError("BOUND health payload must be a JSON object")
    entries: list[tuple[str, str]] = []
    for name in sorted(raw, key=str):
        value = raw[name]
        if isinstance(value, dict):
            status = value.get("status", value.get("health", "unknown"))
        else:
            status = value
        if not isinstance(name, str) or not isinstance(status, str):
            raise ValueError(
                "BOUND health entries must map backend names to status strings"
            )
        entries.append((name, status.strip().lower() or "unknown"))
    backends = tuple(entries)
    healthy = sum(1 for _, status in backends if status == "healthy")
    degraded = sum(1 for _, status in backends if status == "degraded")
    return BoundHealth(
        backends=backends,
        healthy=healthy,
        degraded=degraded,
        down=len(backends) - healthy - degraded,
        total=len(backends),
        manta_control=dict(backends).get(MANTA_CONTROL_BACKEND),
    )


def _entry_enabled(value: object) -> bool:
    """Interpret boolean-like JSON values without trusting truthiness."""
    if isinstance(value, str):
        return value.strip().lower() not in {"", "0", "false", "no", "off"}
    return bool(value)


def parse_find(payload: object, capability: str) -> BoundFind:
    """Project a discovery array onto stable tool metadata."""
    if not isinstance(payload, list):
        raise ValueError("BOUND find payload must be a JSON array")
    tools: list[BoundTool] = []
    for entry in payload:
        if not isinstance(entry, dict):
            raise ValueError("BOUND find entries must be JSON objects")
        name = entry.get("name")
        if not isinstance(name, str) or not name.strip():
            raise ValueError("BOUND find entry is missing a tool name")
        backend = entry.get("backend", entry.get("capability", "unknown"))
        entry_capability = entry.get("capability", backend)
        tools.append(
            BoundTool(
                name=name,
                backend=str(backend or "unknown"),
                capability=str(entry_capability or "unknown"),
                enabled=_entry_enabled(entry.get("enabled", True)),
            )
        )
    tools.sort(key=lambda tool: (tool.name, tool.backend))
    return BoundFind(
        capability=capability,
        tools=tuple(tools),
        enabled=sum(1 for tool in tools if tool.enabled),
        backends=tuple(sorted({tool.backend for tool in tools})),
    )


def describe_error(exc: BaseException) -> str:
    """Compact, secret-free error description."""
    reason = getattr(exc, "reason", None)
    detail = reason if reason is not None else exc
    return f"{exc.__class__.__name__}: {detail}"


# ---------------------------------------------------------------------------
# Probe assembly
# ---------------------------------------------------------------------------


def run_probe(
    probe_loopback: bool = False,
    host: str = LOOPBACK_HOST,
    port: int = BOUND_PORT,
    find: str | None = None,
    timeout_s: float = PROBE_TIMEOUT_S,
) -> BoundProbeReport:
    """Probe BOUND (only in loopback mode) and seal the report with a hash."""
    if not probe_loopback:
        report = BoundProbeReport(
            mode=AIRGAP_MODE,
            posture=AIRGAP_POSTURE,
            target=None,
            reachable=False,
            requested_capability=find,
            health=None,
            find=None,
            errors=(),
            bound_sha256="",
        )
        return dataclasses.replace(
            report, bound_sha256=compute_bound_sha256(report)
        )
    host, port = validate_bound_target(host, port)
    target = f"{host}:{port}"
    posture = (
        f"LOOPBACK (read-only GET {HEALTH_PATH} on {target}; "
        "NIM 8030 and TENSA decoy ports refused)"
    )
    errors: list[str] = []
    health: BoundHealth | None = None
    find_result: BoundFind | None = None
    try:
        health = parse_health(fetch_json(host, port, HEALTH_PATH, timeout_s))
    except (OSError, ValueError) as exc:
        errors.append(f"health: {describe_error(exc)}")
    if find is not None and health is not None:
        try:
            payload = fetch_json(host, port, find_path(find), timeout_s)
            find_result = parse_find(payload, find)
        except (OSError, ValueError) as exc:
            errors.append(f"find {find!r}: {describe_error(exc)}")
    report = BoundProbeReport(
        mode=LOOPBACK_MODE,
        posture=posture,
        target=target,
        reachable=health is not None,
        requested_capability=find,
        health=health,
        find=find_result,
        errors=tuple(errors),
        bound_sha256="",
    )
    return dataclasses.replace(report, bound_sha256=compute_bound_sha256(report))


# ---------------------------------------------------------------------------
# Canonical payload, hash and rendering
# ---------------------------------------------------------------------------


def report_payload(report: BoundProbeReport) -> dict[str, object]:
    """Canonical content of a report, excluding its own hash and latency."""
    health: dict[str, object] | None = None
    if report.health is not None:
        health = {
            "backends": dict(report.health.backends),
            "healthy": report.health.healthy,
            "degraded": report.health.degraded,
            "down": report.health.down,
            "total": report.health.total,
            "manta_control": report.health.manta_control,
        }
    find: dict[str, object] | None = None
    if report.find is not None:
        find = {
            "capability": report.find.capability,
            "tools": [
                dataclasses.asdict(tool) for tool in report.find.tools
            ],
            "enabled": report.find.enabled,
            "backends": list(report.find.backends),
        }
    return {
        "schema": SCHEMA_VERSION,
        "generator": GENERATOR,
        "mode": report.mode,
        "posture": report.posture,
        "target": report.target,
        "reachable": report.reachable,
        "requested_capability": report.requested_capability,
        "health": health,
        "find": find,
        "errors": list(report.errors),
    }


def strip_volatile(value: object) -> object:
    """Recursively drop volatile keys so receipts stay deterministic."""
    if isinstance(value, dict):
        return {
            key: strip_volatile(item)
            for key, item in value.items()
            if key not in VOLATILE_KEYS
        }
    if isinstance(value, (list, tuple)):
        return [strip_volatile(item) for item in value]
    return value


def canonical_json(payload: object) -> str:
    """Stable JSON encoding used for hashing."""
    return json.dumps(
        payload, sort_keys=True, separators=(",", ":"), ensure_ascii=True
    )


def hash_payload(payload: object) -> str:
    """SHA-256 over canonical JSON with volatile fields stripped."""
    return hashlib.sha256(
        canonical_json(strip_volatile(payload)).encode("utf-8")
    ).hexdigest()


def compute_bound_sha256(report: BoundProbeReport) -> str:
    """Seal a report: content hash that excludes volatile fields."""
    return hash_payload(report_payload(report))


def render_json(report: BoundProbeReport) -> str:
    """Deterministic, sorted JSON rendering with a trailing newline."""
    payload = report_payload(report)
    payload["bound_sha256"] = report.bound_sha256
    return json.dumps(payload, indent=2, sort_keys=True) + "\n"


def format_text_report(report: BoundProbeReport) -> str:
    """Institutional plain-text tables (no emojis, no color)."""
    lines = [
        "Wright OSS BOUND Local Tool Gateway Probe",
        f"mode: {report.mode}",
        f"posture: {report.posture}",
        f"target: {report.target if report.target else '-'}",
        "",
    ]
    if report.health is None:
        if report.mode == AIRGAP_MODE:
            lines.append(
                "air-gap: BOUND was not contacted; "
                "pass --probe-loopback for read-only GET probes."
            )
        else:
            lines.append("BOUND: UNREACHABLE")
    else:
        health = report.health
        lines.append(
            f"BACKENDS  {health.total} total, {health.healthy} healthy, "
            f"{health.degraded} degraded, {health.down} down"
        )
        rows: list[tuple[str, ...]] = [("STATUS", "BACKEND")]
        rows.extend(
            (status.upper(), name) for name, status in health.backends
        )
        widths = [max(len(row[index]) for row in rows) for index in range(2)]
        for row in rows:
            lines.append(
                f"{row[0].ljust(widths[0])}  {row[1].ljust(widths[1])}".rstrip()
            )
        lines.append("")
        lines.append(f"manta-control: {health.manta_control or 'absent'}")
    if report.requested_capability is not None:
        lines.append("")
        if report.find is None:
            lines.append(
                f"CAPABILITY FIND: {report.requested_capability} "
                "(not performed)"
            )
        else:
            found = report.find
            lines.append(
                f"CAPABILITY FIND: {found.capability}  "
                f"({len(found.tools)} tools, {found.enabled} enabled)"
            )
            tool_rows: list[tuple[str, ...]] = [("TOOL", "BACKEND", "ENABLED")]
            tool_rows.extend(
                (tool.name, tool.backend, "yes" if tool.enabled else "no")
                for tool in found.tools
            )
            tool_widths = [
                max(len(row[index]) for row in tool_rows)
                for index in range(3)
            ]
            for row in tool_rows:
                cells = [
                    row[index].ljust(tool_widths[index])
                    for index in range(3)
                ]
                lines.append("  ".join(cells).rstrip())
            joined = ", ".join(found.backends) if found.backends else "-"
            lines.append(f"backends: {joined}")
    if report.errors:
        lines.append("")
        lines.append("ERRORS")
        lines.extend(f"  {error}" for error in report.errors)
    lines.append("")
    lines.append(f"bound_sha256: {report.bound_sha256}")
    return "\n".join(lines)


# ---------------------------------------------------------------------------
# CLI
# ---------------------------------------------------------------------------


def build_parser() -> argparse.ArgumentParser:
    """Command line interface for the BOUND probe."""
    parser = argparse.ArgumentParser(
        prog="wright_oss_bound_probe",
        description=(
            "Wright OSS BOUND Local Tool Gateway health and capability "
            "discovery probe. Air-gap by default: zero sockets."
        ),
    )
    posture = parser.add_mutually_exclusive_group()
    posture.add_argument(
        "--airgap",
        action="store_true",
        help="strict air-gap: no socket is created (default)",
    )
    posture.add_argument(
        "--probe-loopback",
        action="store_true",
        help=(
            "enable read-only GET probes against 127.0.0.1:8792 "
            "(health and optional capability discovery)"
        ),
    )
    parser.add_argument(
        "--host",
        default=LOOPBACK_HOST,
        help="loopback host to probe (default: 127.0.0.1)",
    )
    parser.add_argument(
        "--port",
        type=int,
        default=BOUND_PORT,
        help=f"BOUND port to probe (default: {BOUND_PORT})",
    )
    parser.add_argument(
        "--find",
        metavar="CAPABILITY",
        default=None,
        help="also discover tools for one capability (read-only GET)",
    )
    parser.add_argument(
        "--timeout",
        type=float,
        default=PROBE_TIMEOUT_S,
        help=f"per-request timeout in seconds (default: {PROBE_TIMEOUT_S})",
    )
    parser.add_argument(
        "--json",
        action="store_true",
        help="emit deterministic JSON with bound_sha256 instead of tables",
    )
    parser.add_argument(
        "--strict",
        action="store_true",
        help="exit 1 when a requested loopback probe cannot reach BOUND",
    )
    return parser


def main(argv: list[str] | None = None) -> int:
    """Entry point; returns the process exit code."""
    args = build_parser().parse_args(argv)
    try:
        report = run_probe(
            probe_loopback=args.probe_loopback,
            host=args.host,
            port=args.port,
            find=args.find,
            timeout_s=args.timeout,
        )
    except ValueError as exc:
        sys.stderr.write(f"wright_oss_bound_probe: {exc}\n")
        return 2
    if args.json:
        sys.stdout.write(render_json(report))
    else:
        sys.stdout.write(format_text_report(report))
        sys.stdout.write("\n")
    if args.strict and args.probe_loopback and not report.reachable:
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
