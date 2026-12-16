#!/usr/bin/env python3
"""Wright OSS v5.0 paradigm attestation and benchmark harness.

Stdlib-only (no third-party packages) attestation of the four pillars of the
Wright Operational Super System paradigm:

1. Sovereign Micro-IPC & Workspace Footprint: release ``wright-kerneld`` and
   ``wright-ui`` ELF presence, streamed SHA-256 and footprint bytes, plus an
   optional bounded ``--socket`` ping that reuses the MessagePack framing of
   ``wright_oss_bench`` (skipped gracefully when the socket, its session token
   or the sibling module is absent).
2. Native Cognitive Loop (Konektika SEI): bounded ``--samples`` HTTP samples
   against ``127.0.0.1:8767/api/health``, ``127.0.0.1:8767/api/nlg/health``
   (recording KRE-first routing evidence), ``127.0.0.1:8766/health`` and
   ``127.0.0.1:9111/health``, summarized with Kahan compensated mean and exact
   p50/p95/p99 milliseconds.
3. Active Immune & Tool Mesh: read-only TENSA status snapshot
   (``/dev/shm/tensa-status.json``), a census of ``~/.qwen/countersign.db``
   opened through the SQLite URI ``?mode=ro`` with ``PRAGMA query_only=ON``,
   and, in live mode only, a bounded BOUND gateway probe on ``127.0.0.1:8792``.
4. Cgroup v2 Lane-B Containment: with ``--with-cgroup``, three bounded
   ``systemd-run --user --scope -p CPUQuota=50% -p MemoryHigh=128M`` launches
   summarized with Kahan mean and exact percentiles; with ``--with-qemu``
   (never implied) a strictly read-only QEMU boot probe of the wright-oss
   kernel with a throwaway ``/tmp`` initrd.

Default mode is ``--airgap``: zero sockets are opened and only local
deterministic artifact, Kahan and policy checks run. ``--live`` opts into the
bounded loopback probes. NIM (``:8030``), the TENSA decoy honeypots
(``:2222``, ``:3307``, ``:5433``, ``:6380``) and every non-loopback host are
refused before a socket is created.

``attestation_sha256`` is a deterministic receipt over the paradigm
configuration, artifact hashes and pillar evidence identities. Volatile
observations (timestamps, latencies, live counters) are excluded, so an
unchanged paradigm state always yields the same attestation.

Exit codes: 0 report emitted, 1 strict mode with a non-ok pillar, 2 usage.
"""

import argparse
import hashlib
import json
import os
import sqlite3
import subprocess
import time
import urllib.request
from dataclasses import dataclass, replace
from pathlib import Path

TOOL_NAME = "wright_oss_paradigm_bench"
TOOL_VERSION = "5.0.0"
USER_AGENT = f"{TOOL_NAME}/{TOOL_VERSION}"

LOOPBACK_HOST = "127.0.0.1"
NIM_PORT = 8030
HONEYPOT_PORTS = (2222, 3307, 5433, 6380)
FORBIDDEN_PORTS = tuple(sorted((NIM_PORT, *HONEYPOT_PORTS)))

PROBE_TIMEOUT_S = 2.0
MAX_PROBE_BODY = 64 * 1024
DEFAULT_SAMPLES = 5
MAX_SAMPLES = 50

MODE_AIRGAP = "airgap"
MODE_LIVE = "live"

STATUS_OK = "ok"
STATUS_DEGRADED = "degraded"
STATUS_MISSING = "missing"
STATUS_SKIPPED = "skipped"

KAHAN_VALUES = (1e16, 1.0, -1e16)
KAHAN_EXACT = 1.0

ELF_MAGIC = b"\x7fELF"
HASH_CHUNK_SIZE = 1024 * 1024
MAX_STATUS_BYTES = 4 * 1024 * 1024

CGROUP_PROPERTIES = ("CPUQuota=50%", "MemoryHigh=128M")
CGROUP_RUNS = 3
CGROUP_TIMEOUT_S = 10.0

QEMU_KERNEL = Path("/home/kira0/wright-oss/build/wright-oss.elf")
QEMU_BOOT_TIMEOUT_S = 20.0
QEMU_WORK_ROOT = Path("/tmp/opencode")

TENSA_STATUS_PATH = Path("/dev/shm/tensa-status.json")
COUNTERSIGN_DB_PATH = Path.home() / ".qwen" / "countersign.db"

DEFAULT_KONEKTIKA_TARGETS = (
    ("konektika-health", "127.0.0.1", 8767, "/api/health"),
    ("konektika-nlg-health", "127.0.0.1", 8767, "/api/nlg/health"),
    ("governance-proxy", "127.0.0.1", 8766, "/health"),
    ("kre-health", "127.0.0.1", 9111, "/health"),
)
DEFAULT_BOUND_TARGET = ("bound-health", "127.0.0.1", 8792, "/api/bound/health")

PILLAR_NAMES = {
    1: "Sovereign Micro-IPC & Workspace Footprint",
    2: "Native Cognitive Loop - Konektika SEI",
    3: "Active Immune & Tool Mesh",
    4: "Cgroup v2 Lane-B Containment",
}


# ---------------------------------------------------------------------------
# Kahan compensated statistics and exact percentiles
# ---------------------------------------------------------------------------


def kahan_sum(values) -> float:
    """Compensated summation on f64 (Kahan-Babuska-Neumaier recurrence).

    The plain Kahan recurrence loses its running error when a large positive
    and a large negative term cancel ([1e16, 1.0, -1e16] collapses to 0.0).
    Neumaier's branch keeps that error in the compensation term, recovering
    the exact 1.0 at the same O(n) single-pass cost.
    """
    total = 0.0
    compensation = 0.0
    for value in values:
        value = float(value)
        t = total + value
        if abs(total) >= abs(value):
            compensation += (total - t) + value
        else:
            compensation += (value - t) + total
        total = t
    return total + compensation


def naive_sum(values) -> float:
    """Plain left-to-right f64 summation used only as a precision reference."""
    total = 0.0
    for value in values:
        total += float(value)
    return total


def kahan_mean(values) -> float:
    """Mean over a Kahan-compensated sum (never naive accumulation)."""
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


def summarize_ms(values) -> dict:
    """Kahan mean plus exact p50/p95/p99 over millisecond samples."""
    samples = [float(value) for value in values]
    if not samples:
        raise ValueError("cannot summarize zero samples")
    return {
        "samples": len(samples),
        "min_ms": round(min(samples), 3),
        "max_ms": round(max(samples), 3),
        "mean_ms": round(kahan_mean(samples), 3),
        "p50_ms": round(exact_percentile(samples, 50.0), 3),
        "p95_ms": round(exact_percentile(samples, 95.0), 3),
        "p99_ms": round(exact_percentile(samples, 99.0), 3),
    }


def kahan_precision_check() -> dict:
    """Deterministic Kahan self-check: [1e16, 1.0, -1e16] must recover 1.0."""
    kahan = kahan_sum(KAHAN_VALUES)
    naive = naive_sum(KAHAN_VALUES)
    return {
        "values": list(KAHAN_VALUES),
        "exact": KAHAN_EXACT,
        "kahan_sum": kahan,
        "naive_sum": naive,
        "ok": kahan == KAHAN_EXACT,
    }


# ---------------------------------------------------------------------------
# Loopback policy guard and bounded HTTP probing
# ---------------------------------------------------------------------------


def validate_loopback_target(host: str, port: int) -> tuple[str, int]:
    """Normalize a loopback target or raise ``ValueError``.

    Refuses the NIM proxy port, the TENSA decoy honeypot ports and every
    non-loopback host before any socket is created.
    """
    if isinstance(port, bool) or not isinstance(port, int) or not 0 < port < 65536:
        raise ValueError(f"invalid port: {port!r}")
    if port in FORBIDDEN_PORTS:
        raise ValueError(
            f"refusing forbidden port {port} (NIM proxy or TENSA decoy honeypot)"
        )
    candidate = host.strip()
    if candidate.startswith("[") and candidate.endswith("]"):
        candidate = candidate[1:-1]
    if candidate == "localhost":
        return LOOPBACK_HOST, port
    if candidate == LOOPBACK_HOST:
        return LOOPBACK_HOST, port
    if candidate == "::1":
        return "::1", port
    raise ValueError(f"non-loopback host refused: {host!r}")


def _url_host(host: str) -> str:
    return f"[{host}]" if ":" in host else host


@dataclass(frozen=True)
class HttpProbe:
    """One bounded HTTP GET observation."""

    label: str
    endpoint: str
    ok: bool
    status: int | None
    latency_ms: float
    detail: str
    body_sha256: str | None
    payload_status: str | None
    evidence: dict

    def to_dict(self) -> dict:
        return {
            "label": self.label,
            "endpoint": self.endpoint,
            "ok": self.ok,
            "status": self.status,
            "latency_ms": round(self.latency_ms, 3),
            "detail": self.detail,
            "body_sha256": self.body_sha256,
            "payload_status": self.payload_status,
            "evidence": self.evidence,
        }


def _payload_status(payload) -> str | None:
    if isinstance(payload, dict):
        for key in ("status", "health", "state", "result"):
            value = payload.get(key)
            if isinstance(value, str) and value.strip():
                return value.strip()
    return None


def http_probe(
    label: str,
    host: str,
    port: int,
    path: str,
    timeout_s: float = PROBE_TIMEOUT_S,
    evidence_hook=None,
) -> HttpProbe:
    """Bounded read-only HTTP GET; the target policy guard runs first."""
    host, port = validate_loopback_target(host, port)
    endpoint = f"{host}:{port}{path}"
    url = f"http://{_url_host(host)}:{port}{path}"
    request = urllib.request.Request(
        url,
        headers={"User-Agent": USER_AGENT, "Accept": "application/json"},
        method="GET",
    )
    started = time.perf_counter()
    status: int | None = None
    body = b""
    failure = ""
    try:
        with urllib.request.urlopen(request, timeout=timeout_s) as response:
            body = response.read(MAX_PROBE_BODY)
            status = int(getattr(response, "status", 200))
    except OSError as exc:
        code = getattr(exc, "code", None)
        status = code if isinstance(code, int) else None
        read = getattr(exc, "read", None)
        if callable(read):
            try:
                body = read(MAX_PROBE_BODY) or b""
            except OSError:
                body = b""
        failure = f"{exc.__class__.__name__}: {exc}"
    latency_ms = (time.perf_counter() - started) * 1000.0

    payload = None
    if body:
        try:
            payload = json.loads(body)
        except ValueError:
            payload = None
    evidence = {}
    if evidence_hook is not None and payload is not None:
        evidence = evidence_hook(payload)

    ok = status is not None and 200 <= status < 300
    payload_status = _payload_status(payload)
    if ok:
        detail = f"HTTP {status}"
        if payload_status:
            detail += f" status={payload_status}"
    else:
        detail = f"HTTP {status}" if status is not None else "unreachable"
        if failure:
            detail += f" ({failure})"
    return HttpProbe(
        label=label,
        endpoint=endpoint,
        ok=ok,
        status=status,
        latency_ms=latency_ms,
        detail=detail,
        body_sha256=hashlib.sha256(body).hexdigest() if body else None,
        payload_status=payload_status,
        evidence=evidence,
    )


def _kre_evidence(payload) -> dict:
    """KRE-first routing evidence extracted from the NLG health payload.

    ``kre_first`` is True when the payload exposes a healthy ``kre`` backend
    (the routing engine fronting the model backends), False when KRE is
    exposed but unhealthy, and absent when the payload carries no KRE
    evidence. The declared priority order is recorded verbatim.
    """
    if not isinstance(payload, dict):
        return {}
    evidence: dict = {}
    backends = payload.get("backends")
    healthy: dict = {}
    if isinstance(backends, list):
        for entry in backends:
            if isinstance(entry, dict) and isinstance(entry.get("name"), str):
                healthy[entry["name"]] = bool(entry.get("healthy"))
        evidence["backends"] = sorted(healthy)
        evidence["backend_healthy"] = healthy
        if "kre" in healthy:
            evidence["kre_first"] = healthy["kre"]
    priority = payload.get("priority")
    if isinstance(priority, list):
        evidence["priority"] = [item for item in priority if isinstance(item, str)]
    return evidence


def _bound_evidence(payload) -> dict:
    """Backend state census from the BOUND gateway health payload."""
    if not isinstance(payload, dict):
        return {}
    states: dict = {}
    for name, state in payload.items():
        if isinstance(name, str) and isinstance(state, str):
            states.setdefault(state, []).append(name)
    return {
        "backends": sum(len(names) for names in states.values()),
        "healthy": len(states.get("healthy", [])),
        "degraded": len(states.get("degraded", [])),
        "down": len(states.get("down", [])),
        "down_backends": sorted(states.get("down", [])),
        "state_names": sorted(states),
    }


# ---------------------------------------------------------------------------
# Artifact attestation (ELF presence, SHA-256, footprint)
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class ArtifactAttestation:
    """One release ELF attested without following a symlink at hash time."""

    name: str
    path: str | None
    resolved: str | None
    exists: bool
    executable: bool
    elf: bool
    size_bytes: int | None
    sha256: str | None
    error: str | None

    def to_dict(self) -> dict:
        return {
            "name": self.name,
            "path": self.path,
            "resolved": self.resolved,
            "exists": self.exists,
            "executable": self.executable,
            "elf": self.elf,
            "size_bytes": self.size_bytes,
            "sha256": self.sha256,
            "error": self.error,
        }

    def receipt_view(self) -> dict:
        return {
            "name": self.name,
            "sha256": self.sha256,
            "elf": self.elf,
            "size_bytes": self.size_bytes,
        }


def _hash_elf(path: Path) -> tuple[bool, int, str]:
    """Single-pass ELF magic check plus streamed SHA-256 (O_NOFOLLOW)."""
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_CLOEXEC", 0)
    descriptor = os.open(path, flags)
    try:
        digest = hashlib.sha256()
        size = 0
        magic = b""
        with os.fdopen(descriptor, "rb") as handle:
            descriptor = -1
            while chunk := handle.read(HASH_CHUNK_SIZE):
                if len(magic) < len(ELF_MAGIC):
                    magic += chunk[: len(ELF_MAGIC) - len(magic)]
                digest.update(chunk)
                size += len(chunk)
        return magic == ELF_MAGIC, size, digest.hexdigest()
    finally:
        if descriptor >= 0:
            os.close(descriptor)


def inspect_elf_artifact(name: str, candidates) -> ArtifactAttestation:
    """Attest the first existing release ELF among the candidate paths."""
    searched = [str(candidate) for candidate in candidates]
    for candidate in candidates:
        path = Path(candidate)
        try:
            resolved = path.resolve(strict=True)
        except OSError:
            continue
        if not resolved.is_file():
            continue
        try:
            elf, size, digest = _hash_elf(resolved)
        except OSError as exc:
            return ArtifactAttestation(
                name=name,
                path=str(path),
                resolved=str(resolved),
                exists=True,
                executable=False,
                elf=False,
                size_bytes=None,
                sha256=None,
                error=f"unreadable: {exc.strerror or exc}",
            )
        return ArtifactAttestation(
            name=name,
            path=str(path),
            resolved=str(resolved),
            exists=True,
            executable=os.access(resolved, os.X_OK),
            elf=elf,
            size_bytes=size,
            sha256=digest,
            error=None if elf else "not an ELF image",
        )
    return ArtifactAttestation(
        name=name,
        path=None,
        resolved=None,
        exists=False,
        executable=False,
        elf=False,
        size_bytes=None,
        sha256=None,
        error="not found; searched: " + ", ".join(searched),
    )


def default_artifact_candidates() -> tuple:
    """Release ELF locations, mirroring the Wright OSS doctor search order."""

    def env_candidate(variable: str) -> tuple:
        value = os.environ.get(variable, "").strip()
        return (Path(value),) if value else ()

    return (
        (
            "wright-kerneld",
            (
                *env_candidate("WRIGHT_KERNELD"),
                Path("/opt/wright-oss/wright-kerneld"),
                Path("/mnt/kira1/build/cargo/release/wright-kerneld"),
                Path("/mnt/kira1/build/wright-sde/cmake/wright-kerneld"),
            ),
        ),
        (
            "wright-ui",
            (
                *env_candidate("WRIGHT_UI"),
                Path("/opt/wright-oss/wright-ui"),
                Path("/mnt/kira1/build/wright-sde/cmake/wright-ui"),
            ),
        ),
    )


# ---------------------------------------------------------------------------
# Optional sovereign socket ping (reuses wright_oss_bench framing)
# ---------------------------------------------------------------------------


def _load_wire_module():
    try:
        import wright_oss_bench  # noqa: PLC0415 - optional first-party sibling
    except ImportError:
        return None
    return wright_oss_bench


def _load_socket_module():
    try:
        import socket  # noqa: PLC0415 - needed only for the optional UDS ping
    except ImportError:
        return None
    return socket


@dataclass(frozen=True)
class SocketPing:
    """Bounded UDS ping result; skipped gracefully when anything is absent."""

    requested: str
    available: bool
    reason: str | None
    latency_ms: dict | None
    responses_ok: int
    responses_failed: int

    def to_dict(self) -> dict:
        return {
            "requested": self.requested,
            "available": self.available,
            "reason": self.reason,
            "latency_ms": self.latency_ms,
            "responses_ok": self.responses_ok,
            "responses_failed": self.responses_failed,
        }

    def receipt_view(self) -> dict:
        return {"requested": self.requested}


def probe_socket_ping(
    socket_path,
    iterations: int = 5,
    wire_loader=None,
    socket_loader=None,
) -> SocketPing:
    """Ping ``wright-kerneld`` over UDS with the bench wire framing."""
    requested = str(socket_path) if socket_path else ""
    if not requested:
        return SocketPing("", False, "no --socket requested", None, 0, 0)
    path = Path(requested)
    if not path.exists():
        return SocketPing(requested, False, "socket absent", None, 0, 0)
    socket_module = (socket_loader or _load_socket_module)()
    wire = (wire_loader or _load_wire_module)()
    if socket_module is None or wire is None:
        return SocketPing(
            requested, False, "wire framing module unavailable", None, 0, 0
        )
    try:
        token = wire.read_session_token(path)
    except (wire.TokenError, OSError) as exc:
        return SocketPing(
            requested,
            False,
            f"session token unavailable: {exc.__class__.__name__}",
            None,
            0,
            0,
        )
    samples = []
    responses_ok = 0
    responses_failed = 0
    for _ in range(iterations):
        client = socket_module.socket(
            socket_module.AF_UNIX, socket_module.SOCK_STREAM
        )
        started = time.perf_counter()
        try:
            client.settimeout(PROBE_TIMEOUT_S)
            client.connect(requested)
            wire.send_frame(client, wire.build_rpc_request("ping", token))
            reply = wire.recv_frame(client)
        except OSError:
            responses_failed += 1
            continue
        finally:
            client.close()
        samples.append((time.perf_counter() - started) * 1000.0)
        if isinstance(reply, wire.MsgMap) and reply.get("ok") is True:
            responses_ok += 1
        else:
            responses_failed += 1
    if not samples:
        return SocketPing(
            requested, False, "no successful round-trip", None,
            responses_ok, responses_failed,
        )
    return SocketPing(
        requested,
        True,
        None,
        summarize_ms(samples),
        responses_ok,
        responses_failed,
    )


# ---------------------------------------------------------------------------
# Pillar 1 -- Sovereign Micro-IPC & Workspace Footprint
# ---------------------------------------------------------------------------


def run_pillar1(config) -> "Pillar":
    artifacts = [
        inspect_elf_artifact(name, candidates)
        for name, candidates in config.artifact_candidates
    ]
    if config.mode == MODE_LIVE:
        socket_ping = probe_socket_ping(config.socket_path, config.socket_iterations)
    else:
        socket_ping = SocketPing(
            str(config.socket_path) if config.socket_path else "",
            False,
            "airgap mode: no sockets opened",
            None,
            0,
            0,
        )
    attested = [artifact for artifact in artifacts if artifact.exists and artifact.elf]
    if len(attested) == len(artifacts):
        status = STATUS_OK
    elif attested:
        status = STATUS_DEGRADED
    else:
        status = STATUS_MISSING
    footprint = sum(artifact.size_bytes or 0 for artifact in artifacts)
    detail = f"{len(attested)}/{len(artifacts)} release ELFs attested"
    if socket_ping.requested:
        detail += f"; socket ping {'ok' if socket_ping.available else 'skipped'}"
    return Pillar(
        id=1,
        name=PILLAR_NAMES[1],
        status=status,
        detail=detail,
        receipt={
            "artifacts": [artifact.receipt_view() for artifact in artifacts],
            "socket": socket_ping.receipt_view(),
        },
        observations={
            "artifacts": [artifact.to_dict() for artifact in artifacts],
            "footprint_bytes": footprint,
            "socket_ping": socket_ping.to_dict(),
        },
    )


# ---------------------------------------------------------------------------
# Pillar 2 -- Native Cognitive Loop (Konektika SEI)
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class Pillar:
    """One paradigm pillar: verdict plus stable receipt and observations."""

    id: int
    name: str
    status: str
    detail: str
    receipt: dict
    observations: dict

    def to_dict(self) -> dict:
        return {
            "id": self.id,
            "name": self.name,
            "status": self.status,
            "detail": self.detail,
            "receipt": self.receipt,
            "observations": self.observations,
        }


def skipped_pillar(pillar_id: int, reason: str) -> Pillar:
    return Pillar(
        id=pillar_id,
        name=PILLAR_NAMES[pillar_id],
        status=STATUS_SKIPPED,
        detail=reason,
        receipt={"skipped": reason},
        observations={},
    )


def probe_konektika_loop(targets, samples: int, timeout_s: float) -> dict:
    """Bounded sampling of every Konektika loop endpoint with Kahan stats."""
    endpoints = []
    all_latencies = []
    responses_ok = 0
    responses_failed = 0
    for label, host, port, path in targets:
        hook = _kre_evidence if path.endswith("/nlg/health") else None
        probes = [
            http_probe(label, host, port, path, timeout_s, evidence_hook=hook)
            for _ in range(samples)
        ]
        latencies = [probe.latency_ms for probe in probes if probe.ok]
        failed = samples - len(latencies)
        responses_ok += len(latencies)
        responses_failed += failed
        all_latencies.extend(latencies)
        payload_status = None
        body_sha256 = None
        evidence: dict = {}
        for probe in probes:
            if probe.ok:
                payload_status = probe.payload_status or payload_status
                body_sha256 = probe.body_sha256 or body_sha256
                if probe.evidence:
                    evidence = probe.evidence
        endpoints.append(
            {
                "label": label,
                "endpoint": f"{host}:{port}{path}",
                "responses_ok": len(latencies),
                "responses_failed": failed,
                "latency_ms": summarize_ms(latencies) if latencies else None,
                "payload_status": payload_status,
                "body_sha256": body_sha256,
                "evidence": evidence,
            }
        )
    return {
        "endpoints": endpoints,
        "responses_ok": responses_ok,
        "responses_failed": responses_failed,
        "overall_ms": summarize_ms(all_latencies) if all_latencies else None,
    }


def _kre_first_verdict(loop: dict) -> bool | None:
    for endpoint in loop["endpoints"]:
        if endpoint["label"] == "konektika-nlg-health":
            evidence = endpoint["evidence"]
            if "kre_first" in evidence:
                return bool(evidence["kre_first"])
    return None


def run_pillar2(config) -> Pillar:
    loop = probe_konektika_loop(
        config.konektika_targets, config.samples, config.timeout_s
    )
    kre_first = _kre_first_verdict(loop)
    if loop["responses_failed"] == 0 and kre_first is not False:
        status = STATUS_OK
    elif loop["responses_ok"]:
        status = STATUS_DEGRADED
    else:
        status = STATUS_MISSING
    routing = {True: "KRE-first", False: "KRE unhealthy", None: "unverified"}[
        kre_first
    ]
    detail = (
        f"{len(loop['endpoints'])} endpoints, "
        f"{loop['responses_ok']}/{loop['responses_ok'] + loop['responses_failed']} "
        f"responses ok, routing={routing}"
    )
    if status == STATUS_DEGRADED and kre_first is False:
        detail += " (NLG payload exposes an unhealthy kre backend)"
    return Pillar(
        id=2,
        name=PILLAR_NAMES[2],
        status=status,
        detail=detail,
        receipt={
            "samples": config.samples,
            "endpoints": [
                f"{host}:{port}{path}"
                for _label, host, port, path in config.konektika_targets
            ],
        },
        observations=loop,
    )


# ---------------------------------------------------------------------------
# Pillar 3 -- Active Immune & Tool Mesh
# ---------------------------------------------------------------------------


def read_tensa_status(path) -> dict:
    """Read-only TENSA shared-memory snapshot (never written, never followed)."""
    result = {
        "path": str(path),
        "available": False,
        "error": None,
        "size_bytes": None,
        "sha256": None,
        "overall_health": None,
        "seq_no": None,
        "monitor_count": None,
        "wal_chain_tail_hex": None,
    }
    target = Path(path)
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_CLOEXEC", 0)
    try:
        descriptor = os.open(target, flags)
    except OSError as exc:
        result["error"] = f"unavailable: {exc.strerror or exc}"
        return result
    try:
        with os.fdopen(descriptor, "rb") as handle:
            raw = handle.read(MAX_STATUS_BYTES + 1)
    except OSError as exc:
        result["error"] = f"unreadable: {exc.strerror or exc}"
        return result
    if len(raw) > MAX_STATUS_BYTES:
        result["error"] = f"oversized snapshot (>{MAX_STATUS_BYTES} bytes)"
        return result
    try:
        payload = json.loads(raw)
    except ValueError as exc:
        result["error"] = f"malformed JSON: {exc}"
        return result
    if not isinstance(payload, dict):
        result["error"] = "snapshot is not a JSON object"
        return result
    monitors = payload.get("monitors")
    result.update(
        available=True,
        size_bytes=len(raw),
        sha256=hashlib.sha256(raw).hexdigest(),
        overall_health=payload.get("overall_health"),
        seq_no=payload.get("seq_no"),
        monitor_count=len(monitors) if isinstance(monitors, (dict, list)) else None,
        wal_chain_tail_hex=payload.get("wal_chain_tail_hex"),
    )
    return result


def open_countersign_readonly(db_path):
    """Open the Countersign ledger with ``mode=ro`` plus ``PRAGMA query_only=ON``."""
    uri = Path(db_path).resolve().as_uri() + "?mode=ro"
    connection = sqlite3.connect(uri, uri=True)
    connection.execute("PRAGMA query_only=ON")
    return connection


def census_countersign(db_path) -> dict:
    """Row census of every Countersign table without ever writing."""
    result = {
        "path": str(db_path),
        "available": False,
        "error": None,
        "query_only": None,
        "journal_mode": None,
        "tables": {},
        "entries": None,
    }
    target = Path(db_path)
    if not target.is_file():
        result["error"] = "missing"
        return result
    try:
        connection = open_countersign_readonly(target)
    except sqlite3.Error as exc:
        result["error"] = f"unreadable: {exc}"
        return result
    try:
        query_only = connection.execute("PRAGMA query_only").fetchone()
        journal_mode = connection.execute("PRAGMA journal_mode").fetchone()
        tables = [
            row[0]
            for row in connection.execute(
                "SELECT name FROM sqlite_master WHERE type='table' ORDER BY name"
            )
        ]
        counts = {}
        for table in tables:
            quoted = '"' + str(table).replace('"', '""') + '"'
            row = connection.execute(f"SELECT COUNT(*) FROM {quoted}").fetchone()
            counts[str(table)] = int(row[0]) if row else 0
        result.update(
            available=True,
            query_only=bool(query_only[0]) if query_only else None,
            journal_mode=str(journal_mode[0]) if journal_mode else None,
            tables=counts,
            entries=counts.get("entries"),
        )
    except sqlite3.Error as exc:
        result["error"] = f"query failed: {exc}"
    finally:
        connection.close()
    return result


def run_pillar3(config) -> Pillar:
    tensa = read_tensa_status(config.tensa_status)
    countersign = census_countersign(config.countersign_db)
    bound = None
    if config.mode == MODE_LIVE:
        label, host, port, path = config.bound_target
        bound = http_probe(
            label, host, port, path, config.timeout_s, evidence_hook=_bound_evidence
        ).to_dict()
    available = [tensa["available"], countersign["available"]]
    if all(available):
        status = STATUS_OK
    elif any(available):
        status = STATUS_DEGRADED
    else:
        status = STATUS_MISSING
    if bound is not None and not bound["ok"]:
        status = STATUS_DEGRADED if status == STATUS_OK else status
    detail_parts = []
    detail_parts.append(
        "tensa=" + ("ok" if tensa["available"] else str(tensa["error"]))
    )
    if countersign["available"]:
        detail_parts.append(f"countersign entries={countersign['entries']}")
    else:
        detail_parts.append(f"countersign={countersign['error']}")
    if bound is not None:
        detail_parts.append(
            "bound=" + ("ok" if bound["ok"] else bound["detail"])
        )
    return Pillar(
        id=3,
        name=PILLAR_NAMES[3],
        status=status,
        detail="; ".join(detail_parts),
        receipt={
            "tensa_status": str(config.tensa_status),
            "countersign_db": str(config.countersign_db),
            "bound_target": (
                f"{config.bound_target[1]}:{config.bound_target[2]}"
                f"{config.bound_target[3]}"
            ),
        },
        observations={
            "tensa_status": tensa,
            "countersign": countersign,
            "bound": bound,
        },
    )


# ---------------------------------------------------------------------------
# Pillar 4 -- Cgroup v2 Lane-B Containment
# ---------------------------------------------------------------------------


def _find_executable(names) -> str | None:
    search_path = os.environ.get("PATH", "")
    for name in names:
        for directory in search_path.split(os.pathsep):
            if not directory:
                continue
            candidate = Path(directory) / name
            if candidate.is_file() and os.access(candidate, os.X_OK):
                return str(candidate)
    return None


def cgroup_snapshot() -> dict:
    """Read-only view of the unified cgroup hierarchy this process lives in."""
    controllers = Path("/sys/fs/cgroup/cgroup.controllers")
    self_cgroup = Path("/proc/self/cgroup")
    lane = None
    try:
        for line in self_cgroup.read_text(encoding="utf-8").splitlines():
            if line.startswith("0::"):
                lane = line[3:]
                break
    except OSError:
        lane = None
    return {
        "cgroup_v2": controllers.is_file(),
        "self_lane": lane,
        "systemd_run": _find_executable(("systemd-run",)),
    }


def probe_cgroup_launch(
    runs: int = CGROUP_RUNS,
    runner=None,
    timeout_s: float = CGROUP_TIMEOUT_S,
) -> dict:
    """Bounded ``systemd-run --user --scope`` launches of ``/usr/bin/true``."""
    runner = runner or subprocess.run
    systemd_run = _find_executable(("systemd-run",))
    result = {
        "available": False,
        "reason": None,
        "command": None,
        "runs": runs,
        "failures": 0,
        "latency_ms": None,
    }
    if systemd_run is None:
        result["reason"] = "systemd-run not found"
        return result
    if not (Path("/usr/bin/true").is_file() and os.access("/usr/bin/true", os.X_OK)):
        result["reason"] = "/usr/bin/true not executable"
        return result
    command = [
        systemd_run,
        "--user",
        "--scope",
        *[item for prop in CGROUP_PROPERTIES for item in ("-p", prop)],
        "/usr/bin/true",
    ]
    result["available"] = True
    result["command"] = command
    latencies = []
    for _ in range(runs):
        started = time.perf_counter()
        try:
            completed = runner(
                command,
                capture_output=True,
                text=True,
                timeout=timeout_s,
                check=False,
            )
            returncode = completed.returncode
        except (OSError, subprocess.TimeoutExpired):
            result["failures"] += 1
            continue
        latencies.append((time.perf_counter() - started) * 1000.0)
        if returncode != 0:
            result["failures"] += 1
    result["latency_ms"] = summarize_ms(latencies) if latencies else None
    return result


def _cpio_newc_entry(name: str, mode: int, data: bytes, inode: int) -> bytes:
    name_bytes = name.encode("ascii") + b"\0"
    header = "070701" + "".join(
        f"{value:08x}"
        for value in (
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
    )
    header_bytes = header.encode("ascii")
    padding = (-(len(header_bytes) + len(name_bytes))) % 4
    data_padding = (-len(data)) % 4
    return (
        header_bytes
        + name_bytes
        + b"\0" * padding
        + data
        + b"\0" * data_padding
    )


def build_initrd(entries) -> bytes:
    """Minimal ``newc`` cpio archive (kernel-readable initramfs)."""
    chunks = [
        _cpio_newc_entry(name, mode, data, inode)
        for inode, (name, mode, data) in enumerate(entries, start=1)
    ]
    chunks.append(_cpio_newc_entry("TRAILER!!!", 0, b"", 0))
    return b"".join(chunks)


def probe_qemu_boot(
    kernel=QEMU_KERNEL,
    runner=None,
    work_root=QEMU_WORK_ROOT,
    boot_timeout_s: float = QEMU_BOOT_TIMEOUT_S,
) -> dict:
    """Strictly read-only QEMU boot probe with a throwaway /tmp initrd.

    The wright-oss kernel image is only ever opened read-only by QEMU; nothing
    under /home/kira0/wright-oss is written. All scratch files live under the
    /tmp work root and are removed individually afterwards.
    """
    runner = runner or subprocess.run
    result = {
        "requested": True,
        "available": False,
        "kernel": str(kernel),
        "reason": None,
        "exit_code": None,
        "timed_out": False,
        "boot_marker": False,
        "init_exec_attempted": False,
        "output_tail": "",
    }
    if not Path(kernel).is_file():
        result["reason"] = "kernel image absent"
        return result
    qemu = _find_executable(("qemu-system-x86_64",))
    if qemu is None:
        result["reason"] = "qemu-system-x86_64 not found"
        return result

    work_dir = Path(work_root) / f"wright-qemu-{os.getpid()}-{time.time_ns()}"
    try:
        os.makedirs(work_dir, exist_ok=True)
    except OSError as exc:
        result["reason"] = f"cannot create work dir: {exc.strerror or exc}"
        return result
    initrd_path = work_dir / "initrd.cpio"
    entries = [
        (
            "init",
            0o100755,
            b"#!/bin/sh\necho WRIGHT_QEMU_BOOT_MARKER\npoweroff -f\n",
        )
    ]
    busybox = Path("/usr/bin/busybox")
    if busybox.is_file() and os.access(busybox, os.X_OK):
        entries.append(("bin/busybox", 0o100755, busybox.read_bytes()))
        entries.append(("bin/sh", 0o120777, b"busybox"))
    try:
        initrd_path.write_bytes(build_initrd(entries))
    except OSError as exc:
        result["reason"] = f"cannot write initrd: {exc.strerror or exc}"
        return result
    command = [
        qemu,
        "-kernel",
        str(kernel),
        "-initrd",
        str(initrd_path),
        "-append",
        "console=ttyS0 rdinit=/init",
        "-m",
        "128",
        "-smp",
        "1",
        "-no-reboot",
        "-display",
        "none",
        "-serial",
        "stdio",
        "-monitor",
        "none",
    ]
    output = ""
    try:
        completed = runner(
            command,
            capture_output=True,
            text=True,
            timeout=boot_timeout_s,
            check=False,
        )
        result["exit_code"] = completed.returncode
        output = (completed.stdout or "") + (completed.stderr or "")
    except subprocess.TimeoutExpired as exc:
        result["timed_out"] = True
        stdout = exc.stdout or ""
        stderr = exc.stderr or ""
        if isinstance(stdout, bytes):
            stdout = stdout.decode("utf-8", "replace")
        if isinstance(stderr, bytes):
            stderr = stderr.decode("utf-8", "replace")
        output = stdout + stderr
    except OSError as exc:
        result["reason"] = f"qemu launch failed: {exc.strerror or exc}"
        return result
    finally:
        for created in (initrd_path,):
            try:
                os.remove(created)
            except OSError:
                pass  # Best-effort cleanup; must not mask the QEMU result.
        try:
            os.rmdir(work_dir)
        except OSError:
            pass  # Best-effort cleanup; must not mask the QEMU result.
    result["available"] = True
    result["boot_marker"] = "WRIGHT_QEMU_BOOT_MARKER" in output
    result["init_exec_attempted"] = "Run /init" in output or "rdinit" in output
    cleaned = " ".join(output.split())
    result["output_tail"] = cleaned[-400:]
    return result


def run_pillar4(config) -> Pillar:
    snapshot = cgroup_snapshot()
    cgroup = probe_cgroup_launch(config.cgroup_runs) if config.with_cgroup else None
    qemu = (
        probe_qemu_boot(config.qemu_kernel)
        if config.with_qemu
        else None
    )
    if cgroup is None:
        status = STATUS_SKIPPED
        detail = "skipped: --with-cgroup not requested"
    elif not cgroup["available"]:
        status = STATUS_SKIPPED
        detail = f"skipped: {cgroup['reason']}"
    elif cgroup["latency_ms"] is None:
        status = STATUS_MISSING
        detail = f"0/{cgroup['runs']} launches produced samples"
    elif cgroup["failures"]:
        status = STATUS_DEGRADED
        detail = (
            f"{cgroup['runs'] - cgroup['failures']}/{cgroup['runs']} launches ok"
        )
    else:
        status = STATUS_OK
        detail = f"{cgroup['runs']}/{cgroup['runs']} launches ok"
    if qemu is not None:
        if qemu["boot_marker"]:
            detail += "; qemu boot marker observed"
        elif qemu["reason"]:
            detail += f"; qemu skipped: {qemu['reason']}"
        else:
            detail += "; qemu boot unconfirmed"
    return Pillar(
        id=4,
        name=PILLAR_NAMES[4],
        status=status,
        detail=detail,
        receipt={
            "runs": config.cgroup_runs,
            "properties": list(CGROUP_PROPERTIES),
            "qemu_requested": config.with_qemu,
            "qemu_kernel": str(config.qemu_kernel) if config.with_qemu else None,
        },
        observations={
            "cgroup": snapshot,
            "launch": cgroup,
            "qemu": qemu,
        },
    )


# ---------------------------------------------------------------------------
# Report, deterministic attestation and CLI
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class ParadigmConfig:
    """Fully explicit run configuration (tests inject alternate targets)."""

    mode: str
    samples: int
    socket_path: str | None
    socket_iterations: int
    with_cgroup: bool
    with_qemu: bool
    timeout_s: float
    konektika_targets: tuple
    bound_target: tuple
    tensa_status: Path
    countersign_db: Path
    artifact_candidates: tuple
    cgroup_runs: int
    qemu_kernel: Path


def default_config(
    mode: str = MODE_AIRGAP,
    samples: int = DEFAULT_SAMPLES,
    socket_path: str | None = None,
    socket_iterations: int = 5,
    with_cgroup: bool = False,
    with_qemu: bool = False,
    timeout_s: float = PROBE_TIMEOUT_S,
) -> ParadigmConfig:
    return ParadigmConfig(
        mode=mode,
        samples=samples,
        socket_path=socket_path,
        socket_iterations=socket_iterations,
        with_cgroup=with_cgroup,
        with_qemu=with_qemu,
        timeout_s=timeout_s,
        konektika_targets=DEFAULT_KONEKTIKA_TARGETS,
        bound_target=DEFAULT_BOUND_TARGET,
        tensa_status=TENSA_STATUS_PATH,
        countersign_db=COUNTERSIGN_DB_PATH,
        artifact_candidates=default_artifact_candidates(),
        cgroup_runs=CGROUP_RUNS,
        qemu_kernel=QEMU_KERNEL,
    )


def build_policy(config) -> dict:
    targets = [f"{host}:{port}{path}" for _l, host, port, path in config.konektika_targets]
    label, host, port, path = config.bound_target
    return {
        "mode": config.mode,
        "airgap": config.mode != MODE_LIVE,
        "samples": config.samples,
        "timeout_s": config.timeout_s,
        "forbidden_ports": list(FORBIDDEN_PORTS),
        "allowed_loopback_targets": [*targets, f"{host}:{port}{path}"],
        "cgroup_properties": list(CGROUP_PROPERTIES),
    }


@dataclass(frozen=True)
class ParadigmReport:
    tool: str
    version: str
    mode: str
    generated_at: str
    samples: int
    policy: dict
    kahan_precision: dict
    pillars: tuple
    attestation_sha256: str

    def summary(self) -> dict:
        counts = {
            STATUS_OK: 0,
            STATUS_DEGRADED: 0,
            STATUS_MISSING: 0,
            STATUS_SKIPPED: 0,
        }
        for pillar in self.pillars:
            counts[pillar.status] = counts.get(pillar.status, 0) + 1
        counts["all_ok"] = all(
            pillar.status == STATUS_OK for pillar in self.pillars
        )
        return counts

    def to_dict(self) -> dict:
        return {
            "tool": self.tool,
            "version": self.version,
            "mode": self.mode,
            "generated_at": self.generated_at,
            "samples": self.samples,
            "policy": self.policy,
            "kahan_precision": self.kahan_precision,
            "pillars": [pillar.to_dict() for pillar in self.pillars],
            "summary": self.summary(),
            "attestation_sha256": self.attestation_sha256,
        }


def _canonical_json(payload) -> bytes:
    return json.dumps(
        payload,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=True,
        allow_nan=False,
    ).encode("ascii")


def attestation_payload(report: ParadigmReport) -> dict:
    """Stable structure only: no timestamps, latencies or live counters."""
    kahan = report.kahan_precision
    return {
        "tool": report.tool,
        "version": report.version,
        "mode": report.mode,
        "samples": report.samples,
        "policy": report.policy,
        "kahan": {
            "values": kahan["values"],
            "exact": kahan["exact"],
            "kahan_sum": kahan["kahan_sum"],
            "ok": kahan["ok"],
        },
        "pillars": [
            {
                "id": pillar.id,
                "name": pillar.name,
                "status": pillar.status,
                "receipt": pillar.receipt,
            }
            for pillar in report.pillars
        ],
    }


def compute_attestation(report: ParadigmReport) -> str:
    return hashlib.sha256(_canonical_json(attestation_payload(report))).hexdigest()


def utc_timestamp() -> str:
    return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())


def run_paradigm_bench(config: ParadigmConfig) -> ParadigmReport:
    """Attest all four pillars according to the mode selected in ``config``."""
    live = config.mode == MODE_LIVE
    pillar1 = run_pillar1(config)
    pillar2 = (
        run_pillar2(config)
        if live
        else skipped_pillar(2, "airgap mode: no sockets opened")
    )
    pillar3 = run_pillar3(config)
    if config.with_cgroup or config.with_qemu:
        pillar4 = run_pillar4(config)
    else:
        pillar4 = skipped_pillar(4, "skipped: --with-cgroup/--with-qemu not requested")
    draft = ParadigmReport(
        tool=TOOL_NAME,
        version=TOOL_VERSION,
        mode=config.mode,
        generated_at=utc_timestamp(),
        samples=config.samples,
        policy=build_policy(config),
        kahan_precision=kahan_precision_check(),
        pillars=(pillar1, pillar2, pillar3, pillar4),
        attestation_sha256="",
    )
    return replace(draft, attestation_sha256=compute_attestation(draft))


def _ascii_table(headers, rows) -> list:
    widths = [len(str(header)) for header in headers]
    for row in rows:
        for index, cell in enumerate(row):
            widths[index] = max(widths[index], len(str(cell)))
    border = "+" + "+".join("-" * (width + 2) for width in widths) + "+"

    def render(row) -> str:
        cells = "".join(
            f" {str(cell):<{widths[index]}} |"
            for index, cell in enumerate(row)
        )
        return "|" + cells

    lines = [border, render(headers), border]
    lines.extend(render(row) for row in rows)
    lines.append(border)
    return lines


def _latency_line(label: str, latency: dict | None, ok: int, failed: int) -> str:
    if not latency:
        return f"  {label:<22} unreachable ({failed} failed)"
    return (
        f"  {label:<22} ok={ok}/{ok + failed} "
        f"mean={latency['mean_ms']:>9.3f}ms p50={latency['p50_ms']:>9.3f}ms "
        f"p95={latency['p95_ms']:>9.3f}ms p99={latency['p99_ms']:>9.3f}ms"
    )


def format_report_text(report: ParadigmReport) -> str:
    lines = [
        f"{report.tool} {report.version} - mode: {report.mode}",
        f"generated: {report.generated_at}  samples: {report.samples}",
    ]
    precision = report.kahan_precision
    lines.append(
        f"kahan precision: ok={precision['ok']} "
        f"kahan={precision['kahan_sum']!r} "
        f"naive={precision['naive_sum']!r} "
        f"exact={precision['exact']!r}"
    )
    lines.append("")
    lines.extend(
        _ascii_table(
            ("Pillar", "Name", "Verdict", "Detail"),
            [
                (pillar.id, pillar.name, pillar.status, pillar.detail)
                for pillar in report.pillars
            ],
        )
    )

    by_id = {pillar.id: pillar for pillar in report.pillars}
    pillar1 = by_id[1]
    lines.append("")
    lines.append("Pillar 1 - Sovereign Micro-IPC & Workspace Footprint")
    for artifact in pillar1.observations["artifacts"]:
        if artifact["exists"]:
            lines.append(
                f"  {artifact['name']:<18} "
                f"sha256={artifact['sha256']} "
                f"size={artifact['size_bytes']} elf={artifact['elf']} "
                f"exec={artifact['executable']} path={artifact['resolved']}"
            )
        else:
            lines.append(f"  {artifact['name']:<18} MISSING ({artifact['error']})")
    footprint = pillar1.observations["footprint_bytes"]
    ping = pillar1.observations["socket_ping"]
    lines.append(f"  footprint: {footprint} bytes")
    if ping["requested"]:
        if ping["available"] and ping["latency_ms"]:
            lines.append(
                _latency_line(
                    "uds ping",
                    ping["latency_ms"],
                    ping["responses_ok"],
                    ping["responses_failed"],
                )
            )
        else:
            lines.append(f"  uds ping: skipped ({ping['reason']})")

    pillar2 = by_id[2]
    lines.append("")
    lines.append("Pillar 2 - Native Cognitive Loop (Konektika SEI)")
    if pillar2.status == STATUS_SKIPPED:
        lines.append(f"  {pillar2.detail}")
    else:
        for endpoint in pillar2.observations["endpoints"]:
            lines.append(
                _latency_line(
                    endpoint["label"],
                    endpoint["latency_ms"],
                    endpoint["responses_ok"],
                    endpoint["responses_failed"],
                )
            )
            if endpoint["evidence"]:
                lines.append(f"    evidence: {endpoint['evidence']}")
        overall = pillar2.observations["overall_ms"]
        if overall:
            lines.append(
                _latency_line(
                    "overall",
                    overall,
                    pillar2.observations["responses_ok"],
                    pillar2.observations["responses_failed"],
                )
            )

    pillar3 = by_id[3]
    lines.append("")
    lines.append("Pillar 3 - Active Immune & Tool Mesh")
    tensa = pillar3.observations["tensa_status"]
    if tensa["available"]:
        lines.append(
            f"  tensa-status  {tensa['path']}  seq={tensa['seq_no']} "
            f"health={tensa['overall_health']} monitors={tensa['monitor_count']}"
        )
    else:
        lines.append(f"  tensa-status  {tensa['path']}  unavailable ({tensa['error']})")
    countersign = pillar3.observations["countersign"]
    if countersign["available"]:
        lines.append(
            f"  countersign   {countersign['path']}  entries={countersign['entries']} "
            f"tables={countersign['tables']} query_only={countersign['query_only']} "
            f"journal={countersign['journal_mode']}"
        )
    else:
        lines.append(
            f"  countersign   {countersign['path']}  unavailable "
            f"({countersign['error']})"
        )
    bound = pillar3.observations["bound"]
    if bound is not None:
        lines.append(f"  bound         {bound['endpoint']}  {bound['detail']}")
        if bound["evidence"]:
            lines.append(f"    evidence: {bound['evidence']}")

    pillar4 = by_id[4]
    lines.append("")
    lines.append("Pillar 4 - Cgroup v2 Lane-B Containment")
    if pillar4.status == STATUS_SKIPPED and not pillar4.observations:
        lines.append(f"  {pillar4.detail}")
    else:
        snapshot = pillar4.observations["cgroup"]
        lines.append(
            f"  cgroup v2={snapshot['cgroup_v2']} lane={snapshot['self_lane']} "
            f"systemd-run={snapshot['systemd_run']}"
        )
        launch = pillar4.observations["launch"]
        if launch:
            if launch["latency_ms"]:
                lines.append(
                    _latency_line(
                        "scope launch",
                        launch["latency_ms"],
                        launch["runs"] - launch["failures"],
                        launch["failures"],
                    )
                )
            else:
                lines.append(
                    f"  scope launch: no samples "
                    f"(available={launch['available']} reason={launch['reason']})"
                )
        qemu = pillar4.observations["qemu"]
        if qemu:
            lines.append(
                f"  qemu: available={qemu['available']} exit={qemu['exit_code']} "
                f"timed_out={qemu['timed_out']} boot_marker={qemu['boot_marker']} "
                f"kernel={qemu['kernel']}"
            )
            if qemu["output_tail"]:
                lines.append(f"    output: {qemu['output_tail']}")

    summary = report.summary()
    lines.append("")
    lines.append(f"attestation_sha256: {report.attestation_sha256}")
    lines.append(
        "summary: "
        f"ok={summary[STATUS_OK]} degraded={summary[STATUS_DEGRADED]} "
        f"missing={summary[STATUS_MISSING]} skipped={summary[STATUS_SKIPPED]} "
        f"all_ok={summary['all_ok']}"
    )
    return "\n".join(lines)


def _eprint(message: str) -> None:
    os.write(2, (message + "\n").encode("utf-8", "replace"))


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


def exit_code(statuses, strict: bool) -> int:
    if not strict:
        return 0
    return 0 if all(status == STATUS_OK for status in statuses) else 1


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="wright_oss_paradigm_bench",
        description=(
            "Attest and benchmark the four pillars of the Wright Operational "
            "Super System paradigm."
        ),
        epilog=(
            "defaults to --airgap (zero sockets); "
            "exit codes: 0 report, 1 strict failure, 2 usage"
        ),
    )
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument(
        "--airgap",
        action="store_true",
        help="default: local artifact/Kahan/policy checks only (zero sockets)",
    )
    mode.add_argument(
        "--live",
        action="store_true",
        help="bounded loopback probes against Konektika, BOUND and KRE",
    )
    parser.add_argument(
        "--samples",
        type=_bounded_samples,
        default=DEFAULT_SAMPLES,
        help=f"samples per Konektika loop endpoint (default: {DEFAULT_SAMPLES})",
    )
    parser.add_argument(
        "--socket",
        metavar="PATH",
        default=None,
        help="optional wright-kerneld UDS path for a bounded ping (live only)",
    )
    parser.add_argument(
        "--with-cgroup",
        action="store_true",
        help="bounded systemd-run --user --scope launches (requires --live)",
    )
    parser.add_argument(
        "--with-qemu",
        action="store_true",
        help=(
            "read-only QEMU boot probe with a throwaway /tmp initrd "
            "(requires --live)"
        ),
    )
    parser.add_argument(
        "--json",
        action="store_true",
        help="emit the machine-readable JSON report",
    )
    parser.add_argument(
        "--strict",
        action="store_true",
        help="exit 1 unless every pillar verdict is ok",
    )
    return parser


def main(argv=None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    mode = MODE_LIVE if args.live else MODE_AIRGAP
    if args.with_cgroup and mode != MODE_LIVE:
        parser.error("--with-cgroup requires --live")
    if args.with_qemu and mode != MODE_LIVE:
        parser.error("--with-qemu requires --live")
    config = default_config(
        mode=mode,
        samples=args.samples,
        socket_path=args.socket,
        with_cgroup=args.with_cgroup,
        with_qemu=args.with_qemu,
    )
    report = run_paradigm_bench(config)
    if args.json:
        print(json.dumps(report.to_dict(), indent=2, sort_keys=True))
    else:
        print(format_report_text(report))
    return exit_code([pillar.status for pillar in report.pillars], args.strict)


if __name__ == "__main__":
    raise SystemExit(main())
