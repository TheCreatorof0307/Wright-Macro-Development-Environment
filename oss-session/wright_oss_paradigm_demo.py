#!/usr/bin/env python3
"""Wright OSS v5.0 Operational Super System Paradigm Attestation & Showcase.

One institutional command that attests and displays all five layers of the
Wright OSS v5.0 paradigm on PolyARCH for M.

Layers
------
1  Bare-Metal & Post-Quantum Trust Anchor
   ELF trust anchors (32-bit Ring-3 ML-DSA-65 WROS v2 image and the 64-bit
   long-mode image) plus the MAIA sovereign program corpus: presence,
   SHA-256, ELF header facts and program count.
2  Sovereign Micro-Kernel & Atelier UI
   wright-kerneld / wright-ui release binaries, wired ``oss_*.rs``
   micro-kernel modules and wired Qt6 Frontier ``wright_*_widget.cpp``
   widgets.
3  Native Cognitive Intelligence (Konektika SEI + WheatML + Manta-Ray)
   Zero-NIM policy, a read-only developmental stage snapshot, and (under
   ``--live``) bounded loopback probes of the Go gateway, the KRE-first
   NLG routing view, the governance proxy and KRE.
4  Active Immune & Tool Mesh (TENSA + Countersign + BOUND + NII)
   TENSA shared-memory posture, countersign ledger counts, the hardened
   staged-binary manifest, and (under ``--live``) BOUND and NII health.
5  Read-Only Commercial Boundary (SaaS.Dex)
   Strict read-only, zero white-glove posture; under ``--live`` exactly one
   GET to ``127.0.0.1:8089/api/health`` and nothing else.

Postures
--------
airgap (default)
    Zero sockets. Every live target is still validated against the loopback
    guard and reported as skipped.
live (``--live``)
    Bounded HTTP GET probes to the operator-approved loopback ports
    (8767, 8766, 9111, 8792, 9000, 8089) only, 500 ms timeout.

Hard blocks
-----------
:func:`validate_loopback_target` refuses non-loopback hosts, the NIM proxy
port 8030 and the TENSA decoy honeypot ports (2222, 3307, 5433, 6380)
before any socket could be created.

Receipts
--------
``--json`` emits deterministic, sorted JSON. ``demo_sha256`` is the SHA-256
of the canonical payload with volatile response excerpts stripped, so
identical verdicts attest identically across runs.

Exit codes
----------
0   Demo rendered. Failures only matter with ``--strict``.
1   ``--strict`` was given and at least one check failed.
2   Usage error (argparse).

Operator: M. Host: PolyARCH.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import sqlite3
import sys
import urllib.request
from collections.abc import Callable, Sequence
from dataclasses import dataclass, replace
from pathlib import Path

SCHEMA_VERSION = "wright-oss-paradigm-demo-v1"
GENERATOR = "wright_oss_paradigm_demo.py"

AIRGAP_MODE = "airgap"
LIVE_MODE = "live"

STATUS_OK = "ok"
STATUS_WARN = "warn"
STATUS_FAIL = "fail"
STATUS_SKIP = "skip"

STATUS_RANK = {STATUS_FAIL: 0, STATUS_WARN: 1, STATUS_SKIP: 2, STATUS_OK: 3}

EXIT_OK = 0
EXIT_STRICT_FAILURE = 1

LOOPBACK_HOST = "127.0.0.1"
FORBIDDEN_NIM_PORT = 8030
HONEYPOT_PORTS = frozenset({2222, 3307, 5433, 6380})
LIVE_PROBE_PORTS = frozenset({8767, 8766, 9111, 8792, 9000, 8089})

PROBE_TIMEOUT_S = 0.5
MAX_BODY_BYTES = 64 * 1024
MAX_EXCERPT_CHARS = 160
USER_AGENT = "wright-oss-paradigm-demo/1.0"

NLG_HEALTH_PATH = "/api/nlg/health"

ELF_MAGIC = b"\x7fELF"
ELFCLASS32 = 1
ELFCLASS64 = 2
ELF_HEADER_MIN = 20
ELF_MACHINES = {3: "i386", 62: "x86_64"}

VOLATILE_KEYS = frozenset(
    {"excerpt", "latency_ms", "elapsed_ms", "observed_at"}
)

LAYER_NAMES = {
    1: "Bare-Metal & Post-Quantum Trust Anchor",
    2: "Sovereign Micro-Kernel & Atelier UI",
    3: "Native Cognitive Intelligence (Konektika SEI + WheatML + Manta-Ray)",
    4: "Active Immune & Tool Mesh (TENSA + Countersign + BOUND + NII)",
    5: "Read-Only Commercial Boundary (SaaS.Dex)",
}


class TransportError(RuntimeError):
    """The bounded loopback exchange could not complete."""


# ---------------------------------------------------------------------------
# Dataclasses
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class HttpExchange:
    """One bounded HTTP response: status code and raw body."""

    status: int
    body: bytes

    @property
    def text(self) -> str:
        """Decoded body text, stripped."""
        return self.body.decode("utf-8", "replace").strip()

    def json_payload(self) -> object:
        """Parsed JSON body, or None when the body is empty or not JSON."""
        try:
            return json.loads(self.text) if self.text else None
        except ValueError:
            return None


@dataclass(frozen=True)
class Check:
    """One attestation check inside a paradigm layer.

    ``detail`` holds stable evidence and is covered by ``demo_sha256``.
    ``excerpt`` holds a raw response snippet: volatile by nature, shown in
    JSON but stripped before hashing.
    """

    layer: int
    check_id: str
    status: str
    detail: str
    endpoint: str | None = None
    excerpt: str = ""

    def to_dict(self) -> dict[str, object]:
        """Serializable form used by the JSON receipt."""
        return {
            "layer": self.layer,
            "check_id": self.check_id,
            "status": self.status,
            "detail": self.detail,
            "endpoint": self.endpoint,
            "excerpt": self.excerpt,
        }


@dataclass(frozen=True)
class LayerReport:
    """All checks of one paradigm layer with its aggregate status."""

    number: int
    name: str
    checks: tuple[Check, ...]
    status: str

    def to_dict(self) -> dict[str, object]:
        """Serializable form used by the JSON receipt."""
        return {
            "number": self.number,
            "name": self.name,
            "status": self.status,
            "checks": [check.to_dict() for check in self.checks],
        }


@dataclass(frozen=True)
class ParadigmDemo:
    """Full five-layer attestation sealed with a canonical content hash."""

    mode: str
    posture: str
    layers: tuple[LayerReport, ...]
    summary: dict[str, int]
    demo_sha256: str


@dataclass(frozen=True)
class LoopbackProbe:
    """One declared bounded loopback health probe."""

    component: str
    port: int
    path: str
    kre_first: bool = False


@dataclass(frozen=True)
class DemoPaths:
    """Every filesystem location the demo touches, injectable for tests."""

    elf32: Path
    elf64: Path
    maia_programs: Path
    kerneld: Path
    ui: Path
    rust_crate_src: Path
    ui_src: Path
    ui_cmake: Path
    konektika_db: Path
    tensa_status: Path
    countersign_db: Path
    staged_manifest: Path
    staged_root: Path


@dataclass(frozen=True)
class ElfFacts:
    """Static facts extracted from one ELF trust anchor image."""

    path: Path
    exists: bool
    is_elf: bool
    sha256: str
    size_bytes: int
    elf_class: int
    machine: str
    markers: tuple[str, ...]


@dataclass(frozen=True)
class NlgRouting:
    """KRE-first routing view parsed from the NLG gateway health payload."""

    priority: tuple[str, ...]
    healthy: tuple[str, ...]
    selected: str | None


@dataclass(frozen=True)
class RustModuleFacts:
    """Wired and unwired ``oss_*.rs`` micro-kernel modules."""

    files: tuple[str, ...]
    wired: tuple[str, ...]
    unwired: tuple[str, ...]


@dataclass(frozen=True)
class TensaPosture:
    """Condensed view of the TENSA shared-memory status document."""

    health: str
    monitors: int
    degraded: tuple[str, ...]


@dataclass(frozen=True)
class StagedFacts:
    """Verification outcome of the hardened staged-binary manifest."""

    entries: int
    verified: int
    missing: tuple[str, ...]
    mismatched: tuple[str, ...]


Prober = Callable[..., HttpExchange]


# ---------------------------------------------------------------------------
# Default paths
# ---------------------------------------------------------------------------


def default_paths() -> DemoPaths:
    """Resolve the live PolyARCH locations without touching them."""
    home = Path.home()
    repo_root = Path(__file__).resolve().parents[1]
    return DemoPaths(
        elf32=home / "wright-oss" / "build" / "wright-oss.elf",
        elf64=home / "wright-oss" / "build64" / "wright-oss64.elf",
        maia_programs=(
            repo_root / "oss-session" / "maia_examples"
            / "sovereign_programs.json"
        ),
        kerneld=Path("/mnt/kira1/build/cargo/release/wright-kerneld"),
        ui=Path("/mnt/kira1/build/wright-sde/cmake/wright-ui"),
        rust_crate_src=repo_root / "crates" / "wright-kerneld" / "src",
        ui_src=repo_root / "ui" / "src",
        ui_cmake=repo_root / "CMakeLists.txt",
        konektika_db=home / ".qwen" / "konektika.db",
        tensa_status=Path("/dev/shm/tensa-status.json"),
        countersign_db=home / ".qwen" / "countersign.db",
        staged_manifest=home / "tensa" / "build" / "hardened" / "STAGED.sha256",
        staged_root=home / "tensa" / "build" / "hardened",
    )


# ---------------------------------------------------------------------------
# Live probe plan
# ---------------------------------------------------------------------------

LAYER3_LIVE_PROBES: tuple[LoopbackProbe, ...] = (
    LoopbackProbe("konektika-go-gateway", 8767, "/api/health"),
    LoopbackProbe("konektika-nlg-kre-first", 8767, NLG_HEALTH_PATH, True),
    LoopbackProbe("konektika-governance-proxy", 8766, "/health"),
    LoopbackProbe("konektika-kre", 9111, "/health"),
)

LAYER4_LIVE_PROBES: tuple[LoopbackProbe, ...] = (
    LoopbackProbe("bound-gateway", 8792, "/api/bound/health"),
    LoopbackProbe("nii-orchestrator", 9000, "/api/v1/health"),
)

LAYER5_LIVE_PROBES: tuple[LoopbackProbe, ...] = (
    LoopbackProbe("saasdex-enterprise-readonly", 8089, "/api/health"),
)

LIVE_PROBE_PLAN: tuple[LoopbackProbe, ...] = (
    LAYER3_LIVE_PROBES + LAYER4_LIVE_PROBES + LAYER5_LIVE_PROBES
)


# ---------------------------------------------------------------------------
# Loopback guard and bounded HTTP transport
# ---------------------------------------------------------------------------


def _strip_brackets(host: str) -> str:
    candidate = host.strip()
    if candidate.startswith("[") and candidate.endswith("]"):
        return candidate[1:-1]
    return candidate


def is_loopback_host(host: str) -> bool:
    """True only for loopback literals and ``localhost``.

    Deliberately conservative and dependency-free: exactly ``localhost``,
    ``::1`` or a full dotted quad in ``127.0.0.0/8``.
    """
    candidate = _strip_brackets(host).lower()
    if candidate in {"localhost", "::1"}:
        return True
    octets = candidate.split(".")
    if len(octets) != 4 or octets[0] != "127":
        return False
    return all(octet.isdigit() and 0 <= int(octet) <= 255 for octet in octets)


def validate_loopback_target(host: str, port: int) -> tuple[str, int]:
    """Normalize a loopback target or raise ``ValueError`` (hard block).

    Refuses the TENSA decoy honeypot ports, the NIM proxy port and every
    non-loopback host before any socket could be created.
    """
    if isinstance(port, bool) or not isinstance(port, int):
        raise ValueError(f"invalid port: {port!r}")
    if not 0 < port < 65536:
        raise ValueError(f"invalid port: {port!r}")
    if port in HONEYPOT_PORTS:
        raise ValueError(f"refusing honeypot port {port} (TENSA decoy layer)")
    if port == FORBIDDEN_NIM_PORT:
        raise ValueError(f"refusing NIM proxy port {port}")
    candidate = _strip_brackets(host)
    if candidate.lower() == "localhost":
        return LOOPBACK_HOST, port
    if not is_loopback_host(candidate):
        raise ValueError(f"non-loopback host refused: {host!r}")
    return candidate, port


def endpoint_url(host: str, port: int, path: str) -> str:
    """Validated ``http://host:port/path`` URL; never dials anything."""
    host, port = validate_loopback_target(host, port)
    if not path.startswith("/"):
        raise ValueError(f"path must start with '/': {path!r}")
    display = f"[{host}]" if ":" in host else host
    return f"http://{display}:{port}{path}"


def http_get(
    host: str, port: int, path: str, timeout_s: float = PROBE_TIMEOUT_S
) -> HttpExchange:
    """One bounded HTTP GET against a validated loopback endpoint.

    Raises ``ValueError`` for any blocked target (before connecting) and
    ``TransportError`` when no HTTP response could be obtained.
    """
    url = endpoint_url(host, port, path)
    request = urllib.request.Request(
        url,
        headers={"User-Agent": USER_AGENT, "Accept": "application/json"},
        method="GET",
    )
    try:
        with urllib.request.urlopen(request, timeout=timeout_s) as response:
            body = response.read(MAX_BODY_BYTES)
            return HttpExchange(status=int(response.status), body=body)
    except OSError as exc:
        # HTTPError and URLError are OSError subclasses. urllib.error is
        # intentionally not imported: the dependency surface stays at
        # urllib.request itself, and HTTP status errors carry code/read.
        code = getattr(exc, "code", None)
        if isinstance(code, int):
            reader = getattr(exc, "read", None)
            try:
                body = reader() if callable(reader) else b""
            except OSError:
                body = b""
            return HttpExchange(status=code, body=body)
        raise TransportError(f"{exc.__class__.__name__}: {exc}") from exc


# ---------------------------------------------------------------------------
# Response classification and NLG routing
# ---------------------------------------------------------------------------


def payload_status(payload: object) -> str:
    """First non-empty status-like string in a JSON object."""
    if isinstance(payload, dict):
        for key in ("status", "health", "state", "result"):
            value = payload.get(key)
            if isinstance(value, str) and value.strip():
                return value.strip()
    return ""


def classify_exchange(exchange: HttpExchange) -> tuple[str, str]:
    """Map an exchange to a status plus compact, stable detail."""
    reported = payload_status(exchange.json_payload())
    lowered = reported.lower()
    if exchange.status >= 500:
        status = STATUS_FAIL
    elif exchange.status >= 400:
        status = STATUS_WARN
    elif lowered in {"error", "failed", "fail", "unhealthy", "critical", "down"}:
        status = STATUS_FAIL
    elif lowered in {"degraded", "warning", "warn"}:
        status = STATUS_WARN
    else:
        status = STATUS_OK
    detail = f"HTTP {exchange.status}"
    if reported:
        detail += f" status={reported}"
    return status, detail


def select_kre_first_backend(
    priority: tuple[str, ...], healthy: tuple[str, ...]
) -> str | None:
    """KRE-first selection: a healthy KRE wins, else gateway priority order."""
    healthy_set = set(healthy)
    if "kre" in healthy_set:
        return "kre"
    for name in priority:
        if name in healthy_set:
            return name
    for name in healthy:
        return name
    return None


def parse_nlg_routing(payload: object) -> NlgRouting:
    """Parse ``/api/nlg/health`` into a KRE-first routing decision."""
    priority: tuple[str, ...] = ()
    healthy: list[str] = []
    if isinstance(payload, dict):
        raw_priority = payload.get("priority")
        if isinstance(raw_priority, list):
            priority = tuple(
                dict.fromkeys(
                    entry
                    for entry in raw_priority
                    if isinstance(entry, str) and entry
                )
            )
        backends = payload.get("backends")
        if isinstance(backends, list):
            for entry in backends:
                if not isinstance(entry, dict):
                    continue
                name = entry.get("name")
                if entry.get("healthy") is True and isinstance(name, str):
                    if name:
                        healthy.append(name)
    healthy_names = tuple(sorted(set(healthy)))
    return NlgRouting(
        priority=priority,
        healthy=healthy_names,
        selected=select_kre_first_backend(priority, healthy_names),
    )


# ---------------------------------------------------------------------------
# Probe execution (live) and planning (air-gap)
# ---------------------------------------------------------------------------


def probe_check(probe: LoopbackProbe, layer: int, prober: Prober) -> Check:
    """Execute one declared probe against a validated loopback target."""
    try:
        host, port = validate_loopback_target(LOOPBACK_HOST, probe.port)
    except ValueError as exc:
        return Check(layer, probe.component, STATUS_FAIL, str(exc))
    if port not in LIVE_PROBE_PORTS:
        return Check(
            layer,
            probe.component,
            STATUS_FAIL,
            f"port {port} outside the approved live probe set",
        )
    endpoint = f"{host}:{port}{probe.path}"
    try:
        exchange = prober(host=host, port=port, path=probe.path)
    except TransportError as exc:
        return Check(
            layer, probe.component, STATUS_FAIL, f"unreachable: {exc}", endpoint
        )
    status, detail = classify_exchange(exchange)
    if probe.kre_first:
        routing = parse_nlg_routing(exchange.json_payload())
        names = (
            f"priority={','.join(routing.priority) or 'none'} "
            f"healthy={','.join(routing.healthy) or 'none'}"
        )
        if routing.selected == "kre":
            detail += f" kre_first=kre {names}"
        elif routing.selected is None:
            if status == STATUS_OK:
                status = STATUS_FAIL
            detail += f" kre_first=none {names}"
        else:
            if status == STATUS_OK:
                status = STATUS_WARN
            detail += f" kre_first={routing.selected} (KRE not first) {names}"
    excerpt = " ".join(exchange.text.split())[:MAX_EXCERPT_CHARS]
    return Check(layer, probe.component, status, detail, endpoint, excerpt)


def planned_checks(probes: Sequence[LoopbackProbe], layer: int) -> list[Check]:
    """Validate every live target without opening a single socket."""
    planned: list[Check] = []
    for probe in probes:
        try:
            host, port = validate_loopback_target(LOOPBACK_HOST, probe.port)
        except ValueError as exc:
            planned.append(Check(layer, probe.component, STATUS_FAIL, str(exc)))
            continue
        if port not in LIVE_PROBE_PORTS:
            planned.append(
                Check(
                    layer,
                    probe.component,
                    STATUS_FAIL,
                    f"port {port} outside the approved live probe set",
                )
            )
            continue
        planned.append(
            Check(
                layer,
                probe.component,
                STATUS_SKIP,
                "airgap: endpoint validated, no socket opened",
                f"{host}:{port}{probe.path}",
            )
        )
    return planned


# ---------------------------------------------------------------------------
# Local facts: digests, ELF headers, modules, widgets, databases
# ---------------------------------------------------------------------------


def sha256_bytes(data: bytes) -> str:
    """Hex SHA-256 of a byte string."""
    return hashlib.sha256(data).hexdigest()


def sha256_file(path: Path, chunk_size: int = 1 << 20) -> str:
    """Streaming hex SHA-256 of a file."""
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(chunk_size), b""):
            digest.update(chunk)
    return digest.hexdigest()


def elf_class_name(elf_class: int) -> str:
    """Human name of an ELF e_ident class byte."""
    if elf_class == ELFCLASS32:
        return "ELF32"
    if elf_class == ELFCLASS64:
        return "ELF64"
    return f"unknown({elf_class})"


def read_elf_facts(
    path: Path, markers: Sequence[tuple[str, bytes]] = ()
) -> ElfFacts:
    """Parse the ELF header and scan the image for attestation markers."""
    if not path.is_file():
        return ElfFacts(path, False, False, "", 0, 0, "absent", ())
    data = path.read_bytes()
    is_elf = data[:4] == ELF_MAGIC
    elf_class = data[4] if len(data) > 4 else 0
    machine_code = (
        int.from_bytes(data[18:20], "little")
        if len(data) >= ELF_HEADER_MIN
        else 0
    )
    machine = ELF_MACHINES.get(machine_code, f"unknown({machine_code})")
    found = tuple(label for label, needle in markers if needle in data)
    return ElfFacts(
        path=path,
        exists=True,
        is_elf=is_elf,
        sha256=sha256_bytes(data),
        size_bytes=len(data),
        elf_class=elf_class,
        machine=machine,
        markers=found,
    )


def check_elf_anchor(
    layer: int,
    check_id: str,
    path: Path,
    markers: Sequence[tuple[str, bytes]],
    *,
    expected_class: int,
    require_long_mode: bool = False,
) -> Check:
    """Attest one ELF trust anchor: presence, SHA-256, class and markers."""
    facts = read_elf_facts(path, markers)
    if not facts.exists:
        return Check(layer, check_id, STATUS_FAIL, f"absent: {path}", str(path))
    if not facts.is_elf:
        return Check(
            layer, check_id, STATUS_FAIL, "not an ELF image", str(path)
        )
    found = set(facts.markers)
    missing = [label for label, _ in markers if label not in found]
    class_ok = facts.elf_class == expected_class
    long_mode_ok = (not require_long_mode) or ("W64-LONGMODE-OK" in found)
    header_ok = class_ok or (
        expected_class == ELFCLASS64 and long_mode_ok
    )
    detail = (
        f"elf={elf_class_name(facts.elf_class)} machine={facts.machine} "
        f"size={facts.size_bytes} sha256={facts.sha256} "
        f"markers={','.join(facts.markers) or 'none'}"
    )
    if expected_class == ELFCLASS64 and not class_ok and long_mode_ok:
        detail += " container=multiboot32 long_mode=attested"
    if missing or not header_ok:
        if missing:
            detail += f" missing={','.join(missing)}"
        return Check(layer, check_id, STATUS_WARN, detail, str(path))
    return Check(layer, check_id, STATUS_OK, detail, str(path))


def check_maia_programs(path: Path) -> Check:
    """Attest the MAIA sovereign program corpus: schema, count and digest."""
    layer = 1
    check_id = "maia-sovereign-programs"
    if not path.is_file():
        return Check(layer, check_id, STATUS_FAIL, f"absent: {path}", str(path))
    data = path.read_bytes()
    digest = sha256_bytes(data)
    try:
        payload = json.loads(data.decode("utf-8"))
    except (UnicodeDecodeError, ValueError) as exc:
        return Check(
            layer, check_id, STATUS_FAIL, f"invalid JSON: {exc}", str(path)
        )
    schema = payload.get("schema") if isinstance(payload, dict) else None
    programs = payload.get("programs") if isinstance(payload, dict) else None
    count = len(programs) if isinstance(programs, list) else 0
    detail = f"programs={count} schema={schema or 'none'} sha256={digest}"
    if not isinstance(schema, str) or not schema.startswith(
        "wright.maia.sovereign_programs"
    ):
        return Check(
            layer, check_id, STATUS_WARN, detail + " schema=unexpected",
            str(path),
        )
    if count == 0:
        return Check(layer, check_id, STATUS_WARN, detail, str(path))
    return Check(layer, check_id, STATUS_OK, detail, str(path))


def check_executable(layer: int, check_id: str, path: Path) -> Check:
    """Attest one release binary: present and executable."""
    if path.is_file() and os.access(path, os.X_OK):
        try:
            size = path.stat().st_size
        except OSError:
            size = 0
        return Check(
            layer, check_id, STATUS_OK, f"executable: {path} ({size} B)",
            str(path),
        )
    return Check(
        layer, check_id, STATUS_FAIL,
        f"not found or not executable: {path}", str(path),
    )


def read_rust_module_facts(src_dir: Path) -> RustModuleFacts:
    """Count ``oss_*.rs`` modules and which are declared with ``mod``."""
    if src_dir.is_dir():
        module_files = tuple(sorted(path.stem for path in src_dir.glob("oss_*.rs")))
        sources: list[str] = []
        for path in sorted(src_dir.rglob("*.rs")):
            try:
                sources.append(
                    path.read_text(encoding="utf-8", errors="replace")
                )
            except OSError:
                continue
        text = "\n".join(sources)
    else:
        module_files = ()
        text = ""
    wired = tuple(name for name in module_files if f"mod {name};" in text)
    wired_set = set(wired)
    unwired = tuple(name for name in module_files if name not in wired_set)
    return RustModuleFacts(module_files, wired, unwired)


def check_rust_modules(src_dir: Path) -> Check:
    """Attest wired ``oss_*.rs`` micro-kernel modules."""
    facts = read_rust_module_facts(src_dir)
    total = len(facts.files)
    wired = len(facts.wired)
    detail = f"wired={wired} files={total}"
    if facts.unwired:
        detail += f" unwired={','.join(facts.unwired)}"
    if total == 0:
        return Check(
            2, "oss-rust-modules", STATUS_FAIL,
            f"no oss_*.rs modules under {src_dir}", str(src_dir),
        )
    status = STATUS_OK if wired == total else STATUS_WARN
    return Check(2, "oss-rust-modules", status, detail, str(src_dir))


def read_frontier_widgets(
    ui_src: Path, ui_cmake: Path
) -> tuple[tuple[str, ...], tuple[str, ...]]:
    """List Qt6 Frontier widget sources and those wired into CMake."""
    if ui_src.is_dir():
        files = tuple(
            sorted(path.name for path in ui_src.glob("wright_*_widget.cpp"))
        )
    else:
        files = ()
    try:
        cmake_text = ui_cmake.read_text(encoding="utf-8", errors="replace")
    except OSError:
        cmake_text = ""
    wired = tuple(name for name in files if name in cmake_text)
    return files, wired


def check_frontier_widgets(ui_src: Path, ui_cmake: Path) -> Check:
    """Attest wired Qt6 Frontier ``wright_*_widget.cpp`` widgets."""
    files, wired = read_frontier_widgets(ui_src, ui_cmake)
    detail = f"widgets={len(files)} wired={len(wired)}"
    if len(wired) != len(files):
        wired_set = set(wired)
        unwired = [name for name in files if name not in wired_set]
        detail += f" unwired={','.join(unwired)}"
    if not files:
        return Check(
            2, "frontier-widgets", STATUS_FAIL,
            f"no wright_*_widget.cpp under {ui_src}", str(ui_src),
        )
    status = STATUS_OK if len(wired) == len(files) else STATUS_WARN
    return Check(2, "frontier-widgets", status, detail, str(ui_src))


def readonly_sqlite_uri(path: Path) -> str:
    """Absolute read-only SQLite URI; ``query_only`` is set on open."""
    return f"{path.as_uri()}?mode=ro"


def check_zero_nim_policy(probes: Sequence[LoopbackProbe]) -> Check:
    """Attest that the NIM proxy port is refused and never in the plan."""
    check_id = "zero-nim-policy"
    offending = [probe.component for probe in probes if probe.port == FORBIDDEN_NIM_PORT]
    refused = False
    try:
        validate_loopback_target(LOOPBACK_HOST, FORBIDDEN_NIM_PORT)
    except ValueError:
        refused = True
    if offending or not refused:
        return Check(
            3, check_id, STATUS_FAIL,
            f"NIM :{FORBIDDEN_NIM_PORT} not fully refused; "
            f"offending={','.join(offending) or 'none'}",
        )
    return Check(
        3, check_id, STATUS_OK,
        f"NIM :{FORBIDDEN_NIM_PORT} refused by policy; "
        f"live plan={len(probes)} endpoints; nim endpoints=0",
    )


def check_developmental_stage(path: Path) -> Check:
    """Attest the latest developmental stage, read-only with query_only."""
    layer = 3
    check_id = "konektika-developmental-stage"
    if not path.is_file():
        return Check(
            layer, check_id, STATUS_WARN, f"database absent: {path}", str(path)
        )
    try:
        connection = sqlite3.connect(readonly_sqlite_uri(path), uri=True)
    except sqlite3.Error as exc:
        return Check(
            layer, check_id, STATUS_FAIL,
            f"cannot open read-only: {exc}", str(path),
        )
    try:
        connection.execute("PRAGMA query_only=ON")
        columns = {
            row[1]
            for row in connection.execute(
                "PRAGMA table_info(developmental_stage)"
            )
        }
        if not columns:
            return Check(
                layer, check_id, STATUS_FAIL,
                "table 'developmental_stage' missing", str(path),
            )
        preferred = ("current_stage", "stage_name", "operations")
        selected = [name for name in preferred if name in columns]
        if not selected:
            selected = sorted(columns)
        row = connection.execute(
            "SELECT "
            + ", ".join(selected)
            + " FROM developmental_stage ORDER BY id DESC LIMIT 1"
        ).fetchone()
    except sqlite3.Error as exc:
        return Check(
            layer, check_id, STATUS_FAIL, f"read failed: {exc}", str(path)
        )
    finally:
        connection.close()
    if row is None:
        return Check(
            layer, check_id, STATUS_WARN,
            "developmental_stage is empty", str(path),
        )
    pairs = [
        f"{name}={'-' if value is None else value}"
        for name, value in zip(selected, row, strict=True)
    ]
    return Check(
        layer, check_id, STATUS_OK,
        "query_only=ON " + " ".join(pairs), str(path),
    )


def parse_tensa_status(data: object) -> TensaPosture:
    """Condense a TENSA status document into health and monitor facts."""
    if not isinstance(data, dict):
        raise ValueError("TENSA status payload is not a JSON object")
    monitors_raw = data.get("monitors")
    if not isinstance(monitors_raw, dict):
        raise ValueError("TENSA status payload has no 'monitors' object")
    degraded: list[str] = []
    for name in sorted(monitors_raw):
        monitor = monitors_raw[name]
        if not isinstance(monitor, dict):
            degraded.append(str(name))
            continue
        state = str(monitor.get("status") or "Unknown").lower()
        if state not in {"ok", "healthy"}:
            degraded.append(str(name))
    return TensaPosture(
        health=str(data.get("overall_health") or "Unknown"),
        monitors=len(monitors_raw),
        degraded=tuple(degraded),
    )


def check_tensa_status(path: Path) -> Check:
    """Attest the TENSA immune posture from shared memory, read-only."""
    layer = 4
    check_id = "tensa-status"
    if not path.is_file():
        return Check(
            layer, check_id, STATUS_WARN,
            f"TENSA status absent: {path} (tensa-s not running?)", str(path),
        )
    try:
        posture = parse_tensa_status(
            json.loads(path.read_text(encoding="utf-8"))
        )
    except (OSError, ValueError) as exc:
        return Check(
            layer, check_id, STATUS_FAIL,
            f"TENSA status unreadable: {exc}", str(path),
        )
    health = posture.health.lower()
    if health in {"critical", "error", "failing", "unhealthy"}:
        status = STATUS_FAIL
    elif health in {"warning", "warn", "degraded"} or posture.degraded:
        status = STATUS_WARN
    else:
        status = STATUS_OK
    detail = (
        f"health={posture.health} monitors={posture.monitors} "
        f"degraded={len(posture.degraded)}"
    )
    if posture.degraded:
        detail += f" degraded_names={','.join(posture.degraded[:6])}"
    return Check(layer, check_id, status, detail, str(path))


def check_countersign(path: Path) -> Check:
    """Attest the countersign ledger entry count, read-only."""
    layer = 4
    check_id = "countersign-ledger"
    if not path.is_file():
        return Check(
            layer, check_id, STATUS_WARN,
            f"countersign database absent: {path}", str(path),
        )
    try:
        connection = sqlite3.connect(readonly_sqlite_uri(path), uri=True)
    except sqlite3.Error as exc:
        return Check(
            layer, check_id, STATUS_FAIL,
            f"cannot open read-only: {exc}", str(path),
        )
    try:
        connection.execute("PRAGMA query_only=ON")
        entries = connection.execute("SELECT COUNT(*) FROM entries").fetchone()[0]
    except sqlite3.Error as exc:
        return Check(
            layer, check_id, STATUS_FAIL, f"read failed: {exc}", str(path)
        )
    finally:
        connection.close()
    return Check(layer, check_id, STATUS_OK, f"entries={entries}", str(path))


def parse_staged_manifest(text: str) -> tuple[tuple[str, str], ...]:
    """Parse ``<sha256>  <relative path>`` lines; malformed lines raise."""
    entries: list[tuple[str, str]] = []
    for number, line in enumerate(text.splitlines(), start=1):
        stripped = line.strip()
        if not stripped:
            continue
        parts = stripped.split(None, 1)
        if len(parts) != 2:
            raise ValueError(
                f"malformed manifest line {number}: {stripped!r}"
            )
        digest, relpath = parts
        lowered = digest.lower()
        if len(lowered) != 64 or any(
            char not in "0123456789abcdef" for char in lowered
        ):
            raise ValueError(f"invalid digest on line {number}: {digest!r}")
        entries.append((lowered, relpath.strip()))
    return tuple(entries)


def verify_staged_manifest(manifest: Path, root: Path) -> StagedFacts:
    """Verify every staged digest against the hardened tree."""
    entries = parse_staged_manifest(manifest.read_text(encoding="utf-8"))
    missing: list[str] = []
    mismatched: list[str] = []
    verified = 0
    for digest, relpath in entries:
        target = root / relpath
        if not target.is_file():
            missing.append(relpath)
            continue
        try:
            actual = sha256_file(target)
        except OSError:
            missing.append(relpath)
            continue
        if actual == digest:
            verified += 1
        else:
            mismatched.append(relpath)
    return StagedFacts(
        entries=len(entries),
        verified=verified,
        missing=tuple(missing),
        mismatched=tuple(mismatched),
    )


def check_staged_binaries(manifest: Path, root: Path) -> Check:
    """Attest the hardened staged-binary manifest entry by entry."""
    layer = 4
    check_id = "staged-binaries"
    if not manifest.is_file():
        return Check(
            layer, check_id, STATUS_FAIL,
            f"manifest absent: {manifest}", str(manifest),
        )
    try:
        facts = verify_staged_manifest(manifest, root)
    except (OSError, ValueError) as exc:
        return Check(
            layer, check_id, STATUS_FAIL,
            f"manifest invalid: {exc}", str(manifest),
        )
    detail = f"staged={facts.verified}/{facts.entries} manifest={manifest.name}"
    if facts.missing:
        detail += f" missing={','.join(facts.missing)}"
    if facts.mismatched:
        detail += f" mismatched={','.join(facts.mismatched)}"
    if facts.entries == 0:
        return Check(
            layer, check_id, STATUS_FAIL, "manifest has no entries",
            str(manifest),
        )
    status = STATUS_OK if facts.verified == facts.entries else STATUS_WARN
    return Check(layer, check_id, status, detail, str(manifest))


def check_readonly_boundary() -> Check:
    """Attest the strict read-only, zero white-glove SaaS.Dex posture."""
    return Check(
        5,
        "saasdex-readonly-boundary",
        STATUS_OK,
        "read-only: no writes, no POST, zero white-glove customization; "
        "under --live exactly one GET /api/health",
    )


# ---------------------------------------------------------------------------
# Layer assembly
# ---------------------------------------------------------------------------


def layer1_checks(paths: DemoPaths) -> list[Check]:
    """Bare-metal and post-quantum trust anchors."""
    return [
        check_elf_anchor(
            1,
            "elf32-trust-anchor",
            paths.elf32,
            (
                ("Ring-3", b"Ring-3"),
                ("ML-DSA-65", b"ML-DSA-65"),
                ("WROS v2", b"WROS v2"),
            ),
            expected_class=ELFCLASS32,
        ),
        check_elf_anchor(
            1,
            "elf64-longmode-anchor",
            paths.elf64,
            (
                ("Ring-3", b"Ring-3"),
                ("ML-DSA-65", b"ML-DSA-65"),
                ("W64-LONGMODE-OK", b"W64-LONGMODE-OK"),
            ),
            expected_class=ELFCLASS64,
            require_long_mode=True,
        ),
        check_maia_programs(paths.maia_programs),
    ]


def layer2_checks(paths: DemoPaths) -> list[Check]:
    """Sovereign micro-kernel binaries, modules and Atelier UI widgets."""
    return [
        check_executable(2, "wright-kerneld", paths.kerneld),
        check_executable(2, "wright-ui", paths.ui),
        check_rust_modules(paths.rust_crate_src),
        check_frontier_widgets(paths.ui_src, paths.ui_cmake),
    ]


def layer3_checks(
    paths: DemoPaths, live: bool, prober: Prober
) -> list[Check]:
    """Native cognitive intelligence: policy, state snapshot, live health."""
    checks = [
        check_zero_nim_policy(LIVE_PROBE_PLAN),
        check_developmental_stage(paths.konektika_db),
    ]
    if live:
        checks.extend(
            probe_check(probe, 3, prober) for probe in LAYER3_LIVE_PROBES
        )
    else:
        checks.extend(planned_checks(LAYER3_LIVE_PROBES, 3))
    return checks


def layer4_checks(
    paths: DemoPaths, live: bool, prober: Prober
) -> list[Check]:
    """Active immune and tool mesh: TENSA, countersign, staged, live."""
    checks = [
        check_tensa_status(paths.tensa_status),
        check_countersign(paths.countersign_db),
        check_staged_binaries(paths.staged_manifest, paths.staged_root),
    ]
    if live:
        checks.extend(
            probe_check(probe, 4, prober) for probe in LAYER4_LIVE_PROBES
        )
    else:
        checks.extend(planned_checks(LAYER4_LIVE_PROBES, 4))
    return checks


def layer5_checks(live: bool, prober: Prober) -> list[Check]:
    """Read-only commercial boundary around SaaS.Dex."""
    checks = [check_readonly_boundary()]
    if live:
        checks.extend(
            probe_check(probe, 5, prober) for probe in LAYER5_LIVE_PROBES
        )
    else:
        checks.extend(planned_checks(LAYER5_LIVE_PROBES, 5))
    return checks


# ---------------------------------------------------------------------------
# Report assembly and deterministic receipt
# ---------------------------------------------------------------------------


def layer_status(checks: Sequence[Check]) -> str:
    """Worst status in a layer (fail, then warn, skip, ok)."""
    if not checks:
        return STATUS_SKIP
    return min(
        (check.status for check in checks),
        key=lambda status: STATUS_RANK.get(status, 0),
    )


def summarize_checks(checks: Sequence[Check]) -> dict[str, int]:
    """Count checks per status across all layers."""
    summary = {
        "checks": len(checks),
        "ok": 0,
        "warn": 0,
        "fail": 0,
        "skip": 0,
        "layers": len(LAYER_NAMES),
    }
    for check in checks:
        if check.status in summary:
            summary[check.status] += 1
    return summary


def run_demo(
    *,
    live: bool = False,
    paths: DemoPaths | None = None,
    prober: Prober | None = None,
) -> ParadigmDemo:
    """Attest all five layers and seal the demo with ``demo_sha256``."""
    resolved = paths if paths is not None else default_paths()
    active = prober if prober is not None else http_get
    if live:
        mode = LIVE_MODE
        ports = ", ".join(str(port) for port in sorted(LIVE_PROBE_PORTS))
        posture = (
            f"LIVE (bounded 127.0.0.1 HTTP GET health probes; ports {ports}; "
            f"{int(PROBE_TIMEOUT_S * 1000)} ms timeout)"
        )
    else:
        mode = AIRGAP_MODE
        posture = (
            "AIRGAP (local files and read-only databases only; zero sockets)"
        )
    layer_checks = {
        1: layer1_checks(resolved),
        2: layer2_checks(resolved),
        3: layer3_checks(resolved, live, active),
        4: layer4_checks(resolved, live, active),
        5: layer5_checks(live, active),
    }
    layers = tuple(
        LayerReport(
            number=number,
            name=LAYER_NAMES[number],
            checks=tuple(layer_checks[number]),
            status=layer_status(layer_checks[number]),
        )
        for number in sorted(LAYER_NAMES)
    )
    all_checks = [check for layer in layers for check in layer.checks]
    demo = ParadigmDemo(
        mode=mode,
        posture=posture,
        layers=layers,
        summary=summarize_checks(all_checks),
        demo_sha256="",
    )
    return replace(demo, demo_sha256=compute_demo_sha256(demo))


def demo_payload(demo: ParadigmDemo) -> dict[str, object]:
    """Canonical content of the demo, excluding its own hash."""
    return {
        "schema_version": SCHEMA_VERSION,
        "generator": GENERATOR,
        "mode": demo.mode,
        "layers": [layer.to_dict() for layer in demo.layers],
        "summary": dict(sorted(demo.summary.items())),
    }


def strip_volatile(payload: object) -> object:
    """Drop volatile fields (raw excerpts, timings) before hashing."""
    if isinstance(payload, dict):
        return {
            key: strip_volatile(value)
            for key, value in payload.items()
            if key not in VOLATILE_KEYS
        }
    if isinstance(payload, list):
        return [strip_volatile(item) for item in payload]
    return payload


def canonical_json(payload: object) -> str:
    """Stable JSON encoding used for hashing."""
    return json.dumps(
        payload, sort_keys=True, separators=(",", ":"), ensure_ascii=True
    )


def compute_demo_sha256(demo: ParadigmDemo) -> str:
    """SHA-256 over the canonical payload with volatile fields stripped."""
    canonical = canonical_json(strip_volatile(demo_payload(demo)))
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


def demo_to_dict(demo: ParadigmDemo) -> dict[str, object]:
    """Payload plus posture and receipt hash, ready for JSON rendering."""
    payload = demo_payload(demo)
    payload["posture"] = demo.posture
    payload["demo_sha256"] = demo.demo_sha256
    return payload


def render_json(demo: ParadigmDemo) -> str:
    """Deterministic, sorted JSON rendering with a trailing newline."""
    return json.dumps(demo_to_dict(demo), indent=2, sort_keys=True) + "\n"


def verdict_text(demo: ParadigmDemo) -> str:
    """One-line verdict derived from the summary."""
    summary = demo.summary
    if summary.get("fail", 0):
        return f"FAIL ({summary['fail']} failed checks)"
    if summary.get("warn", 0):
        return f"DEGRADED ({summary['warn']} warnings, 0 failures)"
    if summary.get("skip", 0):
        return f"PASS (air-gap plan; {summary['skip']} skipped probes)"
    return "PASS (all layers attested)"


def format_text_dashboard(demo: ParadigmDemo) -> str:
    """Crisp plain-text ASCII dashboard (no emojis, no color)."""
    rule = "=" * 78
    lines = [
        rule,
        " WRIGHT OSS v5.0 - OPERATIONAL SUPER SYSTEM PARADIGM ATTESTATION",
        " operator: M   host: PolyARCH",
        f" mode: {demo.mode}",
        f" posture: {demo.posture}",
        rule,
        "",
    ]
    for layer in demo.layers:
        lines.append(
            f"LAYER {layer.number} - {layer.name.upper()} "
            f"[{layer.status.upper()}]"
        )
        for check in layer.checks:
            lines.append(
                f"  [{check.status.upper():<4}] {check.check_id:<32} "
                f"{check.detail}"
            )
            if check.endpoint:
                lines.append(f"         endpoint: {check.endpoint}")
        lines.append("")
    summary = demo.summary
    lines.extend(
        [
            "-" * 78,
            f"checks: {summary.get('checks', 0)}  ok: {summary.get('ok', 0)}  "
            f"warn: {summary.get('warn', 0)}  fail: {summary.get('fail', 0)}  "
            f"skip: {summary.get('skip', 0)}",
            f"demo_sha256: {demo.demo_sha256}",
            f"verdict: {verdict_text(demo)}",
        ]
    )
    return "\n".join(lines)


def exit_code(demo: ParadigmDemo, *, strict: bool = False) -> int:
    """Process exit code: only ``--strict`` turns failures into exit 1."""
    if strict and demo.summary.get("fail", 0) > 0:
        return EXIT_STRICT_FAILURE
    return EXIT_OK


# ---------------------------------------------------------------------------
# CLI
# ---------------------------------------------------------------------------


def build_parser() -> argparse.ArgumentParser:
    """Command line interface for the paradigm demo."""
    parser = argparse.ArgumentParser(
        prog=GENERATOR,
        description=(
            "Attest and display the Wright OSS v5.0 Operational Super "
            "System Paradigm in one view. Air-gap by default: zero sockets."
        ),
        epilog=(
            "Hard blocks: non-loopback hosts, NIM proxy port 8030 and "
            "TENSA decoy honeypot ports 2222/3307/5433/6380. "
            "Exit codes: 0 rendered, 1 strict failure, 2 usage error."
        ),
    )
    posture = parser.add_mutually_exclusive_group()
    posture.add_argument(
        "--airgap",
        action="store_true",
        help="strict default: local files and read-only databases, no socket",
    )
    posture.add_argument(
        "--live",
        action="store_true",
        help=(
            "bounded 127.0.0.1 HTTP GET health probes to the approved "
            "sovereign ports only"
        ),
    )
    parser.add_argument(
        "--json",
        action="store_true",
        help="emit deterministic JSON with demo_sha256",
    )
    parser.add_argument(
        "--strict",
        action="store_true",
        help="exit non-zero when any paradigm check fails",
    )
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    """Entry point; returns the process exit code."""
    args = build_parser().parse_args(argv)
    demo = run_demo(live=args.live)
    if args.json:
        sys.stdout.write(render_json(demo))
    else:
        sys.stdout.write(format_text_dashboard(demo))
        sys.stdout.write("\n")
    return exit_code(demo, strict=args.strict)


if __name__ == "__main__":
    raise SystemExit(main())
