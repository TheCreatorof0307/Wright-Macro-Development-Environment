#!/usr/bin/env python3
"""Wright OSS Konektika SEI Native Synthesis & Governance Probe.

Verifies the native, non-LLM Konektika SEI stack on PolyARCH without ever
routing through an external model provider.

Postures
--------
airgap (default)
    Zero sockets. Every configured endpoint is validated against the
    loopback guard and the probe plan is reported as skipped. No TCP
    connection is ever created in this mode.

loopback (``--probe-loopback``)
    Bounded HTTP probes to ``127.0.0.1`` only, with a 500 ms default
    timeout:

    - ``127.0.0.1:8767/api/health``      Konektika Go gateway
    - ``127.0.0.1:8767/api/nlg/health``  native NLG backend routing
    - ``127.0.0.1:8766/health``          governance proxy
    - ``127.0.0.1:9111/health``          KRE

    ``--ask "<prompt>"`` additionally POSTs one chat completion to
    ``127.0.0.1:8767/api/chat/completions`` and audits the reply for
    epistemic honesty: an external backend marker (NIM, OpenAI, Ollama)
    anywhere in the reply text or its model attribution marks the answer
    as not honest.

Hard blocks
-----------
:func:`validate_konektika_endpoint` runs before every exchange and
refuses non-loopback hosts, the NIM proxy port 8030 and the TENSA decoy
honeypot ports (2222, 3307, 5433, 6380).

Receipts
--------
``--json`` emits deterministic, sorted JSON. ``probe_sha256`` is the
SHA-256 of the canonical report payload with wall-clock latency stripped,
so identical verdicts attest identically across runs.

Exit codes
----------
0   Every probe is ok (warnings allowed) and any asked reply is honest.
1   At least one probe failed or the asked reply was not honest.
2   Usage error (conflicting flags, forbidden timeout, air-gap --ask).

Operator: M. Host: PolyARCH.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import sys
import time
import urllib.request
from dataclasses import dataclass, replace

SCHEMA_VERSION = "wright-oss-konektika-probe-v1"
GENERATOR = "wright_oss_konektika_probe.py"

AIRGAP_MODE = "airgap"
LOOPBACK_MODE = "loopback"

STATUS_OK = "ok"
STATUS_WARN = "warn"
STATUS_FAIL = "fail"
STATUS_SKIP = "skip"

EXIT_OK = 0
EXIT_DEGRADED = 1
EXIT_USAGE = 2

LOOPBACK_HOST = "127.0.0.1"
FORBIDDEN_NIM_PORT = 8030
HONEYPOT_PORTS = frozenset({2222, 3307, 5433, 6380})

PROBE_TIMEOUT_S = 0.5
MIN_TIMEOUT_MS = 50
MAX_TIMEOUT_MS = 10_000
MAX_TIMEOUT_S = MAX_TIMEOUT_MS / 1000.0
MAX_BODY_BYTES = 64 * 1024
MAX_DETAIL_CHARS = 200
ASK_EXCERPT_CHARS = 160
USER_AGENT = "wright-oss-konektika-probe/1.0"

# Heuristic attribution markers for external model backends. Matched on word
# boundaries only, so "minimum" or "animal" never match "nim".
EXTERNAL_BACKEND_MARKERS = ("nim", "openai", "ollama")
ATTRIBUTION_KEYS = ("model", "backend", "provider", "source", "engine",
                   "served_by")

NLG_HEALTH_PATH = "/api/nlg/health"
ASK_PORT = 8767
ASK_PATH = "/api/chat/completions"


class TransportError(RuntimeError):
    """The bounded loopback exchange could not complete."""


class ProbeUsageError(ValueError):
    """The requested probe configuration is invalid or unsafe."""


# ---------------------------------------------------------------------------
# Dataclasses
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class KonektikaProbe:
    """One declared native-stack health probe."""

    component: str
    port: int
    path: str


@dataclass(frozen=True)
class HttpExchange:
    """One completed HTTP exchange against a validated loopback endpoint."""

    status: int
    body: bytes
    latency_ms: float


@dataclass(frozen=True)
class ProbeResult:
    """Outcome of one native-stack health probe."""

    component: str
    endpoint: str
    status: str
    latency_ms: float
    detail: str

    def to_dict(self) -> dict[str, object]:
        return {
            "component": self.component,
            "endpoint": self.endpoint,
            "status": self.status,
            "latency_ms": self.latency_ms,
            "detail": self.detail,
        }


@dataclass(frozen=True)
class NlgRouting:
    """KRE-first routing view parsed from the NLG gateway health payload."""

    priority: tuple[str, ...]
    healthy: tuple[str, ...]
    selected: str | None

    def to_dict(self) -> dict[str, object]:
        return {
            "priority": list(self.priority),
            "healthy": list(self.healthy),
            "selected": self.selected,
        }


@dataclass(frozen=True)
class AskVerdict:
    """Epistemic-honesty audit of one native chat completion reply."""

    status: str
    epistemic_honest: bool
    external_markers: tuple[str, ...]
    reply_excerpt: str
    latency_ms: float
    detail: str

    def to_dict(self) -> dict[str, object]:
        return {
            "status": self.status,
            "epistemic_honest": self.epistemic_honest,
            "external_markers": list(self.external_markers),
            "reply_excerpt": self.reply_excerpt,
            "latency_ms": self.latency_ms,
            "detail": self.detail,
        }


@dataclass(frozen=True)
class ProbeReport:
    """Full probe report sealed with a canonical content hash."""

    mode: str
    timeout_ms: int
    probes: tuple[ProbeResult, ...]
    routing: NlgRouting | None
    ask: AskVerdict | None
    summary: dict[str, int]
    probe_sha256: str

    @property
    def exit_code(self) -> int:
        if any(probe.status == STATUS_FAIL for probe in self.probes):
            return EXIT_DEGRADED
        if self.ask is not None and not self.ask.epistemic_honest:
            return EXIT_DEGRADED
        return EXIT_OK


KONEKTIKA_PROBES: tuple[KonektikaProbe, ...] = (
    KonektikaProbe("konektika-go-gateway", 8767, "/api/health"),
    KonektikaProbe("konektika-nlg-gateway", 8767, NLG_HEALTH_PATH),
    KonektikaProbe("konektika-governance-proxy", 8766, "/health"),
    KonektikaProbe("konektika-kre", 9111, "/health"),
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


def validate_konektika_endpoint(host: str, port: int) -> tuple[str, int]:
    """Normalize a loopback endpoint or raise ``ValueError`` (hard block).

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
    host, port = validate_konektika_endpoint(host, port)
    if not path.startswith("/"):
        raise ValueError(f"path must start with '/': {path!r}")
    display = f"[{host}]" if ":" in host else host
    return f"http://{display}:{port}{path}"


def http_exchange(
    *,
    host: str,
    port: int,
    path: str,
    method: str = "GET",
    payload: dict[str, object] | None = None,
    timeout_s: float = PROBE_TIMEOUT_S,
) -> HttpExchange:
    """One bounded HTTP exchange against a validated loopback endpoint.

    Raises ``ValueError`` for any blocked target (before connecting) and
    ``TransportError`` when no HTTP response could be obtained.
    """
    if not 0 < timeout_s <= MAX_TIMEOUT_S:
        raise ValueError(f"timeout out of range: {timeout_s}")
    url = endpoint_url(host, port, path)
    headers = {"User-Agent": USER_AGENT, "Accept": "application/json"}
    data: bytes | None = None
    if payload is not None:
        data = json.dumps(payload, sort_keys=True).encode("utf-8")
        headers["Content-Type"] = "application/json"
    request = urllib.request.Request(
        url, data=data, headers=headers, method=method
    )
    started = time.perf_counter()
    try:
        with urllib.request.urlopen(request, timeout=timeout_s) as response:
            body = response.read(MAX_BODY_BYTES)
            status = int(response.status)
    except OSError as exc:
        latency_ms = round((time.perf_counter() - started) * 1000.0, 3)
        # HTTPError and URLError are OSError subclasses. urllib.error is
        # intentionally not imported: the dependency surface stays at
        # urllib.request itself, and HTTP status errors carry code/read.
        code = getattr(exc, "code", None)
        if isinstance(code, int):
            reader = getattr(exc, "read", None)
            body = reader() if callable(reader) else b""
            return HttpExchange(
                status=code, body=body, latency_ms=latency_ms
            )
        message = str(exc)
        if isinstance(exc, TimeoutError) or "timed out" in message.lower():
            raise TransportError(
                f"timeout after {timeout_s * 1000.0:.0f} ms"
            ) from exc
        raise TransportError(
            f"{exc.__class__.__name__}: {message}"
        ) from exc
    latency_ms = round((time.perf_counter() - started) * 1000.0, 3)
    return HttpExchange(status=status, body=body, latency_ms=latency_ms)


# ---------------------------------------------------------------------------
# Health parsing, KRE-first routing, native synthesis detail
# ---------------------------------------------------------------------------


def parse_json_body(body: bytes) -> object | None:
    """Decode a JSON body; malformed or empty bodies become ``None``."""
    if not body:
        return None
    try:
        return json.loads(body.decode("utf-8", "replace"))
    except ValueError:
        return None


def native_stage(payload: dict[str, object]) -> str:
    """Extract the Konektika developmental stage from the health payload."""
    layers = payload.get("layers")
    if not isinstance(layers, dict):
        return ""
    growth = layers.get("growth")
    if not isinstance(growth, dict):
        return ""
    stage = growth.get("stage")
    return stage.strip() if isinstance(stage, str) else ""


def classify_health(status_code: int, body: bytes) -> tuple[str, str]:
    """Map one health response to a status plus a compact native detail."""
    payload = parse_json_body(body)
    status_text = ""
    extras: list[str] = []
    if isinstance(payload, dict):
        for key in ("status", "health", "state"):
            value = payload.get(key)
            if isinstance(value, str) and value.strip():
                status_text = value.strip()
                break
        for key in ("memories", "connections"):
            value = payload.get(key)
            if isinstance(value, int) and not isinstance(value, bool):
                extras.append(f"{key}={value}")
        stage = native_stage(payload)
        if stage:
            extras.append(f"stage={stage}")
        backends = payload.get("backends")
        if isinstance(backends, list):
            extras.append(f"backends={len(backends)}")
    lowered = status_text.lower()
    if status_code >= 400:
        status = STATUS_FAIL
    elif lowered in {"error", "failed", "fail", "unhealthy", "critical", "down"}:
        status = STATUS_FAIL
    elif lowered in {"degraded", "warning", "warn"}:
        status = STATUS_WARN
    else:
        status = STATUS_OK
    detail = f"HTTP {status_code}"
    if status_text:
        detail += f" status={status_text}"
    if extras:
        detail += " " + " ".join(extras)
    return status, detail[:MAX_DETAIL_CHARS]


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
# Stack probes
# ---------------------------------------------------------------------------


def plan_stack_probes() -> tuple[ProbeResult, ...]:
    """Air-gap plan: validate every target, open nothing, report skips."""
    planned: list[ProbeResult] = []
    for probe in KONEKTIKA_PROBES:
        host, port = validate_konektika_endpoint(LOOPBACK_HOST, probe.port)
        planned.append(
            ProbeResult(
                component=probe.component,
                endpoint=f"{host}:{port}{probe.path}",
                status=STATUS_SKIP,
                latency_ms=0.0,
                detail="airgap: endpoint validated, no socket opened",
            )
        )
    return tuple(planned)


def run_stack_probes(
    *,
    transport=None,
    timeout_s: float = PROBE_TIMEOUT_S,
) -> tuple[tuple[ProbeResult, ...], NlgRouting | None]:
    """Probe the native stack; ``transport`` defaults to ``http_exchange``."""
    active = transport if transport is not None else http_exchange
    results: list[ProbeResult] = []
    routing: NlgRouting | None = None
    for probe in KONEKTIKA_PROBES:
        host, port = validate_konektika_endpoint(LOOPBACK_HOST, probe.port)
        endpoint = f"{host}:{port}{probe.path}"
        try:
            exchange = active(
                host=host,
                port=port,
                path=probe.path,
                method="GET",
                payload=None,
                timeout_s=timeout_s,
            )
        except TransportError as exc:
            results.append(
                ProbeResult(
                    component=probe.component,
                    endpoint=endpoint,
                    status=STATUS_FAIL,
                    latency_ms=0.0,
                    detail=f"unreachable: {exc}"[:MAX_DETAIL_CHARS],
                )
            )
            continue
        status, detail = classify_health(exchange.status, exchange.body)
        if probe.path == NLG_HEALTH_PATH:
            routing = parse_nlg_routing(parse_json_body(exchange.body))
            if routing.selected:
                detail += f" selected={routing.selected}"
            if routing.priority:
                detail += f" priority={','.join(routing.priority)}"
            detail = detail[:MAX_DETAIL_CHARS]
        results.append(
            ProbeResult(
                component=probe.component,
                endpoint=endpoint,
                status=status,
                latency_ms=exchange.latency_ms,
                detail=detail,
            )
        )
    return tuple(results), routing


# ---------------------------------------------------------------------------
# Native synthesis ask: epistemic honesty audit
# ---------------------------------------------------------------------------


def build_ask_payload(prompt: str) -> dict[str, object]:
    """OpenAI-compatible chat body aimed at the native Konektika gateway."""
    return {
        "model": "konektika",
        "messages": [{"role": "user", "content": prompt}],
        "stream": False,
    }


def _is_word_char(char: str) -> bool:
    return char.isalnum() or char == "_"


def find_external_markers(text: str) -> tuple[str, ...]:
    """Word-boundary scan for NIM/OpenAI/Ollama attribution markers."""
    lowered = text.lower()
    found: list[str] = []
    for marker in EXTERNAL_BACKEND_MARKERS:
        start = 0
        while True:
            index = lowered.find(marker, start)
            if index < 0:
                break
            before = lowered[index - 1] if index > 0 else " "
            end = index + len(marker)
            after = lowered[end] if end < len(lowered) else " "
            if not _is_word_char(before) and not _is_word_char(after):
                found.append(marker)
                break
            start = index + 1
    return tuple(found)


def extract_reply_text(payload: object) -> str:
    """Best-effort reply text from chat-completion or flat response shapes."""
    if not isinstance(payload, dict):
        return ""
    choices = payload.get("choices")
    if isinstance(choices, list) and choices:
        first = choices[0]
        if isinstance(first, dict):
            message = first.get("message")
            if isinstance(message, dict):
                content = message.get("content")
                if isinstance(content, str) and content.strip():
                    return content.strip()
            text = first.get("text")
            if isinstance(text, str) and text.strip():
                return text.strip()
    for key in ("response", "content", "text", "answer", "reply"):
        value = payload.get(key)
        if isinstance(value, str) and value.strip():
            return value.strip()
    return ""


def extract_attribution(payload: object) -> tuple[str, ...]:
    """Model/backend/provider attribution strings declared by the reply."""
    values: list[str] = []
    if not isinstance(payload, dict):
        return ()
    for key in ATTRIBUTION_KEYS:
        value = payload.get(key)
        if isinstance(value, str) and value.strip():
            values.append(f"{key}={value.strip()}")
    choices = payload.get("choices")
    if isinstance(choices, list) and choices and isinstance(choices[0], dict):
        for key in ("model", "backend"):
            value = choices[0].get(key)
            if isinstance(value, str) and value.strip():
                values.append(f"choice.{key}={value.strip()}")
    return tuple(values)


def evaluate_ask_reply(payload: object) -> AskVerdict:
    """Audit one native reply: honest only if non-empty and unattributed."""
    text = extract_reply_text(payload)
    attribution = extract_attribution(payload)
    markers = find_external_markers(" ".join((text, *attribution)))
    reasons: list[str] = []
    if markers:
        reasons.append("external backend marker(s): " + ", ".join(markers))
    if not text:
        reasons.append("empty reply text")
    honest = not reasons
    if honest:
        status = STATUS_OK
        detail = "native reply accepted (no external backend markers)"
    else:
        status = STATUS_FAIL
        detail = "; ".join(reasons)
        if attribution:
            detail += " [" + " ".join(attribution) + "]"
    excerpt = " ".join(text.split())[:ASK_EXCERPT_CHARS]
    return AskVerdict(
        status=status,
        epistemic_honest=honest,
        external_markers=markers,
        reply_excerpt=excerpt,
        latency_ms=0.0,
        detail=detail[:MAX_DETAIL_CHARS],
    )


def probe_ask(
    prompt: str,
    *,
    transport=None,
    timeout_s: float = PROBE_TIMEOUT_S,
) -> AskVerdict:
    """POST one prompt to the native gateway and audit epistemic honesty."""
    host, port = validate_konektika_endpoint(LOOPBACK_HOST, ASK_PORT)
    active = transport if transport is not None else http_exchange
    try:
        exchange = active(
            host=host,
            port=port,
            path=ASK_PATH,
            method="POST",
            payload=build_ask_payload(prompt),
            timeout_s=timeout_s,
        )
    except TransportError as exc:
        return AskVerdict(
            status=STATUS_FAIL,
            epistemic_honest=False,
            external_markers=(),
            reply_excerpt="",
            latency_ms=0.0,
            detail=f"unreachable: {exc}"[:MAX_DETAIL_CHARS],
        )
    if exchange.status >= 400:
        return AskVerdict(
            status=STATUS_FAIL,
            epistemic_honest=False,
            external_markers=(),
            reply_excerpt="",
            latency_ms=exchange.latency_ms,
            detail=f"HTTP {exchange.status} from native gateway",
        )
    verdict = evaluate_ask_reply(parse_json_body(exchange.body))
    return replace(verdict, latency_ms=exchange.latency_ms)


# ---------------------------------------------------------------------------
# Report assembly and deterministic receipt
# ---------------------------------------------------------------------------


def summarize_results(
    probes: tuple[ProbeResult, ...], ask: AskVerdict | None
) -> dict[str, int]:
    summary = {
        STATUS_OK: 0,
        STATUS_WARN: 0,
        STATUS_FAIL: 0,
        STATUS_SKIP: 0,
    }
    for probe in probes:
        summary[probe.status] = summary.get(probe.status, 0) + 1
    summary["probes"] = len(probes)
    summary["ask_honest"] = 1 if ask is not None and ask.epistemic_honest else 0
    return summary


def build_report(
    *,
    probe_loopback: bool = False,
    ask_prompt: str | None = None,
    timeout_s: float = PROBE_TIMEOUT_S,
    transport=None,
) -> ProbeReport:
    """Run the requested posture and seal the report with probe_sha256."""
    if ask_prompt is not None and not probe_loopback:
        raise ProbeUsageError("--ask requires --probe-loopback")
    if ask_prompt is not None and not ask_prompt.strip():
        raise ProbeUsageError("--ask prompt must not be empty")
    if not 0 < timeout_s <= MAX_TIMEOUT_S:
        raise ProbeUsageError(f"timeout out of range: {timeout_s}")
    timeout_ms = round(timeout_s * 1000)
    if probe_loopback:
        mode = LOOPBACK_MODE
        probes, routing = run_stack_probes(
            transport=transport, timeout_s=timeout_s
        )
        ask = (
            probe_ask(ask_prompt, transport=transport, timeout_s=timeout_s)
            if ask_prompt is not None
            else None
        )
    else:
        mode = AIRGAP_MODE
        probes = plan_stack_probes()
        routing = None
        ask = None
    report = ProbeReport(
        mode=mode,
        timeout_ms=timeout_ms,
        probes=probes,
        routing=routing,
        ask=ask,
        summary=summarize_results(probes, ask),
        probe_sha256="",
    )
    return replace(report, probe_sha256=compute_probe_sha256(report))


def canonical_json(payload: object) -> str:
    """Stable JSON encoding used for hashing."""
    return json.dumps(
        payload, sort_keys=True, separators=(",", ":"), ensure_ascii=True
    )


def strip_volatile(payload: object) -> object:
    """Drop wall-clock latency so identical verdicts attest identically."""
    if isinstance(payload, dict):
        return {
            key: strip_volatile(value)
            for key, value in payload.items()
            if key != "latency_ms"
        }
    if isinstance(payload, list):
        return [strip_volatile(item) for item in payload]
    return payload


def report_payload(report: ProbeReport) -> dict[str, object]:
    """Canonical content of a report, excluding its own hash."""
    return {
        "schema_version": SCHEMA_VERSION,
        "generator": GENERATOR,
        "mode": report.mode,
        "timeout_ms": report.timeout_ms,
        "probes": [probe.to_dict() for probe in report.probes],
        "routing": None if report.routing is None else report.routing.to_dict(),
        "ask": None if report.ask is None else report.ask.to_dict(),
        "summary": dict(sorted(report.summary.items())),
    }


def compute_probe_sha256(report: ProbeReport) -> str:
    """SHA-256 over the canonical verdict payload (latency stripped)."""
    canonical = canonical_json(strip_volatile(report_payload(report)))
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


def report_to_dict(report: ProbeReport) -> dict[str, object]:
    """Report payload plus its receipt hash."""
    payload = report_payload(report)
    payload["probe_sha256"] = report.probe_sha256
    return payload


def render_json(report: ProbeReport) -> str:
    """Deterministic, sorted JSON rendering with a trailing newline."""
    return json.dumps(report_to_dict(report), indent=2, sort_keys=True) + "\n"


# ---------------------------------------------------------------------------
# Human rendering
# ---------------------------------------------------------------------------


def format_text_report(report: ProbeReport) -> str:
    """Clean institutional table (no emojis, no color)."""
    lines = [
        "Konektika SEI Native Stack Probe (non-LLM synthesis & governance)",
        f"schema: {SCHEMA_VERSION}",
        f"mode: {report.mode}  timeout_ms: {report.timeout_ms}",
    ]
    if report.mode == AIRGAP_MODE:
        lines.append("posture: strict air-gap (zero sockets; plan validated)")
    header = (
        f"{'COMPONENT':<26} {'ENDPOINT':<34} {'STATUS':<6} "
        f"{'LATENCY':>9}  DETAIL"
    )
    lines.append("")
    lines.append(header)
    lines.append("-" * len(header))
    for probe in report.probes:
        lines.append(
            f"{probe.component:<26} {probe.endpoint:<34} {probe.status:<6} "
            f"{probe.latency_ms:>7.1f}ms  {probe.detail}"
        )
    if report.routing is not None:
        routing = report.routing
        lines.append("")
        lines.append(
            "nlg routing: "
            f"selected={routing.selected or 'none'} "
            f"priority={','.join(routing.priority) or 'none'} "
            f"healthy={','.join(routing.healthy) or 'none'}"
        )
    if report.ask is not None:
        ask = report.ask
        lines.append("")
        honesty = "yes" if ask.epistemic_honest else "NO"
        lines.append(f"ask: epistemic_honest={honesty} status={ask.status}")
        lines.append(
            "  markers: " + (", ".join(ask.external_markers) or "none")
        )
        lines.append(f"  detail: {ask.detail}")
        if ask.reply_excerpt:
            lines.append(f"  reply: {ask.reply_excerpt}")
    lines.append("")
    lines.append(
        f"summary: probes={report.summary.get('probes', 0)} "
        f"ok={report.summary.get(STATUS_OK, 0)} "
        f"warn={report.summary.get(STATUS_WARN, 0)} "
        f"fail={report.summary.get(STATUS_FAIL, 0)} "
        f"skip={report.summary.get(STATUS_SKIP, 0)}"
    )
    lines.append(f"probe_sha256: {report.probe_sha256}")
    verdict = "PASS" if report.exit_code == EXIT_OK else "FAIL"
    lines.append(f"result: {verdict} (exit {report.exit_code})")
    return "\n".join(lines)


# ---------------------------------------------------------------------------
# CLI
# ---------------------------------------------------------------------------


def build_parser() -> argparse.ArgumentParser:
    """Command line interface for the native-stack probe."""
    parser = argparse.ArgumentParser(
        prog=GENERATOR,
        description=(
            "Probe the native non-LLM Konektika SEI stack on loopback. "
            "Strict air-gap by default: zero sockets. --probe-loopback "
            "issues bounded 127.0.0.1 HTTP health probes; --ask audits the "
            "epistemic honesty of one native chat completion."
        ),
        epilog=(
            "Hard blocks: non-loopback hosts, NIM proxy port 8030 and "
            "TENSA decoy honeypot ports 2222/3307/5433/6380. "
            "Exit codes: 0 pass, 1 degraded, 2 usage error."
        ),
    )
    posture = parser.add_mutually_exclusive_group()
    posture.add_argument(
        "--airgap",
        action="store_true",
        help="strict default: validate the probe plan only, open no socket",
    )
    posture.add_argument(
        "--probe-loopback",
        action="store_true",
        help="issue bounded HTTP probes to 127.0.0.1 only",
    )
    parser.add_argument(
        "--ask",
        metavar="PROMPT",
        default=None,
        help=(
            "POST one prompt to 127.0.0.1:8767/api/chat/completions and "
            "audit epistemic honesty (requires --probe-loopback)"
        ),
    )
    parser.add_argument(
        "--timeout-ms",
        type=int,
        default=round(PROBE_TIMEOUT_S * 1000),
        metavar="MS",
        help=(
            f"per-probe timeout in milliseconds "
            f"(default {round(PROBE_TIMEOUT_S * 1000)}, "
            f"range {MIN_TIMEOUT_MS}-{MAX_TIMEOUT_MS})"
        ),
    )
    parser.add_argument(
        "--json",
        action="store_true",
        help="emit deterministic JSON with probe_sha256",
    )
    return parser


def main(argv: list[str] | None = None) -> int:
    """Entry point; returns the process exit code."""
    args = build_parser().parse_args(argv)
    if not MIN_TIMEOUT_MS <= args.timeout_ms <= MAX_TIMEOUT_MS:
        sys.stderr.write(
            f"{GENERATOR}: error: --timeout-ms must be within "
            f"[{MIN_TIMEOUT_MS}, {MAX_TIMEOUT_MS}]\n"
        )
        return EXIT_USAGE
    try:
        report = build_report(
            probe_loopback=args.probe_loopback,
            ask_prompt=args.ask,
            timeout_s=args.timeout_ms / 1000.0,
        )
    except ProbeUsageError as exc:
        sys.stderr.write(f"{GENERATOR}: error: {exc}\n")
        return EXIT_USAGE
    if args.json:
        sys.stdout.write(render_json(report))
    else:
        sys.stdout.write(format_text_report(report))
        sys.stdout.write("\n")
    return report.exit_code


if __name__ == "__main__":
    raise SystemExit(main())
