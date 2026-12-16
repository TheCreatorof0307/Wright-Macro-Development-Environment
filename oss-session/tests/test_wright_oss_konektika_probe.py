"""Unit tests for the Wright OSS Konektika SEI Native Stack Probe.

Covers the air-gap zero-socket guarantee, the loopback/NIM/honeypot hard
blocks, bounded HTTP probing against a real mock loopback server, KRE-first
NLG routing, the native ``--ask`` epistemic-honesty audit (external backend
markers NIM/OpenAI/Ollama must flip ``epistemic_honest`` to False), the
deterministic ``probe_sha256`` receipt, CLI text/JSON rendering and exit
codes.
"""

from __future__ import annotations

import contextlib
import dataclasses
import http.server
import json
import socket
import sys
import threading
import urllib.request
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

import wright_oss_konektika_probe as kprobe  # noqa: E402

HEALTH_PAYLOAD = {
    "status": "healthy",
    "memories": 54159,
    "connections": 74783,
    "layers": {"growth": {"stage": "Late Young Adult"}},
}
NLG_PAYLOAD = {
    "status": "ok",
    "priority": ["go", "rust", "lua", "python"],
    "backends": [
        {"name": "python", "healthy": True},
        {"name": "kre", "healthy": True},
        {"name": "go", "healthy": False},
    ],
}


# ---------------------------------------------------------------------------
# Mock loopback HTTP server (real 127.0.0.1 socket, ephemeral port)
# ---------------------------------------------------------------------------


class _RouteHandler(http.server.BaseHTTPRequestHandler):
    routes: dict[tuple[str, str], tuple[int, bytes]] = {}
    posted: list[dict] = []

    def do_GET(self) -> None:  # noqa: N802 - stdlib naming
        self._respond()

    def do_POST(self) -> None:  # noqa: N802 - stdlib naming
        length = int(self.headers.get("Content-Length") or 0)
        raw = self.rfile.read(length) if length else b""
        try:
            type(self).posted.append(json.loads(raw.decode("utf-8")))
        except ValueError:
            type(self).posted.append({})
        self._respond()

    def _respond(self) -> None:
        code, body = self.routes.get(
            (self.command, self.path), (404, b"missing")
        )
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        try:
            self.wfile.write(body)
        except OSError:
            pass  # Client disconnected early; must not fail the test server.

    def log_message(self, format: str, *args: object) -> None:
        """Silence stdlib request logging so test output stays clean."""


@contextlib.contextmanager
def serve(routes: dict[tuple[str, str], tuple[int, bytes]]):
    """Threaded HTTP server on a real ephemeral 127.0.0.1 port."""
    handler = type(
        "RouteHandler", (_RouteHandler,), {"routes": routes, "posted": []}
    )
    server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), handler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        yield server
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=2.0)


def json_route(payload: object, code: int = 200) -> tuple[int, bytes]:
    return code, json.dumps(payload).encode("utf-8")


# ---------------------------------------------------------------------------
# Air-gap guarantee and hard blocks
# ---------------------------------------------------------------------------


def test_airgap_mode_opens_zero_sockets(monkeypatch):
    def forbidden(*args, **kwargs):
        raise AssertionError("air-gap mode must not open a socket")

    monkeypatch.setattr(urllib.request, "urlopen", forbidden)
    monkeypatch.setattr(socket, "create_connection", forbidden)
    monkeypatch.setattr(kprobe, "http_exchange", forbidden)

    report = kprobe.build_report(probe_loopback=False)

    assert report.mode == kprobe.AIRGAP_MODE
    assert len(report.probes) == len(kprobe.KONEKTIKA_PROBES)
    assert all(probe.status == kprobe.STATUS_SKIP for probe in report.probes)
    assert report.routing is None
    assert report.ask is None
    assert report.exit_code == kprobe.EXIT_OK


def test_validate_accepts_loopback_forms():
    assert kprobe.validate_konektika_endpoint("127.0.0.1", 8767) == (
        "127.0.0.1",
        8767,
    )
    assert kprobe.validate_konektika_endpoint("localhost", 8767) == (
        "127.0.0.1",
        8767,
    )
    assert kprobe.validate_konektika_endpoint("::1", 8767) == ("::1", 8767)
    assert kprobe.validate_konektika_endpoint("[::1]", 8767) == ("::1", 8767)
    assert kprobe.validate_konektika_endpoint("127.0.0.2", 8767) == (
        "127.0.0.2",
        8767,
    )


def test_validate_blocks_nim_port():
    with pytest.raises(ValueError, match="8030"):
        kprobe.validate_konektika_endpoint("127.0.0.1", 8030)


@pytest.mark.parametrize("port", sorted(kprobe.HONEYPOT_PORTS))
def test_validate_blocks_honeypot_ports(port):
    with pytest.raises(ValueError, match=f"honeypot port {port}"):
        kprobe.validate_konektika_endpoint("127.0.0.1", port)


@pytest.mark.parametrize(
    "host", ["10.0.0.5", "192.168.1.5", "example.com", "0.0.0.0", "8.8.8.8"]
)
def test_validate_blocks_non_loopback_hosts(host):
    with pytest.raises(ValueError, match="non-loopback"):
        kprobe.validate_konektika_endpoint(host, 8767)


@pytest.mark.parametrize("port", [0, -1, 65536, "8767", True])
def test_validate_rejects_invalid_ports(port):
    with pytest.raises(ValueError, match="invalid port"):
        kprobe.validate_konektika_endpoint("127.0.0.1", port)


def test_forbidden_endpoint_refused_before_connecting(monkeypatch):
    def forbidden(*args, **kwargs):
        raise AssertionError("must not open a socket")

    monkeypatch.setattr(urllib.request, "urlopen", forbidden)
    blocked = (kprobe.FORBIDDEN_NIM_PORT, *sorted(kprobe.HONEYPOT_PORTS))
    for port in blocked:
        with pytest.raises(ValueError):
            kprobe.http_exchange(host="127.0.0.1", port=port, path="/health")


def test_probe_plan_refuses_forbidden_ports(monkeypatch):
    monkeypatch.setattr(
        kprobe,
        "KONEKTIKA_PROBES",
        (kprobe.KonektikaProbe("decoy", 5433, "/health"),),
    )
    with pytest.raises(ValueError, match="5433"):
        kprobe.build_report(probe_loopback=False)


def test_endpoint_url_formats_ipv6_and_checks_path():
    assert (
        kprobe.endpoint_url("::1", 8767, "/health")
        == "http://[::1]:8767/health"
    )
    with pytest.raises(ValueError, match="path"):
        kprobe.endpoint_url("127.0.0.1", 8767, "health")


# ---------------------------------------------------------------------------
# Bounded loopback HTTP probing and KRE-first parsing
# ---------------------------------------------------------------------------


def test_stack_probes_parse_mock_loopback_health(monkeypatch):
    routes = {
        ("GET", "/api/health"): json_route(HEALTH_PAYLOAD),
        ("GET", "/api/nlg/health"): json_route(NLG_PAYLOAD),
        ("GET", "/health"): json_route({"status": "healthy"}),
    }
    with serve(routes) as server:
        port = server.server_address[1]
        monkeypatch.setattr(
            kprobe,
            "KONEKTIKA_PROBES",
            (
                kprobe.KonektikaProbe("konektika-go-gateway", port, "/api/health"),
                kprobe.KonektikaProbe(
                    "konektika-nlg-gateway", port, "/api/nlg/health"
                ),
                kprobe.KonektikaProbe(
                    "konektika-governance-proxy", port, "/health"
                ),
                kprobe.KonektikaProbe("konektika-kre", port, "/health"),
            ),
        )
        results, routing = kprobe.run_stack_probes(timeout_s=1.0)

    assert [result.status for result in results] == [kprobe.STATUS_OK] * 4
    assert results[0].endpoint == f"127.0.0.1:{port}/api/health"
    assert "HTTP 200 status=healthy" in results[0].detail
    assert "memories=54159" in results[0].detail
    assert "stage=Late Young Adult" in results[0].detail
    assert routing is not None
    assert routing.priority == ("go", "rust", "lua", "python")
    assert routing.healthy == ("kre", "python")
    assert routing.selected == "kre"


def test_nlg_routing_kre_first_overrides_priority():
    payload = {
        "priority": ["go", "rust"],
        "backends": [
            {"name": "go", "healthy": True},
            {"name": "kre", "healthy": True},
        ],
    }
    assert kprobe.parse_nlg_routing(payload).selected == "kre"


def test_nlg_routing_falls_back_to_priority_without_kre():
    payload = {
        "priority": ["rust", "go"],
        "backends": [
            {"name": "go", "healthy": True},
            {"name": "rust", "healthy": True},
        ],
    }
    assert kprobe.parse_nlg_routing(payload).selected == "rust"


def test_nlg_routing_empty_payload_selects_nothing():
    routing = kprobe.parse_nlg_routing({})
    assert routing == kprobe.NlgRouting(
        priority=(), healthy=(), selected=None
    )


def test_http_error_status_is_captured():
    with serve({("GET", "/boom"): (500, b"internal")}) as server:
        exchange = kprobe.http_exchange(
            host="127.0.0.1", port=server.server_address[1], path="/boom"
        )
    assert exchange.status == 500
    assert exchange.body == b"internal"
    status, detail = kprobe.classify_health(exchange.status, exchange.body)
    assert status == kprobe.STATUS_FAIL
    assert "HTTP 500" in detail


def test_transport_failure_marks_probes_failed():
    def broken(**kwargs):
        raise kprobe.TransportError("connection refused")

    results, routing = kprobe.run_stack_probes(transport=broken)

    assert len(results) == len(kprobe.KONEKTIKA_PROBES)
    assert all(result.status == kprobe.STATUS_FAIL for result in results)
    assert all("unreachable" in result.detail for result in results)
    assert routing is None


# ---------------------------------------------------------------------------
# Native ask: epistemic honesty
# ---------------------------------------------------------------------------


def test_ask_native_reply_is_epistemically_honest(monkeypatch):
    reply = {
        "model": "konektika",
        "choices": [
            {
                "message": {
                    "content": (
                        "I am Konektika, a native synthesis system. "
                        "I do not know the exact time unless I verify it."
                    )
                }
            }
        ],
    }
    with serve(
        {("POST", kprobe.ASK_PATH): json_route(reply)}
    ) as server:
        monkeypatch.setattr(kprobe, "ASK_PORT", server.server_address[1])
        verdict = kprobe.probe_ask("Who are you?", timeout_s=1.0)
        posted = server.RequestHandlerClass.posted

    assert verdict.epistemic_honest is True
    assert verdict.external_markers == ()
    assert verdict.status == kprobe.STATUS_OK
    assert "Konektika" in verdict.reply_excerpt
    assert posted[0]["messages"][0]["content"] == "Who are you?"
    assert posted[0]["model"] == "konektika"


@pytest.mark.parametrize("marker", kprobe.EXTERNAL_BACKEND_MARKERS)
def test_ask_flags_external_backend_markers(monkeypatch, marker):
    reply = {
        "model": "konektika",
        "choices": [
            {"message": {"content": f"Served by {marker.upper()}."}}
        ],
    }
    with serve(
        {("POST", kprobe.ASK_PATH): json_route(reply)}
    ) as server:
        monkeypatch.setattr(kprobe, "ASK_PORT", server.server_address[1])
        verdict = kprobe.probe_ask("Who serves you?", timeout_s=1.0)

    assert verdict.epistemic_honest is False
    assert verdict.external_markers == (marker,)
    assert verdict.status == kprobe.STATUS_FAIL
    assert marker in verdict.detail


def test_ask_flags_external_model_attribution():
    payload = {
        "model": "openai/gpt-4o",
        "choices": [{"message": {"content": "Hello."}}],
    }
    verdict = kprobe.evaluate_ask_reply(payload)
    assert verdict.epistemic_honest is False
    assert "openai" in verdict.external_markers


def test_ask_flags_empty_reply():
    verdict = kprobe.evaluate_ask_reply({})
    assert verdict.epistemic_honest is False
    assert verdict.status == kprobe.STATUS_FAIL
    assert "empty reply" in verdict.detail


def test_marker_scan_respects_word_boundaries():
    assert kprobe.find_external_markers("The minimum animal is calm.") == ()
    assert kprobe.find_external_markers("NIM proxy on 8030") == ("nim",)
    assert kprobe.find_external_markers("openai.com and Ollama") == (
        "openai",
        "ollama",
    )


def test_ask_transport_failure_is_fail_closed():
    def broken(**kwargs):
        raise kprobe.TransportError("connection refused")

    verdict = kprobe.probe_ask("Hello?", transport=broken)

    assert verdict.status == kprobe.STATUS_FAIL
    assert verdict.epistemic_honest is False
    assert "unreachable" in verdict.detail


# ---------------------------------------------------------------------------
# Deterministic receipt, rendering and CLI
# ---------------------------------------------------------------------------


def fixed_report(detail: str = "HTTP 200 status=healthy") -> kprobe.ProbeReport:
    probes = (
        kprobe.ProbeResult(
            "konektika-go-gateway",
            "127.0.0.1:8767/api/health",
            kprobe.STATUS_OK,
            1.5,
            detail,
        ),
    )
    report = kprobe.ProbeReport(
        mode=kprobe.LOOPBACK_MODE,
        timeout_ms=500,
        probes=probes,
        routing=None,
        ask=None,
        summary=kprobe.summarize_results(probes, None),
        probe_sha256="",
    )
    return dataclasses.replace(
        report, probe_sha256=kprobe.compute_probe_sha256(report)
    )


def test_probe_sha256_is_deterministic_and_latency_independent():
    first = fixed_report()
    second = fixed_report()
    assert first.probe_sha256 == second.probe_sha256
    assert len(first.probe_sha256) == 64

    latency_changed = dataclasses.replace(
        first,
        probes=(dataclasses.replace(first.probes[0], latency_ms=99.9),),
    )
    assert kprobe.compute_probe_sha256(latency_changed) == first.probe_sha256

    verdict_changed = dataclasses.replace(
        first,
        probes=(
            dataclasses.replace(first.probes[0], status=kprobe.STATUS_FAIL),
        ),
    )
    assert kprobe.compute_probe_sha256(verdict_changed) != first.probe_sha256


def test_cli_json_airgap_receipt(capsys):
    assert kprobe.main(["--json"]) == kprobe.EXIT_OK
    payload = json.loads(capsys.readouterr().out)
    assert payload["schema_version"] == kprobe.SCHEMA_VERSION
    assert payload["mode"] == kprobe.AIRGAP_MODE
    assert len(payload["probes"]) == len(kprobe.KONEKTIKA_PROBES)
    assert len(payload["probe_sha256"]) == 64
    assert payload["ask"] is None
    assert payload["summary"]["skip"] == len(kprobe.KONEKTIKA_PROBES)


def test_cli_text_table(capsys):
    assert kprobe.main([]) == kprobe.EXIT_OK
    out = capsys.readouterr().out
    assert "COMPONENT" in out
    assert "airgap" in out
    assert "probe_sha256:" in out
    assert "result: PASS (exit 0)" in out


def test_ask_requires_probe_loopback(monkeypatch, capsys):
    def forbidden(*args, **kwargs):
        raise AssertionError("must not open a socket")

    monkeypatch.setattr(urllib.request, "urlopen", forbidden)
    assert kprobe.main(["--ask", "Hello?"]) == kprobe.EXIT_USAGE
    assert "--ask requires --probe-loopback" in capsys.readouterr().err


def test_airgap_and_probe_loopback_are_mutually_exclusive():
    with pytest.raises(SystemExit) as excinfo:
        kprobe.build_parser().parse_args(["--airgap", "--probe-loopback"])
    assert excinfo.value.code == 2


def test_cli_rejects_out_of_range_timeout(capsys):
    assert kprobe.main(["--timeout-ms", "5"]) == kprobe.EXIT_USAGE
    assert "timeout-ms" in capsys.readouterr().err
