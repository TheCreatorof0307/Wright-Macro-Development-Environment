"""Unit tests for the Wright OSS BOUND Local Tool Gateway Probe.

Covers the strict air-gap default (zero sockets), the loopback guard that
refuses non-loopback hosts, the NIM proxy port and the TENSA decoy honeypot
ports, health and capability parsing against a mock BOUND HTTP server,
deterministic ``bound_sha256`` receipts with volatile fields excluded,
graceful handling of an unreachable gateway and a live ``--probe-loopback``
smoke against the real BOUND gateway on ``127.0.0.1:8792``.
"""

from __future__ import annotations

import http.server
import json
import socket
import sys
import threading
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

import wright_oss_bound_probe as probe  # noqa: E402

NIM_PORT = 8030
DECOY_PORTS = (2222, 3307, 5433, 6380)

HEALTH_PAYLOAD = {
    "cody": "healthy",
    "konektika-native": "degraded",
    "konektika-py": "healthy",
    "manta-control": "down",
    "redis-local": "down",
}

FIND_PAYLOAD = [
    {
        "name": "create_entities",
        "backend": "memory-local",
        "capability": "memory",
        "enabled": True,
        "schema": "{}",
    },
    {
        "name": "add_observations",
        "backend": "memory-local",
        "capability": "memory",
        "enabled": True,
    },
    {
        "name": "search_nodes",
        "backend": "memory-local",
        "capability": "memory",
        "enabled": False,
    },
]


# ---------------------------------------------------------------------------
# Mock BOUND HTTP server
# ---------------------------------------------------------------------------


class _BoundHandler(http.server.BaseHTTPRequestHandler):
    routes: dict[str, tuple[int, bytes]] = {}
    seen: list[str] = []

    def do_GET(self) -> None:  # noqa: N802 - stdlib naming
        type(self).seen.append(self.path)
        code, body = self.routes.get(
            self.path, (404, b'{"error": "missing"}')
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


@pytest.fixture()
def bound_server():
    """Threaded mock BOUND server on a real ephemeral 127.0.0.1 port."""
    routes = {
        probe.HEALTH_PATH: (
            200,
            json.dumps(HEALTH_PAYLOAD).encode("utf-8"),
        ),
        probe.find_path("memory"): (
            200,
            json.dumps(FIND_PAYLOAD).encode("utf-8"),
        ),
        probe.find_path("memory graph"): (
            200,
            json.dumps(FIND_PAYLOAD[:1]).encode("utf-8"),
        ),
    }
    handler = type(
        "BoundHandler", (_BoundHandler,), {"routes": routes, "seen": []}
    )
    server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), handler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        yield server.server_address[1], handler.seen
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=2.0)


@pytest.fixture()
def closed_port() -> int:
    """A 127.0.0.1 port that was just released and refuses connections."""
    holder = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    try:
        holder.bind(("127.0.0.1", 0))
        return holder.getsockname()[1]
    finally:
        holder.close()


# ---------------------------------------------------------------------------
# Air-gap guarantee
# ---------------------------------------------------------------------------


def test_airgap_mode_opens_zero_tcp_sockets(monkeypatch):
    def forbidden(*args, **kwargs):
        raise AssertionError("air-gap mode must not contact BOUND")

    monkeypatch.setattr(socket, "create_connection", forbidden)
    monkeypatch.setattr(probe, "fetch_json", forbidden)

    report = probe.run_probe(probe_loopback=False, find="memory")

    assert report.mode == probe.AIRGAP_MODE
    assert report.health is None
    assert report.find is None
    assert report.requested_capability == "memory"
    assert report.target is None
    assert len(report.bound_sha256) == 64


def test_airgap_cli_defaults_to_zero_contact(monkeypatch, capsys):
    def forbidden(*args, **kwargs):
        raise AssertionError("default CLI mode must not contact BOUND")

    monkeypatch.setattr(probe, "fetch_json", forbidden)

    assert probe.main(["--json"]) == 0
    document = json.loads(capsys.readouterr().out)
    assert document["mode"] == probe.AIRGAP_MODE
    assert document["reachable"] is False
    assert document["health"] is None
    assert document["find"] is None


# ---------------------------------------------------------------------------
# Target guard
# ---------------------------------------------------------------------------


def test_validate_bound_target_accepts_loopback():
    assert probe.validate_bound_target("127.0.0.1", probe.BOUND_PORT) == (
        "127.0.0.1",
        probe.BOUND_PORT,
    )
    assert probe.validate_bound_target("::1", probe.BOUND_PORT) == (
        "::1",
        probe.BOUND_PORT,
    )
    assert probe.validate_bound_target("[::1]", probe.BOUND_PORT) == (
        "::1",
        probe.BOUND_PORT,
    )
    assert probe.validate_bound_target("localhost", probe.BOUND_PORT) == (
        "127.0.0.1",
        probe.BOUND_PORT,
    )
    assert probe.validate_bound_target("127.8.9.10", 9000) == (
        "127.8.9.10",
        9000,
    )


def test_validate_bound_target_blocks_nim_port():
    with pytest.raises(ValueError, match=str(NIM_PORT)):
        probe.validate_bound_target("127.0.0.1", NIM_PORT)


@pytest.mark.parametrize("port", DECOY_PORTS)
def test_validate_bound_target_blocks_honeypot_ports(port):
    with pytest.raises(ValueError, match=str(port)):
        probe.validate_bound_target("127.0.0.1", port)


@pytest.mark.parametrize(
    "host",
    [
        "10.0.0.5",
        "192.168.1.5",
        "example.com",
        "0.0.0.0",
        "127.0.0.1.evil.com",
    ],
)
def test_validate_bound_target_blocks_non_loopback_hosts(host):
    with pytest.raises(ValueError, match="non-loopback"):
        probe.validate_bound_target(host, probe.BOUND_PORT)


@pytest.mark.parametrize("port", [0, -1, 65536, True, "8792"])
def test_validate_bound_target_blocks_invalid_ports(port):
    with pytest.raises(ValueError, match="invalid port"):
        probe.validate_bound_target("127.0.0.1", port)


def test_probe_refuses_forbidden_port_before_connecting(monkeypatch):
    def forbidden(*args, **kwargs):
        raise AssertionError("must not dial a forbidden port")

    monkeypatch.setattr(probe, "fetch_json", forbidden)

    with pytest.raises(ValueError, match=str(NIM_PORT)):
        probe.run_probe(probe_loopback=True, port=NIM_PORT)
    with pytest.raises(ValueError, match="2222"):
        probe.run_probe(probe_loopback=True, port=2222)


def test_cli_rejects_forbidden_port(capsys):
    assert probe.main(["--probe-loopback", "--port", str(NIM_PORT)]) == 2
    assert str(NIM_PORT) in capsys.readouterr().err


# ---------------------------------------------------------------------------
# Mock BOUND parsing
# ---------------------------------------------------------------------------


def test_mock_bound_health_parsing(bound_server):
    port, seen = bound_server

    report = probe.run_probe(probe_loopback=True, port=port)

    assert report.mode == probe.LOOPBACK_MODE
    assert report.reachable is True
    assert report.errors == ()
    health = report.health
    assert health is not None
    assert health.total == len(HEALTH_PAYLOAD)
    assert health.healthy == 2
    assert health.degraded == 1
    assert health.down == 2
    assert health.manta_control == "down"
    assert [name for name, _ in health.backends] == sorted(HEALTH_PAYLOAD)
    assert seen == [probe.HEALTH_PATH]


def test_mock_bound_find_parsing(bound_server):
    port, _ = bound_server

    report = probe.run_probe(probe_loopback=True, port=port, find="memory")

    found = report.find
    assert found is not None
    assert found.capability == "memory"
    assert [tool.name for tool in found.tools] == [
        "add_observations",
        "create_entities",
        "search_nodes",
    ]
    assert found.enabled == 2
    assert found.backends == ("memory-local",)


def test_find_capability_is_url_encoded(bound_server):
    port, seen = bound_server

    report = probe.run_probe(
        probe_loopback=True, port=port, find="memory graph"
    )

    assert probe.find_path("memory graph") == (
        "/api/bound/find?capability=memory+graph"
    )
    assert seen[-1] == "/api/bound/find?capability=memory+graph"
    assert report.find is not None
    assert len(report.find.tools) == 1


def test_parse_health_accepts_backends_wrapper():
    health = probe.parse_health(
        {"backends": {"a": "healthy", "b": {"status": "down"}}}
    )

    assert health.total == 2
    assert health.healthy == 1
    assert health.down == 1
    assert health.manta_control is None


@pytest.mark.parametrize("payload", [[], "nope", {"a": 1}])
def test_parse_health_rejects_invalid_payloads(payload):
    with pytest.raises(ValueError):
        probe.parse_health(payload)


@pytest.mark.parametrize("payload", [{}, "nope", [1]])
def test_parse_find_rejects_invalid_payloads(payload):
    with pytest.raises(ValueError):
        probe.parse_find(payload, "memory")


# ---------------------------------------------------------------------------
# Unreachable BOUND
# ---------------------------------------------------------------------------


def test_unreachable_bound_is_graceful(closed_port, capsys):
    report = probe.run_probe(probe_loopback=True, port=closed_port)

    assert report.reachable is False
    assert report.health is None
    assert report.errors
    assert len(report.bound_sha256) == 64

    assert probe.main(["--probe-loopback", "--port", str(closed_port)]) == 0
    assert "UNREACHABLE" in capsys.readouterr().out
    assert (
        probe.main(
            ["--probe-loopback", "--port", str(closed_port), "--strict"]
        )
        == 1
    )


# ---------------------------------------------------------------------------
# Deterministic receipts
# ---------------------------------------------------------------------------


def test_bound_sha256_is_deterministic(bound_server):
    port, _ = bound_server

    first = probe.run_probe(probe_loopback=True, port=port, find="memory")
    second = probe.run_probe(probe_loopback=True, port=port, find="memory")

    assert first.bound_sha256 == second.bound_sha256
    assert probe.render_json(first) == probe.render_json(second)


def test_bound_sha256_excludes_volatile_latency():
    base = {"mode": "loopback", "health": {"healthy": 2, "total": 5}}

    assert probe.hash_payload({**base, "latency_ms": 0.5}) == (
        probe.hash_payload({**base, "latency_ms": 987.25})
    )
    assert probe.hash_payload(
        {"mode": "loopback", "tools": [{"name": "x", "latency_ms": 1.0}]}
    ) == probe.hash_payload(
        {"mode": "loopback", "tools": [{"name": "x", "latency_ms": 2.0}]}
    )


def test_bound_sha256_changes_with_content():
    healthy = probe.hash_payload({"health": {"manta-control": "healthy"}})
    down = probe.hash_payload({"health": {"manta-control": "down"}})

    assert healthy != down


def test_json_render_is_sorted_and_sealed(bound_server):
    port, _ = bound_server

    report = probe.run_probe(probe_loopback=True, port=port)
    document = json.loads(probe.render_json(report))

    assert list(document) == sorted(document)
    assert document["bound_sha256"] == report.bound_sha256
    assert len(document["bound_sha256"]) == 64
    assert document["health"]["manta_control"] == "down"


def test_text_report_renders_tables(bound_server):
    port, _ = bound_server

    report = probe.run_probe(probe_loopback=True, port=port, find="memory")
    text = probe.format_text_report(report)

    assert "Wright OSS BOUND Local Tool Gateway Probe" in text
    assert "5 total, 2 healthy, 1 degraded, 2 down" in text
    assert "manta-control: down" in text
    assert "CAPABILITY FIND: memory" in text
    assert "add_observations" in text
    assert f"bound_sha256: {report.bound_sha256}" in text


# ---------------------------------------------------------------------------
# Live smoke
# ---------------------------------------------------------------------------


def test_live_probe_loopback_smoke():
    live = probe.run_probe(probe_loopback=True)
    if not live.reachable:
        pytest.skip("live BOUND gateway is not reachable on 127.0.0.1:8792")

    assert live.mode == probe.LOOPBACK_MODE
    assert live.health is not None
    assert live.health.total >= 1
    assert probe.MANTA_CONTROL_BACKEND in dict(live.health.backends)

    discovery = probe.run_probe(probe_loopback=True, find="memory")
    assert discovery.find is not None
    assert discovery.find.tools
