#!/usr/bin/env python3
"""Tests for the Wright OSS v5.0 paradigm attestation harness."""

import copy
import hashlib
import json
import math
import os
import socket
import sqlite3
import struct
import subprocess
import sys
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

import wright_oss_bench as wob  # noqa: E402
import wright_oss_paradigm_bench as wopb  # noqa: E402

SCRIPT = Path(__file__).resolve().parents[1] / "wright_oss_paradigm_bench.py"
TOKEN_SENTINEL = "wright-paradigm-token-4f8c-DO-NOT-LEAK"


# ---------------------------------------------------------------------------
# Fixtures and helpers
# ---------------------------------------------------------------------------


def _write_tensa(path, overall="Ok", monitors=None, seq_no=7):
    payload = {
        "seq_no": seq_no,
        "daemon_uptime_secs": 12.5,
        "overall_health": overall,
        "monitors": (
            monitors
            if monitors is not None
            else {"immune": {"status": "Ok"}, "guard": {"status": "Ok"}}
        ),
    }
    Path(path).write_text(json.dumps(payload), encoding="utf-8")


def _make_countersign_db(path):
    connection = sqlite3.connect(path)
    try:
        connection.execute(
            "CREATE TABLE entries ("
            "id INTEGER PRIMARY KEY, kind TEXT NOT NULL, "
            "verdict TEXT, entry_hash TEXT NOT NULL)"
        )
        rows = [
            ("claim", None, "h1"),
            ("claim", None, "h2"),
            ("claim", None, "h3"),
            ("verdict", "countersign", "h4"),
            ("verdict", "countersign", "h5"),
            ("verdict", "reject", "h6"),
        ]
        connection.executemany(
            "INSERT INTO entries (kind, verdict, entry_hash) VALUES (?, ?, ?)",
            rows,
        )
        connection.commit()
    finally:
        connection.close()


def _fake_artifacts(tmp_path):
    first = tmp_path / "wright-kerneld"
    first.write_bytes(b"\x7fELF" + b"k" * 64)
    second = tmp_path / "wright-ui"
    second.write_bytes(b"\x7fELF" + b"u" * 32)
    return (
        wopb.ArtifactSpec("wright-kerneld", first),
        wopb.ArtifactSpec("wright-ui", second),
    )


def _airgap_report(tmp_path):
    tensa = tmp_path / "tensa.json"
    _write_tensa(tensa)
    db = tmp_path / "countersign.db"
    _make_countersign_db(db)
    config = wopb.BenchConfig(
        artifacts=_fake_artifacts(tmp_path),
        tensa_status=tensa,
        countersign_db=db,
    )
    return wopb.build_report(config)


class _MockHttp:
    """Threaded loopback HTTP fixture serving canned JSON payloads."""

    def __init__(self, payloads):
        self.payloads = dict(payloads)
        self.requests = []
        outer = self

        class Handler(BaseHTTPRequestHandler):
            def do_GET(self):
                outer.requests.append(self.path)
                payload = outer.payloads.get(self.path)
                if payload is None:
                    body = b'{"error": "not found"}'
                    status = 404
                else:
                    body = json.dumps(payload).encode("utf-8")
                    status = 200
                self.send_response(status)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            def log_message(self, *args):
                pass

        self._server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self._thread = threading.Thread(
            target=self._server.serve_forever, daemon=True
        )

    def __enter__(self):
        self._thread.start()
        return self

    def __exit__(self, *exc_info):
        self._server.shutdown()
        self._server.server_close()
        self._thread.join(timeout=5.0)

    @property
    def port(self):
        return self._server.server_address[1]


def _fake_http_probe(payloads):
    """In-memory replacement for ``http_probe`` keyed by URL path."""

    def probe(host, port, path, timeout_s=wopb.DEFAULT_TIMEOUT_S):
        wopb.validate_endpoint(host, port)
        payload = payloads.get(path)
        if payload is None:
            return wopb.HttpResult(
                host=host,
                port=port,
                path=path,
                status=None,
                latency_ms=0.25,
                error="URLError: connection refused",
            )
        return wopb.HttpResult(
            host=host,
            port=port,
            path=path,
            status=200,
            latency_ms=0.5,
            body=json.dumps(payload).encode("utf-8"),
        )

    return probe


class _MockKerneld:
    """Minimal UDS server speaking the wright_oss_bench framed wire codec."""

    def __init__(self, sock_path):
        self.sock_path = Path(sock_path)
        self._stop = threading.Event()
        self._thread = threading.Thread(target=self._serve, daemon=True)

    def __enter__(self):
        self._thread.start()
        deadline = time.monotonic() + 5.0
        while not self.sock_path.exists():
            if time.monotonic() > deadline:
                raise RuntimeError("mock kerneld socket did not appear")
            time.sleep(0.005)
        return self

    def __exit__(self, *exc_info):
        self._stop.set()
        self._thread.join(timeout=5.0)

    def _serve(self):
        server = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        try:
            server.bind(str(self.sock_path))
            server.listen(4)
            server.settimeout(0.1)
            while not self._stop.is_set():
                try:
                    connection, _ = server.accept()
                except socket.timeout:
                    continue
                with connection:
                    header = self._read_exact(connection, 4)
                    if len(header) != 4:
                        continue
                    (length,) = struct.unpack(">I", header)
                    payload = (
                        self._read_exact(connection, length) if length else b""
                    )
                    request = wob.decode_raw(payload)
                    if request.get("method") != "ping":
                        continue
                    connection.sendall(
                        wob.encode_frame(
                            wob.MsgMap([("ok", True), ("status", "ok")])
                        )
                    )
        finally:
            server.close()

    @staticmethod
    def _read_exact(connection, count):
        chunks = []
        remaining = count
        while remaining:
            chunk = connection.recv(remaining)
            if not chunk:
                break
            chunks.append(chunk)
            remaining -= len(chunk)
        return b"".join(chunks)


def _fake_systemd_run(tmp_path, exit_code=0):
    path = tmp_path / "systemd-run"
    log = tmp_path / "launches.log"
    path.write_text(
        f'#!/bin/sh\necho ran >> "{log}"\nexit {exit_code}\n',
        encoding="utf-8",
    )
    path.chmod(0o755)
    return path, log


# ---------------------------------------------------------------------------
# Kahan compensated statistics and percentiles
# ---------------------------------------------------------------------------


def test_kahan_sum_exact_cancellation():
    assert wopb.kahan_sum([1e16, 1.0, -1e16]) == 1.0
    assert wopb.naive_sum([1e16, 1.0, -1e16]) == 0.0


def test_kahan_sum_matches_fsum_tightly():
    values = [0.1] * 10 + [1e-8, -1e-8, 3.25]
    assert wopb.kahan_sum(values) == pytest.approx(
        math.fsum(values), abs=1e-15
    )


def test_kahan_mean_compensated():
    assert wopb.kahan_mean([1e16, 1.0, -1e16]) == pytest.approx(1.0 / 3.0)


def test_kahan_mean_empty_raises():
    with pytest.raises(ValueError):
        wopb.kahan_mean([])


def test_exact_percentile_singleton():
    assert wopb.exact_percentile([42.0], 50) == 42.0
    assert wopb.exact_percentile([42.0], 99) == 42.0


def test_exact_percentile_odd_list():
    values = [5.0, 1.0, 3.0, 2.0, 4.0]
    assert wopb.exact_percentile(values, 50) == pytest.approx(3.0)
    assert wopb.exact_percentile(values, 95) == pytest.approx(4.8)
    assert wopb.exact_percentile(values, 99) == pytest.approx(4.96)


def test_exact_percentile_even_list():
    values = [10.0, 20.0, 30.0, 40.0]
    assert wopb.exact_percentile(values, 50) == pytest.approx(25.0)
    assert wopb.exact_percentile(values, 95) == pytest.approx(38.5)
    assert wopb.exact_percentile(values, 99) == pytest.approx(39.7)


def test_exact_percentile_rejects_bad_input():
    with pytest.raises(ValueError):
        wopb.exact_percentile([], 50)
    with pytest.raises(ValueError):
        wopb.exact_percentile([1.0], -1)
    with pytest.raises(ValueError):
        wopb.exact_percentile([1.0], 101)


def test_summarize_ms_uses_kahan():
    summary = wopb.summarize_ms([1.0, 2.0, 3.0, 4.0]).to_dict()
    assert summary["samples"] == 4
    assert summary["mean_ms"] == pytest.approx(2.5)
    assert summary["p50_ms"] == pytest.approx(2.5)
    assert summary["p95_ms"] == pytest.approx(3.85)
    assert summary["p99_ms"] == pytest.approx(3.97)
    assert summary["min_ms"] == 1.0
    assert summary["max_ms"] == 4.0


def test_summarize_ms_rejects_non_finite():
    with pytest.raises(ValueError):
        wopb.summarize_ms([1.0, float("nan")])


# ---------------------------------------------------------------------------
# Target policy: loopback only, never NIM, never a honeypot
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("port", [8030, 2222, 3307, 5433, 6380])
def test_validate_endpoint_refuses_forbidden_ports(port):
    with pytest.raises(wopb.UnsafeTargetError):
        wopb.validate_endpoint("127.0.0.1", port)


@pytest.mark.parametrize(
    "host", ["192.168.1.5", "10.0.0.1", "example.com", "::2", "8.8.8.8"]
)
def test_validate_endpoint_refuses_non_loopback(host):
    with pytest.raises(wopb.UnsafeTargetError):
        wopb.validate_endpoint(host, 8767)


def test_validate_endpoint_normalizes_loopback():
    assert wopb.validate_endpoint("localhost", 8767) == ("127.0.0.1", 8767)
    assert wopb.validate_endpoint("127.0.0.1", 8767) == ("127.0.0.1", 8767)
    assert wopb.validate_endpoint("127.8.9.10", 8767) == ("127.8.9.10", 8767)
    assert wopb.validate_endpoint("::1", 8767) == ("::1", 8767)


@pytest.mark.parametrize("port", [0, 65536, -1, True, "80"])
def test_validate_endpoint_rejects_invalid_ports(port):
    with pytest.raises(wopb.UnsafeTargetError):
        wopb.validate_endpoint("127.0.0.1", port)


def test_endpoint_url_is_pure_string_construction():
    assert (
        wopb.endpoint_url("127.0.0.1", 8767, "/api/health")
        == "http://127.0.0.1:8767/api/health"
    )


def test_http_probe_refuses_forbidden_before_dial(monkeypatch):
    def bomb(*args, **kwargs):
        raise AssertionError("no socket may be created for a refused target")

    monkeypatch.setattr(socket, "socket", bomb)
    with pytest.raises(wopb.UnsafeTargetError):
        wopb.http_probe("127.0.0.1", 8030, "/health")
    with pytest.raises(wopb.UnsafeTargetError):
        wopb.http_probe("192.168.1.20", 8767, "/health")


# ---------------------------------------------------------------------------
# Release artifacts
# ---------------------------------------------------------------------------


def test_inspect_artifact_elf_and_sha(tmp_path):
    path = tmp_path / "wright-kerneld"
    payload = b"\x7fELF" + b"payload" * 100
    path.write_bytes(payload)
    info = wopb.inspect_artifact(wopb.ArtifactSpec("wright-kerneld", path))
    assert info["present"] is True
    assert info["regular"] is True
    assert info["elf"] is True
    assert info["size_bytes"] == len(payload)
    assert info["sha256"] == hashlib.sha256(payload).hexdigest()


def test_inspect_artifact_non_elf(tmp_path):
    path = tmp_path / "wright-ui"
    path.write_bytes(b"#!/bin/sh\nexit 0\n")
    info = wopb.inspect_artifact(wopb.ArtifactSpec("wright-ui", path))
    assert info["present"] is True
    assert info["elf"] is False


def test_inspect_artifact_missing(tmp_path):
    info = wopb.inspect_artifact(
        wopb.ArtifactSpec("wright-ui", tmp_path / "absent")
    )
    assert info["present"] is False
    assert info["error"] == "missing"


# ---------------------------------------------------------------------------
# TENSA snapshot and Countersign ledger (read-only)
# ---------------------------------------------------------------------------


def test_load_tensa_status_fixture(tmp_path):
    path = tmp_path / "tensa.json"
    _write_tensa(
        path,
        overall="Ok",
        monitors={
            "immune": {"status": "Ok"},
            "guard": {"status": "Degraded"},
            "net": {"status": "Ok"},
        },
        seq_no=42,
    )
    snapshot = wopb.load_tensa_status(path)
    assert snapshot["available"] is True
    assert snapshot["overall_health"] == "Ok"
    assert snapshot["seq_no"] == 42
    assert snapshot["monitors"] == 3
    assert snapshot["monitor_statuses"] == {"Degraded": 1, "Ok": 2}


def test_load_tensa_status_corrupt(tmp_path):
    path = tmp_path / "tensa.json"
    path.write_text("{not json", encoding="utf-8")
    snapshot = wopb.load_tensa_status(path)
    assert snapshot["available"] is False
    assert "invalid JSON" in snapshot["error"]


def test_load_tensa_status_missing(tmp_path):
    snapshot = wopb.load_tensa_status(tmp_path / "absent.json")
    assert snapshot["available"] is False
    assert "unreadable" in snapshot["error"]


def test_inspect_countersign_readonly_untouched(tmp_path):
    db = tmp_path / "countersign.db"
    _make_countersign_db(db)
    before = hashlib.sha256(db.read_bytes()).hexdigest()
    snapshot = wopb.inspect_countersign(db)
    after = hashlib.sha256(db.read_bytes()).hexdigest()
    assert snapshot["available"] is True
    assert snapshot["total_entries"] == 6
    assert snapshot["claims"] == 3
    assert snapshot["verdicts"] == 3
    assert snapshot["countersigned"] == 2
    assert snapshot["rejected"] == 1
    assert before == after


def test_inspect_countersign_missing(tmp_path):
    snapshot = wopb.inspect_countersign(tmp_path / "absent.db")
    assert snapshot["available"] is False
    assert snapshot["error"] == "missing"


# ---------------------------------------------------------------------------
# KRE-first routing
# ---------------------------------------------------------------------------


def test_parse_nlg_routing_kre_first():
    payload = {
        "priority": ["go", "rust"],
        "backends": [
            {"name": "go", "healthy": True},
            {"name": "kre", "healthy": True},
        ],
    }
    routing = wopb.parse_nlg_routing(payload)
    assert routing["selected"] == "kre"
    assert routing["kre_healthy"] is True
    assert routing["kre_first_ok"] is True
    assert routing["healthy"] == ["go", "kre"]


def test_parse_nlg_routing_falls_back_to_priority():
    payload = {
        "priority": ["go", "rust"],
        "backends": [
            {"name": "rust", "healthy": True},
            {"name": "kre", "healthy": False},
        ],
    }
    routing = wopb.parse_nlg_routing(payload)
    assert routing["selected"] == "rust"
    assert routing["kre_first_ok"] is False


def test_parse_nlg_routing_invalid_payloads():
    assert wopb.parse_nlg_routing(None) is None
    assert wopb.parse_nlg_routing({"backends": "nope"}) is None


# ---------------------------------------------------------------------------
# HTTP probing against a mock loopback server
# ---------------------------------------------------------------------------


def test_http_probe_mock_server():
    with _MockHttp({"/api/health": {"status": "ok"}}) as server:
        result = wopb.http_probe("127.0.0.1", server.port, "/api/health")
        missing = wopb.http_probe("127.0.0.1", server.port, "/nope")
    assert result.ok is True
    assert result.status == 200
    assert wopb.parse_json_body(result.body) == {"status": "ok"}
    assert missing.status == 404
    assert missing.ok is True
    assert math.isfinite(result.latency_ms)


def test_run_pillar2_with_mock_endpoints(monkeypatch):
    payloads = {
        "/api/health": {"status": "ok"},
        "/api/nlg/health": {
            "status": "ok",
            "priority": ["go", "rust"],
            "backends": [
                {"name": "kre", "healthy": True},
                {"name": "go", "healthy": True},
            ],
        },
        "/health": {"status": "healthy"},
    }
    with _MockHttp(payloads) as server:
        endpoints = (
            wopb.Endpoint("gateway", "127.0.0.1", server.port, "/api/health"),
            wopb.Endpoint("nlg", "127.0.0.1", server.port, "/api/nlg/health"),
            wopb.Endpoint("governance", "127.0.0.1", server.port, "/health"),
            wopb.Endpoint("kre", "127.0.0.1", server.port, "/health"),
        )
        monkeypatch.setattr(wopb, "KONEKTIKA_ENDPOINTS", endpoints)
        pillar = wopb.run_pillar2(
            wopb.BenchConfig(live=True, samples=3, timeout_s=2.0)
        )
    assert pillar["status"] == "pass"
    assert pillar["kre_first"]["selected"] == "kre"
    for entry in pillar["endpoints"].values():
        assert entry["http_ok"] == 3
        assert entry["latency_ms"]["samples"] == 3


def test_run_pillar3_with_mock_bound_and_fixtures(tmp_path, monkeypatch):
    tensa = tmp_path / "tensa.json"
    _write_tensa(
        tensa,
        overall="Ok",
        monitors={"immune": {"status": "Ok"}, "guard": {"status": "Ok"}},
    )
    db = tmp_path / "countersign.db"
    _make_countersign_db(db)
    payload = {
        "/api/bound/health": {
            "konektika-py": "healthy",
            "git-local": "down",
            "manta-control": "degraded",
        }
    }
    with _MockHttp(payload) as server:
        endpoint = wopb.Endpoint(
            "bound", "127.0.0.1", server.port, "/api/bound/health"
        )
        monkeypatch.setattr(wopb, "BOUND_ENDPOINT", endpoint)
        pillar = wopb.run_pillar3(
            wopb.BenchConfig(
                live=True, tensa_status=tensa, countersign_db=db
            )
        )
    assert pillar["status"] == "pass"
    assert pillar["tensa"]["overall_health"] == "Ok"
    assert pillar["countersign"]["available"] is True
    assert pillar["bound"]["status"] == "pass"
    assert pillar["bound"]["healthy"] == 1
    assert pillar["bound"]["down"] == 1
    assert pillar["bound"]["degraded"] == 1


# ---------------------------------------------------------------------------
# Air-gap guarantees and attestation determinism
# ---------------------------------------------------------------------------


def test_airgap_opens_zero_sockets(tmp_path, monkeypatch):
    import urllib.request

    def bomb(*args, **kwargs):
        raise AssertionError("no socket may open during an air-gap run")

    monkeypatch.setattr(socket, "socket", bomb)
    monkeypatch.setattr(urllib.request, "urlopen", bomb)
    tensa = tmp_path / "tensa.json"
    _write_tensa(tensa)
    db = tmp_path / "countersign.db"
    _make_countersign_db(db)
    report = wopb.build_report(
        wopb.BenchConfig(
            artifacts=_fake_artifacts(tmp_path),
            tensa_status=tensa,
            countersign_db=db,
        )
    )
    assert report["mode"] == "airgap"
    assert report["pillars"]["native_cognitive_loop"]["status"] == "skip"
    assert report["pillars"]["cgroup_lane_b"]["status"] == "skip"
    assert report["pillars"]["sovereign_micro_ipc"]["status"] == "pass"


def test_airgap_attestation_deterministic(tmp_path):
    config = wopb.BenchConfig(
        artifacts=_fake_artifacts(tmp_path),
        tensa_status=tmp_path / "tensa.json",
        countersign_db=tmp_path / "countersign.db",
    )
    _write_tensa(config.tensa_status)
    _make_countersign_db(config.countersign_db)
    first = wopb.build_report(config)
    second = wopb.build_report(config)
    assert first["attestation_sha256"] == second["attestation_sha256"]
    assert len(first["attestation_sha256"]) == 64
    volatile = ("started_at", "attestation_sha256")
    assert {
        key: value for key, value in first.items() if key not in volatile
    } == {key: value for key, value in second.items() if key not in volatile}


def test_attestation_ignores_latency_and_timestamps(tmp_path):
    report = _airgap_report(tmp_path)
    before = report["attestation_sha256"]
    mutated = copy.deepcopy(report)
    mutated["started_at"] = "1999-01-01T00:00:00+0000"
    mutated["pillars"]["sovereign_micro_ipc"]["artifacts"][0][
        "size_bytes"
    ] = 1
    mutated["pillars"]["active_immune_tool_mesh"]["tensa"]["seq_no"] = 999999
    mutated["pillars"]["active_immune_tool_mesh"]["countersign"][
        "total_entries"
    ] = 0
    assert wopb.compute_attestation(mutated) == before


def test_attestation_sensitive_to_verdict(tmp_path):
    report = _airgap_report(tmp_path)
    before = report["attestation_sha256"]
    mutated = copy.deepcopy(report)
    mutated["pillars"]["cgroup_lane_b"]["status"] = "pass"
    assert wopb.compute_attestation(mutated) != before


def test_format_report_text_contains_attestation(tmp_path):
    report = _airgap_report(tmp_path)
    text = wopb.format_report_text(report)
    assert report["attestation_sha256"] in text
    assert "kahan precision" in text
    assert text.isascii()


# ---------------------------------------------------------------------------
# Optional UDS ping (Pillar 1)
# ---------------------------------------------------------------------------


def test_socket_ping_roundtrips(tmp_path):
    sock_path = tmp_path / "wright.sock"
    token_path = Path(f"{sock_path}.token")
    token_path.write_text(TOKEN_SENTINEL + "\n", encoding="utf-8")
    token_path.chmod(0o600)
    with _MockKerneld(sock_path):
        result = wopb.probe_socket_ping(sock_path, samples=3)
    assert result["status"] == "pass"
    assert result["responses_ok"] == 3
    assert result["responses_failed"] == 0
    assert result["latency_ms"]["samples"] == 3
    assert TOKEN_SENTINEL not in json.dumps(result)


def test_socket_ping_skips_missing_socket(tmp_path):
    result = wopb.probe_socket_ping(tmp_path / "absent.sock", samples=2)
    assert result["status"] == "skip"
    assert "missing" in result["reason"]


def test_socket_ping_skips_non_socket(tmp_path):
    regular = tmp_path / "not.sock"
    regular.write_text("x", encoding="utf-8")
    result = wopb.probe_socket_ping(regular, samples=1)
    assert result["status"] == "skip"
    assert "not a unix domain socket" in result["reason"]


def test_socket_ping_skips_without_token(tmp_path):
    sock_path = tmp_path / "wright.sock"
    with _MockKerneld(sock_path):
        result = wopb.probe_socket_ping(sock_path, samples=1)
    assert result["status"] == "skip"
    assert "token" in result["reason"]


# ---------------------------------------------------------------------------
# Cgroup v2 Lane-B (Pillar 4)
# ---------------------------------------------------------------------------


def test_probe_cgroup_three_launches(tmp_path):
    fake, log = _fake_systemd_run(tmp_path)
    probe = wopb.probe_cgroup(3, 5.0, systemd_run=str(fake))
    assert probe["status"] == "pass"
    assert probe["launches_completed"] == 3
    assert probe["latency_ms"]["samples"] == 3
    assert len(log.read_text().splitlines()) == 3


def test_probe_cgroup_failed_launch_warns(tmp_path):
    fake, _ = _fake_systemd_run(tmp_path, exit_code=7)
    probe = wopb.probe_cgroup(3, 5.0, systemd_run=str(fake))
    assert probe["status"] == "warn"
    assert probe["launches_completed"] == 0
    assert any("exit 7" in error for error in probe["errors"])


def test_probe_cgroup_skips_without_cgroup_v2(monkeypatch):
    monkeypatch.setattr(wopb, "cgroup_v2_available", lambda: False)
    probe = wopb.probe_cgroup(3, 5.0, systemd_run="/usr/bin/true")
    assert probe["status"] == "skip"
    assert "cgroup v2" in probe["reason"]


# ---------------------------------------------------------------------------
# Optional QEMU boot check
# ---------------------------------------------------------------------------


def test_build_initrd_deterministic():
    first = wopb.build_initrd()
    second = wopb.build_initrd()
    assert first == second
    assert first.startswith(b"070701")
    assert b"init\0" in first
    assert wopb.QEMU_BOOT_MARKER.encode("ascii") in first
    assert b"TRAILER!!!" in first


def test_probe_qemu_skips_without_binary(tmp_path, monkeypatch):
    monkeypatch.setattr(wopb, "_which", lambda name: None)
    kernel = tmp_path / "wright-oss.elf"
    kernel.write_bytes(b"\x7fELF" + b"x" * 32)
    result = wopb.probe_qemu(kernel, timeout_s=1.0)
    assert result["status"] == "skip"
    assert "not installed" in result["reason"]


def test_probe_qemu_with_fake_binary(tmp_path):
    kernel = tmp_path / "wright-oss.elf"
    kernel.write_bytes(b"\x7fELF" + b"firmware" * 16)
    fake = tmp_path / "qemu-system-x86_64"
    fake.write_text(
        f"#!/bin/sh\necho booting\n"
        f"echo {wopb.QEMU_BOOT_MARKER}\nexit 0\n",
        encoding="utf-8",
    )
    fake.chmod(0o755)
    result = wopb.probe_qemu(kernel, timeout_s=5.0, qemu_binary=str(fake))
    assert result["status"] == "pass"
    assert result["marker_seen"] is True
    assert result["kernel_sha256"] == hashlib.sha256(
        kernel.read_bytes()
    ).hexdigest()
    workdir = Path("/tmp") / f"wright-oss-paradigm-qemu-{os.getpid()}"
    assert not (workdir / "initrd.cpio").exists()


def test_probe_qemu_timeout_is_bounded(tmp_path):
    kernel = tmp_path / "wright-oss.elf"
    kernel.write_bytes(b"\x7fELF" + b"x" * 8)
    fake = tmp_path / "qemu-slow"
    fake.write_text("#!/bin/sh\nexec sleep 5\n", encoding="utf-8")
    fake.chmod(0o755)
    started = time.monotonic()
    result = wopb.probe_qemu(kernel, timeout_s=0.2, qemu_binary=str(fake))
    elapsed = time.monotonic() - started
    assert result["status"] == "warn"
    assert result["timed_out"] is True
    assert elapsed < 4.0


# ---------------------------------------------------------------------------
# CLI smoke
# ---------------------------------------------------------------------------


def test_cli_airgap_json_smoke(tmp_path):
    tensa = tmp_path / "tensa.json"
    _write_tensa(tensa)
    db = tmp_path / "countersign.db"
    _make_countersign_db(db)
    completed = subprocess.run(
        [
            sys.executable,
            str(SCRIPT),
            "--airgap",
            "--json",
            "--tensa-status",
            str(tensa),
            "--countersign-db",
            str(db),
        ],
        capture_output=True,
        text=True,
        timeout=120,
    )
    assert completed.returncode == 0, completed.stderr
    report = json.loads(completed.stdout)
    assert report["tool"] == "wright_oss_paradigm_bench"
    assert report["mode"] == "airgap"
    assert len(report["attestation_sha256"]) == 64
    assert set(report["pillars"]) == {
        "sovereign_micro_ipc",
        "native_cognitive_loop",
        "active_immune_tool_mesh",
        "cgroup_lane_b",
    }


def test_cli_live_samples_json_smoke(tmp_path, monkeypatch, capsys):
    tensa = tmp_path / "tensa.json"
    _write_tensa(tensa)
    db = tmp_path / "countersign.db"
    _make_countersign_db(db)
    payloads = {
        "/api/health": {"status": "ok"},
        "/api/nlg/health": {
            "status": "ok",
            "priority": ["go", "rust"],
            "backends": [{"name": "kre", "healthy": True}],
        },
        "/health": {"status": "healthy"},
        "/api/bound/health": {"konektika-py": "healthy"},
    }
    monkeypatch.setattr(wopb, "http_probe", _fake_http_probe(payloads))
    rc = wopb.main(
        [
            "--live",
            "--samples",
            "3",
            "--json",
            "--tensa-status",
            str(tensa),
            "--countersign-db",
            str(db),
        ]
    )
    assert rc == 0
    report = json.loads(capsys.readouterr().out)
    assert report["mode"] == "live"
    assert report["samples"] == 3
    pillar = report["pillars"]["native_cognitive_loop"]
    assert pillar["kre_first"]["selected"] == "kre"
    for entry in pillar["endpoints"].values():
        assert entry["latency_ms"]["samples"] == 3
    assert report["pillars"]["active_immune_tool_mesh"]["bound"]["status"] == (
        "pass"
    )


def test_cli_rejects_conflicting_modes():
    with pytest.raises(SystemExit) as excinfo:
        wopb.main(["--airgap", "--live"])
    assert excinfo.value.code == 2


@pytest.mark.parametrize(
    "argv",
    [["--with-cgroup"], ["--with-qemu"], ["--socket", "/tmp/x.sock"]],
)
def test_cli_requires_live_for_probe_flags(argv):
    with pytest.raises(SystemExit) as excinfo:
        wopb.main(argv)
    assert excinfo.value.code == 2


@pytest.mark.parametrize("raw", ["0", "-1", "51", "abc"])
def test_cli_rejects_out_of_range_samples(raw):
    with pytest.raises(SystemExit) as excinfo:
        wopb.main(["--samples", raw])
    assert excinfo.value.code == 2
