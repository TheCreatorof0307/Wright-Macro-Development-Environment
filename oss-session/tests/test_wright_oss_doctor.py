"""Unit tests for the Wright OSS Sovereign Ecosystem Health Doctor.

Covers the air-gap guarantee (zero TCP sockets), the loopback guard, bounded
HTTP probing against a real mock loopback server, TENSA shared-memory parsing,
read-only SQLite countersign extraction, host metrics and deterministic report
hashing.
"""

from __future__ import annotations

import dataclasses
import http.server
import json
import socket
import sqlite3
import sys
import threading
import time
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

import wright_oss_doctor as doctor  # noqa: E402


# ---------------------------------------------------------------------------
# Fixtures and helpers
# ---------------------------------------------------------------------------


def seed_countersign(path: Path) -> None:
    """Create a countersign-shaped database with known counts."""
    connection = sqlite3.connect(path)
    try:
        connection.execute(
            """
            CREATE TABLE entries (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                kind TEXT, claimant TEXT, statement TEXT,
                claim_hash TEXT, verdict TEXT, reason TEXT,
                ts REAL, prev_hash TEXT, entry_hash TEXT
            )
            """
        )
        rows = (
            ("claim", "konektika", "", 1.0),
            ("claim", "tensa", "accepted", 2.0),
            ("attestation", "bound", "accepted", 3.0),
        )
        for kind, claimant, verdict, stamp in rows:
            connection.execute(
                "INSERT INTO entries (kind, claimant, statement, claim_hash, "
                "verdict, reason, ts, prev_hash, entry_hash) "
                "VALUES (?, ?, '', '', ?, '', ?, '', '')",
                (kind, claimant, verdict, stamp),
            )
        connection.commit()
    finally:
        connection.close()


def build_paths(root: Path) -> doctor.DoctorPaths:
    """Fully isolated DoctorPaths tree under a pytest tmp directory."""
    bin_dir = root / "bin"
    bin_dir.mkdir(parents=True, exist_ok=True)
    kerneld = bin_dir / "wright-kerneld"
    ui = bin_dir / "wright-ui"
    for binary in (kerneld, ui):
        binary.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
        binary.chmod(0o755)

    meminfo = root / "meminfo"
    meminfo.write_text(
        "MemTotal:       2048000 kB\nMemAvailable:    512000 kB\n",
        encoding="utf-8",
    )
    thermal = root / "thermal"
    zone = thermal / "thermal_zone0"
    zone.mkdir(parents=True)
    (zone / "temp").write_text("45000\n", encoding="utf-8")
    loadavg = root / "loadavg"
    loadavg.write_text("1.00 0.50 0.25 1/100 42\n", encoding="utf-8")

    tensa = root / "tensa-status.json"
    tensa.write_text(
        json.dumps(
            {
                "seq_no": 7,
                "overall_health": "Warning",
                "monitors": {
                    "immune": {
                        "status": "Degraded",
                        "payload": {
                            "findings": [
                                {"severity": 10, "type": "auth_attack"}
                            ]
                        },
                    },
                    "kernel": {"status": "Ok", "payload": {}},
                },
            }
        ),
        encoding="utf-8",
    )

    countersign = root / "countersign.db"
    seed_countersign(countersign)

    decoy_alerts = root / "decoy_alerts.jsonl"
    decoy_alerts.write_text(
        '{"timestamp": "2026-12-15T00:00:00Z", "alert": "ssh"}\n'
        '{"timestamp": "2026-12-15T00:01:00Z", "alert": "redis"}\n',
        encoding="utf-8",
    )

    venv = root / "wheatml-venv"
    venv.mkdir()
    (venv / "pyvenv.cfg").write_text("home = /usr/bin\n", encoding="utf-8")

    manta = root / "manta"
    (manta / "c" / "build").mkdir(parents=True)
    (manta / "c" / "build" / "libmanta_renderer.so").write_bytes(b"\x7fELF")

    session = root / "run" / "wright-oss-v5.sock"
    session.parent.mkdir(parents=True)
    bound = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    try:
        bound.bind(str(session))
    finally:
        bound.close()

    return doctor.DoctorPaths(
        kerneld_candidates=(kerneld,),
        ui_candidates=(ui,),
        session_socket=session,
        tensa_status=tensa,
        countersign_db=countersign,
        decoy_alert_files=(decoy_alerts,),
        decoy_fallback_dir=root / "decoy",
        wheatml_venvs=(venv,),
        manta_ray_root=manta,
        meminfo=meminfo,
        thermal_root=thermal,
        loadavg=loadavg,
    )


class _RouteHandler(http.server.BaseHTTPRequestHandler):
    routes: dict[str, tuple[int, bytes, float]] = {}

    def do_GET(self) -> None:  # noqa: N802 - stdlib naming
        code, body, delay = self.routes.get(
            self.path, (404, b"missing", 0.0)
        )
        if delay:
            time.sleep(delay)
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
def loopback_server():
    """Threaded HTTP server on a real ephemeral 127.0.0.1 port."""
    routes = {
        "/api/health": (200, b'{"status": "ok"}', 0.0),
        "/degraded": (200, b'{"status": "degraded"}', 0.0),
        "/boom": (500, b"internal error", 0.0),
        "/slow": (200, b'{"status": "ok"}', 0.4),
        "/missing": (404, b"missing", 0.0),
    }
    handler = type("RouteHandler", (_RouteHandler,), {"routes": routes})
    server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), handler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        yield server.server_address[1]
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=2.0)


def sample_report() -> doctor.DoctorReport:
    """Fixed report content for hash and rendering tests."""
    host = doctor.HostSnapshot(
        mem_total_mib=1000.0,
        mem_avail_mib=500.0,
        peak_temp_c=40.0,
        load_1m=0.5,
    )
    checks = (
        doctor.ProbeResult(
            "wright-kerneld",
            "binary",
            doctor.STATUS_OK,
            0.1,
            "executable: /x",
            "/x",
        ),
        doctor.ProbeResult(
            "bound-gateway",
            "service",
            doctor.STATUS_WARN,
            12.5,
            "HTTP 503",
            "127.0.0.1:8792/api/bound/health",
        ),
    )
    return doctor.DoctorReport(
        mode=doctor.AIRGAP_MODE,
        posture="airgap",
        host=host,
        checks=checks,
        summary=doctor.summarize_checks(checks),
        report_sha256="",
    )


# ---------------------------------------------------------------------------
# Air-gap guarantee
# ---------------------------------------------------------------------------


def test_airgap_mode_opens_zero_tcp_sockets(tmp_path, monkeypatch):
    paths = build_paths(tmp_path)

    def forbidden(*args, **kwargs):
        raise AssertionError("air-gap mode must not open TCP connections")

    monkeypatch.setattr(socket, "create_connection", forbidden)
    monkeypatch.setattr(doctor, "probe_http_endpoint", forbidden)

    report = doctor.run_doctor(probe_loopback=False, paths=paths)

    assert report.mode == doctor.AIRGAP_MODE
    assert all(check.category != "service" for check in report.checks)
    assert report.summary["fail"] == 0


# ---------------------------------------------------------------------------
# Loopback guard
# ---------------------------------------------------------------------------


def test_validate_loopback_target_accepts_loopback():
    assert doctor.validate_loopback_target("127.0.0.1", 8767) == (
        "127.0.0.1",
        8767,
    )
    assert doctor.validate_loopback_target("::1", 8792) == ("::1", 8792)
    assert doctor.validate_loopback_target("localhost", 9000) == (
        "127.0.0.1",
        9000,
    )


def test_validate_loopback_target_blocks_nim_port():
    with pytest.raises(ValueError, match="8030"):
        doctor.validate_loopback_target("127.0.0.1", 8030)


@pytest.mark.parametrize("port", [2222, 3307, 5433, 6380])
def test_validate_loopback_target_blocks_honeypot_ports(port):
    with pytest.raises(ValueError, match=str(port)):
        doctor.validate_loopback_target("127.0.0.1", port)


@pytest.mark.parametrize(
    "host", ["10.0.0.5", "192.168.1.5", "example.com", "0.0.0.0"]
)
def test_validate_loopback_target_blocks_non_loopback_hosts(host):
    with pytest.raises(ValueError, match="non-loopback"):
        doctor.validate_loopback_target(host, 8767)


def test_probe_refuses_forbidden_port_before_connecting(monkeypatch):
    def forbidden(*args, **kwargs):
        raise AssertionError("must not connect to a forbidden port")

    monkeypatch.setattr(socket, "create_connection", forbidden)

    with pytest.raises(ValueError, match="8030"):
        doctor.probe_http_endpoint(
            component="nim", host="127.0.0.1", port=8030, path="/health"
        )
    with pytest.raises(ValueError, match="2222"):
        doctor.probe_http_endpoint(
            component="decoy", host="127.0.0.1", port=2222, path="/health"
        )


# ---------------------------------------------------------------------------
# Bounded loopback HTTP probing
# ---------------------------------------------------------------------------


def test_probe_http_endpoint_parses_ok_status(loopback_server):
    result = doctor.probe_http_endpoint(
        component="mock",
        host="127.0.0.1",
        port=loopback_server,
        path="/api/health",
    )
    assert result.status == doctor.STATUS_OK
    assert result.category == "service"
    assert result.endpoint == (
        f"127.0.0.1:{loopback_server}/api/health"
    )
    assert "HTTP 200" in result.detail
    assert "status=ok" in result.detail


def test_probe_http_endpoint_maps_degraded_and_errors(loopback_server):
    degraded = doctor.probe_http_endpoint(
        component="mock",
        host="127.0.0.1",
        port=loopback_server,
        path="/degraded",
    )
    assert degraded.status == doctor.STATUS_WARN

    boom = doctor.probe_http_endpoint(
        component="mock",
        host="127.0.0.1",
        port=loopback_server,
        path="/boom",
    )
    assert boom.status == doctor.STATUS_FAIL
    assert "HTTP 500" in boom.detail

    missing = doctor.probe_http_endpoint(
        component="mock",
        host="127.0.0.1",
        port=loopback_server,
        path="/missing",
    )
    assert missing.status == doctor.STATUS_WARN


def test_probe_http_endpoint_timeout_resilience(loopback_server):
    started = time.perf_counter()
    result = doctor.probe_http_endpoint(
        component="mock",
        host="127.0.0.1",
        port=loopback_server,
        path="/slow",
        timeout_s=0.05,
    )
    elapsed = time.perf_counter() - started
    assert result.status == doctor.STATUS_FAIL
    assert "timeout" in result.detail
    assert elapsed < 0.35


def test_probe_http_endpoint_connection_refused():
    # Reserve and immediately release an ephemeral port so nothing listens.
    probe = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    try:
        probe.bind(("127.0.0.1", 0))
        port = probe.getsockname()[1]
    finally:
        probe.close()
    result = doctor.probe_http_endpoint(
        component="mock", host="127.0.0.1", port=port, path="/health"
    )
    assert result.status == doctor.STATUS_FAIL
    assert "refused" in result.detail or "unreachable" in result.detail


def test_collect_loopback_probes_covers_sovereign_stack():
    calls: list[dict[str, object]] = []

    def fake(**kwargs) -> doctor.ProbeResult:
        calls.append(kwargs)
        return doctor.ProbeResult(
            component=str(kwargs["component"]),
            category="service",
            status=doctor.STATUS_OK,
            latency_ms=0.0,
            detail="HTTP 200 status=ok",
            endpoint=f"{kwargs['host']}:{kwargs['port']}{kwargs['path']}",
        )

    results = doctor.collect_loopback_probes(prober=fake)

    assert len(results) == len(doctor.SOVEREIGN_PROBES)
    assert all(call["host"] == "127.0.0.1" for call in calls)
    ports = {call["port"] for call in calls}
    assert ports == {8767, 8766, 9111, 8792, 9000, 8794, 8089}
    assert 8030 not in ports
    assert ports.isdisjoint({2222, 3307, 5433, 6380})


def test_run_doctor_loopback_mode_uses_injected_prober(tmp_path):
    paths = build_paths(tmp_path)

    def fake(**kwargs) -> doctor.ProbeResult:
        return doctor.ProbeResult(
            component=str(kwargs["component"]),
            category="service",
            status=doctor.STATUS_OK,
            latency_ms=1.0,
            detail="HTTP 200",
            endpoint=f"{kwargs['host']}:{kwargs['port']}{kwargs['path']}",
        )

    report = doctor.run_doctor(
        probe_loopback=True, paths=paths, prober=fake
    )
    assert report.mode == doctor.LOOPBACK_MODE
    service_checks = [
        check for check in report.checks if check.category == "service"
    ]
    assert len(service_checks) == len(doctor.SOVEREIGN_PROBES)


# ---------------------------------------------------------------------------
# TENSA SHM parsing
# ---------------------------------------------------------------------------


def test_tensa_status_extraction(tmp_path):
    path = tmp_path / "tensa-status.json"
    path.write_text(
        json.dumps(
            {
                "overall_health": "Warning",
                "monitors": {
                    "immune": {
                        "status": "Degraded",
                        "payload": {
                            "findings": [
                                {"severity": 10, "type": "auth_attack"},
                                {"severity": 4, "type": "port_scan"},
                            ]
                        },
                    },
                    "kernel": {"status": "Ok", "payload": {}},
                },
            }
        ),
        encoding="utf-8",
    )
    result = doctor.check_tensa_status(path)
    assert result.status == doctor.STATUS_WARN
    assert "health=Warning" in result.detail
    assert "monitors=2" in result.detail
    assert "degraded=1" in result.detail
    assert "peak_severity=10" in result.detail
    assert "auth_attack" in result.detail
    assert "port_scan" in result.detail


def test_tensa_status_invalid_json_fails(tmp_path):
    path = tmp_path / "tensa-status.json"
    path.write_text("{not json", encoding="utf-8")
    result = doctor.check_tensa_status(path)
    assert result.status == doctor.STATUS_FAIL
    assert "unreadable" in result.detail


def test_tensa_status_missing_warns(tmp_path):
    result = doctor.check_tensa_status(tmp_path / "absent.json")
    assert result.status == doctor.STATUS_WARN


# ---------------------------------------------------------------------------
# Countersign SQLite (read-only)
# ---------------------------------------------------------------------------


def test_countersign_counts_entries_claims_verdicts(tmp_path):
    database = tmp_path / "countersign.db"
    seed_countersign(database)
    result = doctor.check_countersign(database)
    assert result.status == doctor.STATUS_OK
    assert "entries=3" in result.detail
    assert "claims=2" in result.detail
    assert "verdicts=2" in result.detail


def test_countersign_opens_read_only_uri(tmp_path, monkeypatch):
    database = tmp_path / "countersign.db"
    seed_countersign(database)
    captured: dict[str, object] = {}
    real_connect = sqlite3.connect

    def spy(database_arg, *args, **kwargs):
        captured["database"] = database_arg
        captured["uri"] = kwargs.get("uri", False)
        return real_connect(database_arg, *args, **kwargs)

    monkeypatch.setattr(doctor.sqlite3, "connect", spy)
    result = doctor.check_countersign(database)
    assert result.status == doctor.STATUS_OK
    assert "mode=ro" in str(captured["database"])
    assert captured["uri"] is True


def test_countersign_missing_warns(tmp_path):
    result = doctor.check_countersign(tmp_path / "absent.db")
    assert result.status == doctor.STATUS_WARN


# ---------------------------------------------------------------------------
# Host snapshot and thresholds
# ---------------------------------------------------------------------------


def test_host_snapshot_extracts_meminfo_thermal_load(tmp_path):
    paths = build_paths(tmp_path)
    snapshot = doctor.read_host_snapshot(paths)
    assert snapshot.mem_total_mib == pytest.approx(2000.0)
    assert snapshot.mem_avail_mib == pytest.approx(500.0)
    assert snapshot.peak_temp_c == pytest.approx(45.0)
    assert snapshot.load_1m == pytest.approx(1.0)


@pytest.mark.parametrize(
    ("temp", "expected"),
    [
        (40.0, doctor.STATUS_OK),
        (89.0, doctor.STATUS_WARN),
        (96.0, doctor.STATUS_FAIL),
    ],
)
def test_host_thermal_thresholds(temp, expected):
    snapshot = doctor.HostSnapshot(
        mem_total_mib=2000.0,
        mem_avail_mib=1000.0,
        peak_temp_c=temp,
        load_1m=0.5,
    )
    assert doctor.check_host(snapshot, cpu_count=8).status == expected


def test_host_memory_exhaustion_fails():
    snapshot = doctor.HostSnapshot(
        mem_total_mib=2000.0,
        mem_avail_mib=50.0,
        peak_temp_c=40.0,
        load_1m=0.5,
    )
    assert doctor.check_host(snapshot, cpu_count=8).status == doctor.STATUS_FAIL


# ---------------------------------------------------------------------------
# Local file checks
# ---------------------------------------------------------------------------


def test_binary_missing_fails(tmp_path):
    result = doctor.check_binary("wright-kerneld", (tmp_path / "nope",))
    assert result.status == doctor.STATUS_FAIL


def test_unix_socket_check(tmp_path):
    paths = build_paths(tmp_path)
    live = doctor.check_unix_socket(paths.session_socket)
    assert live.status == doctor.STATUS_OK
    absent = doctor.check_unix_socket(tmp_path / "absent.sock")
    assert absent.status == doctor.STATUS_WARN


def test_manta_ray_library_discovery(tmp_path):
    paths = build_paths(tmp_path)
    result = doctor.check_manta_ray_libraries(paths.manta_ray_root)
    assert result.status == doctor.STATUS_OK
    assert "libmanta_renderer.so" in result.detail
    absent = doctor.check_manta_ray_libraries(tmp_path / "missing")
    assert absent.status == doctor.STATUS_FAIL


# ---------------------------------------------------------------------------
# Deterministic hashing and JSON rendering
# ---------------------------------------------------------------------------


def test_report_sha256_is_deterministic():
    first = sample_report()
    sha_a = doctor.compute_report_sha256(first)
    sha_b = doctor.compute_report_sha256(first)
    assert sha_a == sha_b
    assert len(sha_a) == 64
    int(sha_a, 16)

    changed_check = dataclasses.replace(first.checks[0], detail="different")
    changed = dataclasses.replace(
        first, checks=(changed_check, first.checks[1])
    )
    assert doctor.compute_report_sha256(changed) != sha_a


def test_render_json_is_valid_and_deterministic():
    report = sample_report()
    report = dataclasses.replace(
        report, report_sha256=doctor.compute_report_sha256(report)
    )
    first = doctor.render_json(report)
    second = doctor.render_json(report)
    assert first == second
    payload = json.loads(first)
    assert payload["mode"] == doctor.AIRGAP_MODE
    assert payload["report_sha256"] == report.report_sha256
    assert isinstance(payload["checks"], list)
    assert payload["summary"]["total"] == 2
    assert payload["summary"]["warn"] == 1
    assert payload["summary"]["critical"] == 0


def test_text_report_contains_institutional_table():
    report = sample_report()
    report = dataclasses.replace(
        report, report_sha256=doctor.compute_report_sha256(report)
    )
    text = doctor.format_text_report(report)
    assert "Wright OSS Sovereign Ecosystem Health Doctor" in text
    assert "STATUS" in text
    assert "COMPONENT" in text
    assert "wright-kerneld" in text
    assert "report_sha256:" in text
    # Zero emojis: every character is plain ASCII or standard box text.
    assert all(ord(character) < 0x2500 for character in text)


# ---------------------------------------------------------------------------
# CLI exit semantics
# ---------------------------------------------------------------------------


def _sealed(report: doctor.DoctorReport) -> doctor.DoctorReport:
    return dataclasses.replace(
        report, report_sha256=doctor.compute_report_sha256(report)
    )


def test_main_strict_exits_one_on_critical_failure(monkeypatch, capsys):
    failing = doctor.ProbeResult(
        "bound-gateway",
        "service",
        doctor.STATUS_FAIL,
        500.0,
        "timeout after 500 ms",
        "127.0.0.1:8792/api/bound/health",
    )
    report = _sealed(
        dataclasses.replace(
            sample_report(),
            checks=(failing,),
            summary=doctor.summarize_checks([failing]),
        )
    )
    monkeypatch.setattr(doctor, "run_doctor", lambda **kwargs: report)
    assert doctor.main(["--strict"]) == 1
    assert capsys.readouterr().out


def test_main_strict_passes_on_warnings(monkeypatch):
    report = _sealed(sample_report())
    monkeypatch.setattr(doctor, "run_doctor", lambda **kwargs: report)
    assert doctor.main(["--strict"]) == 0
    assert doctor.main([]) == 0


def test_main_json_flag_emits_json(monkeypatch, capsys):
    report = _sealed(sample_report())
    monkeypatch.setattr(doctor, "run_doctor", lambda **kwargs: report)
    assert doctor.main(["--json"]) == 0
    payload = json.loads(capsys.readouterr().out)
    assert payload["report_sha256"] == report.report_sha256
