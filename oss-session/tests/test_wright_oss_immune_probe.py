#!/usr/bin/env python3
"""Tests for the Wright OSS v5.0 Unified Immune Probe.

Covers the air-gap zero-socket guarantee, honeypot/NIM target rejection,
real-schema TENSA SHM parsing, bit-identical read-only Countersign access,
decoy severity counting, the mocked loopback NII probe, redirect refusal,
posture escalation, receipt determinism and a live air-gap smoke run.
"""

from __future__ import annotations

import hashlib
import json
import socket
import sqlite3
import sys
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

import wright_oss_immune_probe as probe  # noqa: E402

HONEYPOT_PORT = 2222
NIM_PORT = 8030
LIVE_TENSA = Path("/dev/shm/tensa-status.json")

DEFAULT_FINDINGS = [
    {"adaptive": True, "failed_logins": 156, "severity": 10, "type": "auth_attack"}
]


# ---------------------------------------------------------------------------
# Fixture builders
# ---------------------------------------------------------------------------


def tensa_payload(
    overall="Warning",
    immune_status="Degraded",
    findings=None,
    process_status="Ok",
    wal_seq_high=424242,
):
    return {
        "seq_no": 12329,
        "collated_at_ns": 1797394789014171739,
        "daemon_uptime_secs": 1232.99,
        "monitors": {
            "resource_guard": {
                "monitor_id": "resource_guard",
                "status": "Ok",
                "last_observation": "scan clean",
                "error_count": 0,
                "payload": {"blocked_list": ["agent"], "killed": []},
            },
            "immune": {
                "monitor_id": "immune",
                "observe_seq": 0,
                "observed_at_ns": 1797394756111989039,
                "status": immune_status,
                "last_observation": "1 threat detected",
                "latency_us": 11599471,
                "error_count": 0,
                "payload": {
                    "adaptive": {
                        "antibodies": 1,
                        "cytokine": 1.0,
                        "energy": 0.59,
                        "heart_rate": 5.0,
                        "inflammation": "CRITICAL",
                        "memory_cells": 1,
                        "patrol_mode": "HYPERVIGILANT",
                        "sensitized": 2,
                        "stage": "Infant",
                        "suppressed": 0,
                        "wbc": 500.0,
                    },
                    "auth_failures": 156,
                    "connections": False,
                    "findings": (
                        DEFAULT_FINDINGS if findings is None else findings
                    ),
                    "threats_found": 1,
                },
            },
            "process": {
                "monitor_id": "process",
                "status": process_status,
                "last_observation": "433 procs",
                "error_count": 0,
                "payload": {"running": 17, "total": 433, "zombie": 1},
            },
        },
        "overall_health": overall,
        "wal_seq_high": wal_seq_high,
        "wal_chain_tail_hex": "ab" * 32,
        "daemon_rss_mb": 18.5,
        "daemon_cpu_pct": 3.2,
    }


def write_tensa(path: Path, **overrides) -> Path:
    path.write_text(json.dumps(tensa_payload(**overrides)), encoding="utf-8")
    return path


def make_countersign_db(path: Path) -> Path:
    connection = sqlite3.connect(path)
    try:
        connection.execute(
            "CREATE TABLE entries ("
            "id INTEGER PRIMARY KEY AUTOINCREMENT, kind TEXT, claimant TEXT, "
            "statement TEXT, claim_hash TEXT, verdict TEXT, reason TEXT, "
            "ts REAL, prev_hash TEXT, entry_hash TEXT)"
        )
        rows = [
            ("claim", "tensa", "", 1.0, "0" * 64, "a" * 64),
            ("verdict", "konektika", "countersign", 2.0, "a" * 64, "b" * 64),
            ("claim", "tensa", "", 3.0, "b" * 64, "c" * 64),
            ("verdict", "konektika", "reject", 4.0, "c" * 64, "d" * 64),
            ("verdict", "konektika", "countersign", 5.0, "d" * 64, "e" * 64),
            ("claim", "tensa", "", 6.0, "e" * 64, "f" * 64),
        ]
        connection.executemany(
            "INSERT INTO entries "
            "(kind, claimant, verdict, ts, prev_hash, entry_hash) "
            "VALUES (?, ?, ?, ?, ?, ?)",
            rows,
        )
        connection.commit()
    finally:
        connection.close()
    return path


def write_decoy_alerts(path: Path) -> Path:
    lines = [
        json.dumps(
            {
                "severity": "HIGH",
                "service": "ssh",
                "event_type": "login_attempt",
                "timestamp": "2026-12-16T00:00:02",
            }
        ),
        json.dumps(
            {
                "severity": "critical",
                "service": "postgres",
                "event_type": "probe",
                "timestamp": "2026-12-16T00:00:03",
            }
        ),
        json.dumps(
            {
                "severity": "CRITICAL",
                "service": "ssh",
                "event_type": "exploit",
                "timestamp": "2026-12-16T00:00:04",
            }
        ),
        json.dumps(
            {
                "severity": "MEDIUM",
                "service": "redis",
                "event_type": "scan",
                "timestamp": "2026-12-16T00:00:01",
            }
        ),
        json.dumps({"service": "mariadb", "event_type": "banner"}),
        "{not valid json",
        "",
    ]
    path.write_text("\n".join(lines) + "\n", encoding="utf-8")
    return path


def sha256_file(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def fixture_config(tmp_path: Path, **overrides) -> probe.ProbeConfig:
    tensa = write_tensa(tmp_path / "tensa-status.json")
    db = make_countersign_db(tmp_path / "countersign.db")
    decoy = write_decoy_alerts(tmp_path / "decoy_alerts.jsonl")
    values = {
        "tensa_status": tensa,
        "countersign_db": db,
        "decoy_alerts": decoy,
        "probe_nii": False,
    }
    values.update(overrides)
    return probe.ProbeConfig(**values)


def cli_args(config: probe.ProbeConfig, *extra: str) -> list[str]:
    return [
        "--tensa-status",
        str(config.tensa_status),
        "--countersign-db",
        str(config.countersign_db),
        "--decoy-alerts",
        str(config.decoy_alerts),
        *extra,
    ]


# ---------------------------------------------------------------------------
# Air-gap and target validation
# ---------------------------------------------------------------------------


def test_airgap_default_opens_zero_sockets(tmp_path, monkeypatch, capsys):
    config = fixture_config(tmp_path)

    def _boom(*args, **kwargs):
        raise AssertionError("socket created in air-gap mode")

    monkeypatch.setattr(socket, "socket", _boom)
    monkeypatch.setattr(socket, "create_connection", _boom)

    rc = probe.main(cli_args(config, "--json"))
    payload = json.loads(capsys.readouterr().out)
    assert rc == 0
    assert payload["airgap"] is True
    assert payload["nii"] is None


def test_airgap_and_probe_nii_conflict():
    with pytest.raises(SystemExit) as excinfo:
        probe.main(["--airgap", "--probe-nii"])
    assert excinfo.value.code == 2


@pytest.mark.parametrize("port", [2222, 3307, 5433, 6380, NIM_PORT])
def test_forbidden_ports_rejected(port):
    with pytest.raises(probe.UnsafeTargetError):
        probe.validate_probe_target("127.0.0.1", port)


@pytest.mark.parametrize(
    "host", ["8.8.8.8", "example.com", "192.168.1.50", "0.0.0.0", ""]
)
def test_non_loopback_hosts_rejected(host):
    with pytest.raises(probe.UnsafeTargetError):
        probe.validate_probe_target(host, 9000)


def test_cli_probe_nii_rejects_honeypot_port(tmp_path, capsys):
    config = fixture_config(tmp_path)
    rc = probe.main(cli_args(config, "--probe-nii", "--nii-port", str(HONEYPOT_PORT)))
    captured = capsys.readouterr()
    assert rc == 1
    assert "refusing honeypot port" in captured.err


# ---------------------------------------------------------------------------
# TENSA SHM parsing
# ---------------------------------------------------------------------------


def test_real_schema_tensa_fixture_parsing(tmp_path):
    path = write_tensa(tmp_path / "tensa-status.json")
    snapshot = probe.load_tensa_status(path)
    assert snapshot.available is True
    assert snapshot.error is None
    assert snapshot.overall_health == "Warning"
    assert snapshot.wal_seq_high == 424242
    assert snapshot.seq_no == 12329
    assert snapshot.monitor_count == 3
    assert dict(snapshot.monitor_statuses) == {"Degraded": 1, "Ok": 2}
    assert snapshot.immune_status == "Degraded"
    assert snapshot.immune_threats == 1
    assert snapshot.immune_stage == "Infant"
    assert snapshot.immune_patrol_mode == "HYPERVIGILANT"
    assert snapshot.immune_inflammation == "CRITICAL"
    assert len(snapshot.immune_findings) == 1
    finding = snapshot.immune_findings[0]
    assert finding.kind == "auth_attack"
    assert finding.severity == 10
    assert finding.adaptive is True
    assert finding.failed_logins == 156
    assert snapshot.max_finding_severity == 10
    assert snapshot.warnings == ()


def test_tensa_malformed_findings_are_skipped(tmp_path):
    findings = [
        {"severity": 4, "type": "minor"},
        "not-an-object",
        {"severity": "7", "type": "coerced", "adaptive": "yes"},
    ]
    path = write_tensa(tmp_path / "tensa-status.json", findings=findings)
    snapshot = probe.load_tensa_status(path)
    assert len(snapshot.immune_findings) == 2
    assert snapshot.immune_findings[1].severity == 7
    assert snapshot.immune_findings[1].adaptive is True
    assert "immune finding 1 is not an object" in snapshot.warnings


def test_missing_tensa_is_guarded(tmp_path):
    report = probe.build_report(
        probe.ProbeConfig(
            tensa_status=tmp_path / "absent.json",
            countersign_db=tmp_path / "absent.db",
            decoy_alerts=tmp_path / "absent.jsonl",
        )
    )
    assert report.tensa.available is False
    assert report.tensa.error.startswith("unreadable")
    assert report.posture == probe.POSTURE_GUARDED


def test_malformed_tensa_marks_unavailable(tmp_path):
    path = tmp_path / "tensa-status.json"
    path.write_text("{not valid json", encoding="utf-8")
    snapshot = probe.load_tensa_status(path)
    assert snapshot.available is False
    assert "invalid JSON" in snapshot.error
    assert snapshot.overall_health == "UNKNOWN"


def test_secret_path_refused(tmp_path):
    with pytest.raises(probe.ProbeError):
        probe.load_tensa_status(tmp_path / ".env")
    with pytest.raises(probe.ProbeError):
        probe.open_countersign_readonly(tmp_path / "id_rsa")


# ---------------------------------------------------------------------------
# Countersign read-only access
# ---------------------------------------------------------------------------


def test_countersign_readonly_bit_identical(tmp_path):
    db = make_countersign_db(tmp_path / "countersign.db")
    before = sha256_file(db)
    snapshot = probe.inspect_countersign(db)
    after = sha256_file(db)
    assert snapshot.available is True
    assert before == after


def test_query_only_blocks_writes(tmp_path):
    db = make_countersign_db(tmp_path / "countersign.db")
    connection = probe.open_countersign_readonly(db)
    try:
        with pytest.raises(sqlite3.OperationalError):
            connection.execute(
                "INSERT INTO entries (kind, entry_hash) VALUES ('claim', 'x')"
            )
    finally:
        connection.close()


def test_countersign_counts_claims_verdicts_rejects(tmp_path):
    db = make_countersign_db(tmp_path / "countersign.db")
    snapshot = probe.inspect_countersign(db)
    assert snapshot.total_entries == 6
    assert snapshot.claims == 3
    assert snapshot.verdicts == 3
    assert snapshot.countersigned == 2
    assert snapshot.rejected == 1
    assert snapshot.tail_id == 6
    assert snapshot.tail_hash == "f" * 64
    assert snapshot.reject_ratio == pytest.approx(1 / 3)


def test_countersign_missing_is_unavailable(tmp_path):
    snapshot = probe.inspect_countersign(tmp_path / "absent.db")
    assert snapshot.available is False
    assert snapshot.error == "missing"
    assert snapshot.total_entries == 0


# ---------------------------------------------------------------------------
# Decoy alert spool
# ---------------------------------------------------------------------------


def test_decoy_severity_counting(tmp_path):
    path = write_decoy_alerts(tmp_path / "decoy_alerts.jsonl")
    snapshot = probe.inspect_decoy_alerts(path)
    assert snapshot.available is True
    assert snapshot.total_alerts == 5
    assert dict(snapshot.severity_counts) == {
        "CRITICAL": 2,
        "HIGH": 1,
        "MEDIUM": 1,
        "UNKNOWN": 1,
    }
    assert dict(snapshot.service_counts)["ssh"] == 2
    assert snapshot.malformed_lines == (6,)
    assert snapshot.latest_timestamp == "2026-12-16T00:00:04"
    assert snapshot.truncated is False


def test_decoy_missing_is_not_fatal(tmp_path):
    snapshot = probe.inspect_decoy_alerts(tmp_path / "absent.jsonl")
    assert snapshot.available is False
    assert snapshot.error == "missing"
    report = probe.build_report(
        probe.ProbeConfig(
            tensa_status=tmp_path / "absent.json",
            countersign_db=tmp_path / "absent.db",
            decoy_alerts=tmp_path / "absent.jsonl",
        )
    )
    assert report.decoy.available is False


# ---------------------------------------------------------------------------
# NII loopback probe (mocked)
# ---------------------------------------------------------------------------


class _NiiHandler(BaseHTTPRequestHandler):
    health = {
        "degraded": 0,
        "down": 0,
        "healthy": 3,
        "status": "ok",
        "subsystems": {"bus": "up"},
        "uptime": "1m",
    }
    alerts = {"active_high_critical": 2, "source": "redis", "window": "48h"}

    def do_GET(self):
        if self.path == "/api/v1/health":
            body = self.health
        elif self.path == "/api/v1/alerts":
            body = self.alerts
        else:
            self.send_error(404)
            return
        payload = json.dumps(body).encode()
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(payload)))
        self.end_headers()
        self.wfile.write(payload)

    def log_message(self, *args):
        """Silence stdlib request logging so test output stays clean."""


def _serve(handler_cls):
    server = ThreadingHTTPServer(("127.0.0.1", 0), handler_cls)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    return server


def test_mock_nii_loopback_probe():
    server = _serve(_NiiHandler)
    try:
        port = server.server_address[1]
        snapshot = probe.probe_nii("127.0.0.1", port, timeout=2)
    finally:
        server.shutdown()
        server.server_close()
    assert snapshot.reachable is True
    assert snapshot.error is None
    assert snapshot.health["status"] == "ok"
    assert snapshot.alerts["active_high_critical"] == 2
    assert snapshot.target == f"127.0.0.1:{port}"


def test_nii_redirect_refused():
    class _RedirectingHandler(_NiiHandler):
        def do_GET(self):
            if self.path == "/api/v1/health":
                self.send_response(302)
                self.send_header(
                    "Location", f"http://127.0.0.1:{HONEYPOT_PORT}/"
                )
                self.end_headers()
                return
            super().do_GET()

    server = _serve(_RedirectingHandler)
    try:
        port = server.server_address[1]
        snapshot = probe.probe_nii("127.0.0.1", port, timeout=2)
    finally:
        server.shutdown()
        server.server_close()
    assert snapshot.health is None
    assert snapshot.alerts is not None
    assert "refused" in snapshot.error


def test_nii_not_probed_in_airgap(tmp_path, monkeypatch):
    config = fixture_config(tmp_path)

    def _boom(*args, **kwargs):
        raise AssertionError("NII opener built in air-gap mode")

    monkeypatch.setattr(probe.urllib.request, "build_opener", _boom)
    report = probe.build_report(config)
    assert report.airgap is True
    assert report.nii is None


# ---------------------------------------------------------------------------
# Posture and deterministic receipt
# ---------------------------------------------------------------------------


def test_posture_critical_on_failed_monitor(tmp_path):
    config = fixture_config(tmp_path)
    write_tensa(config.tensa_status, overall="Critical", process_status="Failed")
    report = probe.build_report(config)
    assert report.posture == probe.POSTURE_CRITICAL
    assert any("failed" in reason for reason in report.reasons)


def test_posture_escalates_to_critical_on_nii_alerts(tmp_path):
    config = fixture_config(tmp_path)
    tensa = probe.load_tensa_status(config.tensa_status)
    countersign = probe.inspect_countersign(config.countersign_db)
    decoy = probe.inspect_decoy_alerts(config.decoy_alerts)
    nii = probe.NiiSnapshot(
        target="127.0.0.1:9000",
        reachable=True,
        error=None,
        health={"status": "ok"},
        alerts={"active_high_critical": 1500},
    )
    posture, reasons = probe.compute_posture(tensa, countersign, decoy, nii)
    assert posture == probe.POSTURE_CRITICAL
    assert any("1500" in reason for reason in reasons)


def test_immune_receipt_deterministic(tmp_path):
    config = fixture_config(tmp_path)
    first = probe.build_report(config)
    second = probe.build_report(config)
    assert first.immune_sha256 == second.immune_sha256
    assert len(first.immune_sha256) == 64

    with open(config.decoy_alerts, "a", encoding="utf-8") as handle:
        handle.write(json.dumps({"severity": "CRITICAL", "service": "ssh"}) + "\n")
    third = probe.build_report(config)
    assert third.immune_sha256 != first.immune_sha256


# ---------------------------------------------------------------------------
# CLI rendering
# ---------------------------------------------------------------------------


def test_json_output_schema(tmp_path, capsys):
    config = fixture_config(tmp_path)
    rc = probe.main(cli_args(config, "--json"))
    payload = json.loads(capsys.readouterr().out)
    assert rc == 0
    assert set(payload) == {
        "schema_version",
        "generator",
        "airgap",
        "posture",
        "reasons",
        "tensa",
        "countersign",
        "decoy",
        "nii",
        "immune_sha256",
    }
    assert payload["schema_version"] == probe.SCHEMA_VERSION
    assert payload["tensa"]["overall_health"] == "Warning"
    assert payload["countersign"]["rejected"] == 1


def test_table_output(tmp_path, capsys):
    config = fixture_config(tmp_path)
    rc = probe.main(cli_args(config))
    out = capsys.readouterr().out
    assert rc == 0
    assert "Wright OSS Immune Probe [airgap]" in out
    assert "POSTURE" in out
    assert "immune_sha256" in out
    assert "air-gapped (pass --probe-nii to opt in)" in out


# ---------------------------------------------------------------------------
# Live smoke
# ---------------------------------------------------------------------------


@pytest.mark.skipif(
    not LIVE_TENSA.exists(), reason="live TENSA SHM snapshot unavailable"
)
def test_live_airgap_smoke(capsys):
    rc = probe.main(["--json"])
    captured = capsys.readouterr()
    assert rc == 0, captured.err
    payload = json.loads(captured.out)
    assert payload["airgap"] is True
    assert payload["nii"] is None
    assert payload["tensa"]["available"] is True
    assert payload["posture"] in {
        probe.POSTURE_NOMINAL,
        probe.POSTURE_GUARDED,
        probe.POSTURE_ELEVATED,
        probe.POSTURE_CRITICAL,
    }
    assert len(payload["immune_sha256"]) == 64
