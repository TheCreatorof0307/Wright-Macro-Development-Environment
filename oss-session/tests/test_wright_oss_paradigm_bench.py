#!/usr/bin/env python3
"""Tests for the Wright OSS v5.0 paradigm attestation and benchmark harness."""

import hashlib
import http.server
import json
import sqlite3
import subprocess
import sys
import threading
from dataclasses import replace
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

import wright_oss_paradigm_bench as wpb  # noqa: E402

FORBIDDEN_PORTS = [8030, 2222, 3307, 5433, 6380]


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------


class _RouteHandler(http.server.BaseHTTPRequestHandler):
    routes: dict = {}

    def do_GET(self) -> None:  # noqa: N802 - stdlib naming
        code, body = self.routes.get(self.path, (404, b"missing"))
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
    kre_payload = {
        "status": "ok",
        "backends": [
            {"name": "kre", "healthy": True},
            {"name": "python", "healthy": True},
        ],
        "priority": ["python"],
    }
    routes = {
        "/api/health": (200, b'{"status": "ok", "connections": 1}'),
        "/api/nlg/health": (200, json.dumps(kre_payload).encode()),
        "/health": (200, b'{"status": "healthy", "governance_available": true}'),
        "/api/bound/health": (
            200,
            b'{"konektika-py": "healthy", "manta-control": "down"}',
        ),
        "/missing": (404, b"missing"),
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


def _targets(port: int) -> tuple:
    return (
        ("konektika-health", "127.0.0.1", port, "/api/health"),
        ("konektika-nlg-health", "127.0.0.1", port, "/api/nlg/health"),
        ("governance-proxy", "127.0.0.1", port, "/health"),
        ("kre-health", "127.0.0.1", port, "/health"),
    )


def _write_tensa_status(path: Path, payload=None, raw: bytes | None = None) -> Path:
    if raw is None:
        payload = payload or {
            "overall_health": "Ok",
            "seq_no": 7,
            "monitors": {"resource_guard": {}, "net_guard": {}},
            "wal_chain_tail_hex": "ff00ff",
        }
        raw = json.dumps(payload).encode()
    path.write_bytes(raw)
    return path


def _make_countersign_db(path: Path) -> Path:
    connection = sqlite3.connect(str(path))
    connection.execute(
        "CREATE TABLE entries (id INTEGER PRIMARY KEY, kind TEXT, "
        "verdict TEXT, entry_hash TEXT)"
    )
    connection.executemany(
        "INSERT INTO entries (kind, verdict, entry_hash) VALUES (?, ?, ?)",
        [
            ("claim", "pending", "aa"),
            ("verdict", "countersign", "bb"),
            ("verdict", "reject", "cc"),
        ],
    )
    connection.commit()
    connection.close()
    return path


def _write_elf(path: Path, payload: bytes = b"payload") -> Path:
    path.write_bytes(wpb.ELF_MAGIC + payload)
    path.chmod(0o755)
    return path


def _config(tmp_path: Path, port: int | None = None, **overrides) -> wpb.ParadigmConfig:
    tensa = _write_tensa_status(tmp_path / "tensa-status.json")
    countersign = _make_countersign_db(tmp_path / "countersign.db")
    kerneld = _write_elf(tmp_path / "wright-kerneld")
    ui = _write_elf(tmp_path / "wright-ui")
    base = wpb.default_config()
    values = {
        "tensa_status": tensa,
        "countersign_db": countersign,
        "artifact_candidates": (
            ("wright-kerneld", (kerneld,)),
            ("wright-ui", (ui,)),
        ),
        "timeout_s": 1.0,
    }
    if port is not None:
        values["konektika_targets"] = _targets(port)
        values["bound_target"] = (
            "bound-health",
            "127.0.0.1",
            port,
            "/api/bound/health",
        )
    values.update(overrides)
    return replace(base, **values)


# ---------------------------------------------------------------------------
# Kahan compensated summation
# ---------------------------------------------------------------------------


def test_kahan_sum_recovers_exact_one():
    assert wpb.kahan_sum([1e16, 1.0, -1e16]) == 1.0
    assert wpb.naive_sum([1e16, 1.0, -1e16]) == 0.0


def test_kahan_mean_is_compensated():
    assert wpb.kahan_mean([1e16, 1.0, -1e16, 1.0]) == 0.5
    assert wpb.kahan_mean([2.0, 4.0]) == 3.0


def test_kahan_mean_rejects_empty():
    with pytest.raises(ValueError):
        wpb.kahan_mean([])


def test_kahan_precision_check_is_exact():
    check = wpb.kahan_precision_check()
    assert check["ok"] is True
    assert check["kahan_sum"] == 1.0
    assert check["naive_sum"] == 0.0


# ---------------------------------------------------------------------------
# Exact percentiles and latency summaries
# ---------------------------------------------------------------------------


def test_exact_percentile_odd_list():
    values = [10.0, 20.0, 30.0]
    assert wpb.exact_percentile(values, 50.0) == 20.0
    assert wpb.exact_percentile(values, 95.0) == pytest.approx(29.0)
    assert wpb.exact_percentile(values, 99.0) == pytest.approx(29.8)


def test_exact_percentile_even_list():
    values = [0.0, 10.0, 20.0, 30.0]
    assert wpb.exact_percentile(values, 50.0) == 15.0
    assert wpb.exact_percentile(values, 95.0) == pytest.approx(28.5)
    assert wpb.exact_percentile(values, 99.0) == pytest.approx(29.7)


def test_exact_percentile_singleton():
    assert wpb.exact_percentile([7.5], 50.0) == 7.5
    assert wpb.exact_percentile([7.5], 95.0) == 7.5
    assert wpb.exact_percentile([7.5], 99.0) == 7.5


def test_exact_percentile_rejects_invalid_input():
    with pytest.raises(ValueError):
        wpb.exact_percentile([], 50.0)
    with pytest.raises(ValueError):
        wpb.exact_percentile([1.0], 101.0)


def test_summarize_ms_uses_kahan_mean():
    summary = wpb.summarize_ms([1e16, 1.0, -1e16])
    assert summary["samples"] == 3
    assert summary["mean_ms"] == 0.333
    assert summary["p50_ms"] == 1.0
    with pytest.raises(ValueError):
        wpb.summarize_ms([])


# ---------------------------------------------------------------------------
# Loopback policy guard
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("port", FORBIDDEN_PORTS)
def test_validate_loopback_target_refuses_forbidden_ports(port):
    with pytest.raises(ValueError):
        wpb.validate_loopback_target("127.0.0.1", port)


@pytest.mark.parametrize("port", FORBIDDEN_PORTS)
def test_http_probe_refuses_forbidden_port_before_connecting(monkeypatch, port):
    def forbidden(*args, **kwargs):
        raise AssertionError("forbidden port must be refused before any socket")

    monkeypatch.setattr(wpb.urllib.request, "urlopen", forbidden)
    with pytest.raises(ValueError):
        wpb.http_probe("probe", "127.0.0.1", port, "/")


@pytest.mark.parametrize("host", ["10.0.0.5", "example.com", "0.0.0.0"])
def test_validate_loopback_target_refuses_non_loopback(host):
    with pytest.raises(ValueError):
        wpb.validate_loopback_target(host, 8767)


def test_validate_loopback_target_accepts_loopback():
    assert wpb.validate_loopback_target("localhost", 8767) == ("127.0.0.1", 8767)
    assert wpb.validate_loopback_target("127.0.0.1", 8767) == ("127.0.0.1", 8767)
    assert wpb.validate_loopback_target("[::1]", 8767) == ("::1", 8767)
    with pytest.raises(ValueError):
        wpb.validate_loopback_target("127.0.0.1", 0)


# ---------------------------------------------------------------------------
# Air-gap guarantee and deterministic attestation
# ---------------------------------------------------------------------------


def test_airgap_mode_opens_zero_sockets(tmp_path, monkeypatch):
    def forbidden(*args, **kwargs):
        raise AssertionError("airgap mode must not open sockets or spawn processes")

    monkeypatch.setattr(wpb.urllib.request, "urlopen", forbidden)
    monkeypatch.setattr(wpb.subprocess, "run", forbidden)

    report = wpb.run_paradigm_bench(_config(tmp_path))

    assert report.mode == wpb.MODE_AIRGAP
    statuses = {pillar.id: pillar.status for pillar in report.pillars}
    assert statuses[2] == wpb.STATUS_SKIPPED
    assert statuses[4] == wpb.STATUS_SKIPPED
    assert statuses[1] == wpb.STATUS_OK
    assert statuses[3] == wpb.STATUS_OK


def test_airgap_attestation_is_deterministic(tmp_path):
    config = _config(tmp_path)
    first = wpb.run_paradigm_bench(config)
    second = wpb.run_paradigm_bench(config)
    assert first.attestation_sha256 == second.attestation_sha256
    assert len(first.attestation_sha256) == 64
    assert first.attestation_sha256 == wpb.compute_attestation(first)


def test_attestation_ignores_volatile_observations(tmp_path):
    report = wpb.run_paradigm_bench(_config(tmp_path))
    shifted = replace(report, generated_at="1970-01-01T00:00:00Z")
    pillars = list(report.pillars)
    pillars[2] = replace(
        pillars[2],
        observations={"latency_ms": {"mean_ms": 123.456}, "countersign": {"entries": 999}},
    )
    shifted = replace(shifted, pillars=tuple(pillars))
    assert wpb.compute_attestation(shifted) == report.attestation_sha256


def test_attestation_changes_with_artifact_receipt(tmp_path):
    report = wpb.run_paradigm_bench(_config(tmp_path))
    pillars = list(report.pillars)
    receipt = json.loads(json.dumps(pillars[0].receipt))
    receipt["artifacts"][0]["sha256"] = "0" * 64
    pillars[0] = replace(pillars[0], receipt=receipt)
    altered = replace(report, pillars=tuple(pillars))
    assert wpb.compute_attestation(altered) != report.attestation_sha256


def test_attestation_payload_excludes_timestamps_and_latencies(tmp_path):
    report = wpb.run_paradigm_bench(_config(tmp_path))
    canonical = wpb._canonical_json(wpb.attestation_payload(report)).decode()
    assert "generated_at" not in canonical
    assert "mean_ms" not in canonical
    assert "latency_ms" not in canonical


# ---------------------------------------------------------------------------
# Pillar 1 -- artifact attestation and socket skip
# ---------------------------------------------------------------------------


def test_elf_artifact_attested_with_sha256(tmp_path):
    content = wpb.ELF_MAGIC + b"release-payload"
    binary = tmp_path / "wright-kerneld"
    binary.write_bytes(content)
    binary.chmod(0o755)
    artifact = wpb.inspect_elf_artifact("wright-kerneld", (binary,))
    assert artifact.exists is True
    assert artifact.elf is True
    assert artifact.executable is True
    assert artifact.size_bytes == len(content)
    assert artifact.sha256 == hashlib.sha256(content).hexdigest()


def test_elf_artifact_rejects_non_elf_and_missing(tmp_path):
    plain = tmp_path / "plain.bin"
    plain.write_bytes(b"not an elf")
    artifact = wpb.inspect_elf_artifact("wright-ui", (plain,))
    assert artifact.exists is True
    assert artifact.elf is False
    assert artifact.error == "not an ELF image"
    missing = wpb.inspect_elf_artifact("wright-ui", (tmp_path / "absent",))
    assert missing.exists is False
    assert missing.sha256 is None


def test_socket_ping_absent_is_skipped(tmp_path):
    ping = wpb.probe_socket_ping(tmp_path / "missing.sock")
    assert ping.requested
    assert ping.available is False
    assert ping.reason == "socket absent"
    empty = wpb.probe_socket_ping(None)
    assert empty.requested == ""
    assert empty.reason == "no --socket requested"


# ---------------------------------------------------------------------------
# Pillar 3 -- read-only immune artifacts
# ---------------------------------------------------------------------------


def test_tensa_status_read_only_parse(tmp_path):
    path = _write_tensa_status(tmp_path / "tensa-status.json")
    status = wpb.read_tensa_status(path)
    assert status["available"] is True
    assert status["overall_health"] == "Ok"
    assert status["seq_no"] == 7
    assert status["monitor_count"] == 2
    assert status["wal_chain_tail_hex"] == "ff00ff"
    assert len(status["sha256"]) == 64


def test_tensa_status_malformed_is_graceful(tmp_path):
    path = _write_tensa_status(tmp_path / "bad.json", raw=b"{not json")
    status = wpb.read_tensa_status(path)
    assert status["available"] is False
    assert "malformed JSON" in status["error"]
    missing = wpb.read_tensa_status(tmp_path / "absent.json")
    assert missing["available"] is False
    assert "unavailable" in missing["error"]


def test_tensa_status_refuses_symlink(tmp_path):
    real = _write_tensa_status(tmp_path / "real.json")
    link = tmp_path / "link.json"
    link.symlink_to(real)
    status = wpb.read_tensa_status(link)
    assert status["available"] is False
    assert status["error"].startswith("unavailable")


def test_countersign_census_is_read_only(tmp_path):
    db = _make_countersign_db(tmp_path / "countersign.db")
    census = wpb.census_countersign(db)
    assert census["available"] is True
    assert census["entries"] == 3
    assert census["tables"]["entries"] == 3
    assert census["query_only"] is True

    connection = wpb.open_countersign_readonly(db)
    try:
        assert connection.execute("PRAGMA query_only").fetchone()[0] == 1
        with pytest.raises(sqlite3.OperationalError):
            connection.execute("INSERT INTO entries (kind) VALUES ('tamper')")
    finally:
        connection.close()
    assert wpb.census_countersign(db)["entries"] == 3


def test_countersign_missing_is_graceful(tmp_path):
    census = wpb.census_countersign(tmp_path / "absent.db")
    assert census["available"] is False
    assert census["error"] == "missing"
    assert census["entries"] is None


# ---------------------------------------------------------------------------
# Live loopback probing against a mock server
# ---------------------------------------------------------------------------


def test_mock_loopback_live_probes(tmp_path, loopback_server):
    config = _config(tmp_path, port=loopback_server, mode=wpb.MODE_LIVE, samples=3)
    report = wpb.run_paradigm_bench(config)
    by_id = {pillar.id: pillar for pillar in report.pillars}

    pillar2 = by_id[2]
    assert pillar2.status == wpb.STATUS_OK
    loop = pillar2.observations
    assert len(loop["endpoints"]) == 4
    assert loop["responses_failed"] == 0
    assert loop["overall_ms"]["samples"] == 12
    nlg = loop["endpoints"][1]
    assert nlg["evidence"]["kre_first"] is True
    assert nlg["evidence"]["priority"] == ["python"]
    assert nlg["latency_ms"]["p50_ms"] >= 0.0

    pillar3 = by_id[3]
    assert pillar3.status == wpb.STATUS_OK
    bound = pillar3.observations["bound"]
    assert bound["ok"] is True
    assert bound["evidence"]["healthy"] == 1
    assert bound["evidence"]["down"] == 1
    assert bound["evidence"]["down_backends"] == ["manta-control"]


def test_live_probe_unreachable_endpoint_degrades(tmp_path):
    import socket

    with socket.socket() as probe:
        probe.bind(("127.0.0.1", 0))
        closed_port = probe.getsockname()[1]
    config = _config(
        tmp_path, port=closed_port, mode=wpb.MODE_LIVE, samples=1, timeout_s=0.2
    )
    report = wpb.run_paradigm_bench(config)
    pillar2 = {pillar.id: pillar for pillar in report.pillars}[2]
    assert pillar2.status == wpb.STATUS_MISSING
    assert pillar2.observations["responses_ok"] == 0


# ---------------------------------------------------------------------------
# Pillar 4 -- cgroup and qemu bounded probes
# ---------------------------------------------------------------------------


def test_cgroup_probe_with_injected_runner():
    commands = []

    def fake_runner(command, **kwargs):
        commands.append(command)
        assert kwargs["timeout"] == wpb.CGROUP_TIMEOUT_S
        return subprocess.CompletedProcess(command, 0)

    result = wpb.probe_cgroup_launch(runs=3, runner=fake_runner)
    assert result["available"] is True
    assert result["failures"] == 0
    assert result["latency_ms"]["samples"] == 3
    assert len(commands) == 3
    for command in commands:
        assert command[-1] == "/usr/bin/true"
        assert "CPUQuota=50%" in command
        assert "MemoryHigh=128M" in command
        assert "--user" in command and "--scope" in command


def test_cgroup_probe_runner_failure_is_graceful():
    def failing_runner(command, **kwargs):
        raise FileNotFoundError("systemd-run vanished")

    result = wpb.probe_cgroup_launch(runs=3, runner=failing_runner)
    assert result["available"] is True
    assert result["failures"] == 3
    assert result["latency_ms"] is None


def test_build_initrd_is_aligned_newc_archive():
    archive = wpb.build_initrd(
        [("init", 0o100755, b"#!/bin/sh\necho marker\n")]
    )
    assert archive.startswith(b"070701")
    assert b"TRAILER!!!" in archive
    assert len(archive) % 4 == 0
    assert b"init\x00" in archive


def test_qemu_probe_absent_kernel_is_skipped(tmp_path):
    result = wpb.probe_qemu_boot(kernel=tmp_path / "absent.elf")
    assert result["available"] is False
    assert result["reason"] == "kernel image absent"


def test_qemu_probe_read_only_with_injected_runner(tmp_path, monkeypatch):
    kernel = tmp_path / "wright-oss.elf"
    kernel.write_bytes(wpb.ELF_MAGIC + b"kernel")
    original = kernel.read_bytes()
    work_root = tmp_path / "scratch"
    work_root.mkdir()
    captured = {}

    def fake_find_executable(names):
        return "/usr/bin/qemu-system-x86_64"

    def fake_runner(command, **kwargs):
        captured["command"] = command
        initrd = Path(command[command.index("-initrd") + 1])
        captured["initrd"] = initrd
        assert initrd.is_file()
        assert initrd.parent.parent == work_root
        return subprocess.CompletedProcess(
            command, 0, stdout="WRIGHT_QEMU_BOOT_MARKER\n", stderr=""
        )

    monkeypatch.setattr(wpb, "_find_executable", fake_find_executable)
    result = wpb.probe_qemu_boot(
        kernel=kernel, runner=fake_runner, work_root=work_root
    )
    assert result["available"] is True
    assert result["boot_marker"] is True
    assert result["exit_code"] == 0
    assert captured["command"][captured["command"].index("-kernel") + 1] == str(kernel)
    assert kernel.read_bytes() == original
    assert not captured["initrd"].exists()
    assert list(work_root.iterdir()) == []


# ---------------------------------------------------------------------------
# CLI
# ---------------------------------------------------------------------------


def test_bounded_samples_type():
    assert wpb._bounded_samples("3") == 3
    for invalid in ("0", "51", "x"):
        with pytest.raises(Exception):
            wpb._bounded_samples(invalid)


def test_cli_airgap_json_smoke(capsys):
    assert wpb.main(["--airgap", "--json"]) == 0
    data = json.loads(capsys.readouterr().out)
    assert data["tool"] == "wright_oss_paradigm_bench"
    assert data["version"] == "5.0.0"
    assert data["mode"] == "airgap"
    assert [pillar["id"] for pillar in data["pillars"]] == [1, 2, 3, 4]
    assert len(data["attestation_sha256"]) == 64
    assert data["kahan_precision"]["ok"] is True


def test_cli_airgap_text_smoke(capsys):
    assert wpb.main(["--airgap"]) == 0
    output = capsys.readouterr().out
    assert "wright_oss_paradigm_bench 5.0.0 - mode: airgap" in output
    assert "Pillar 4 - Cgroup v2 Lane-B Containment" in output
    assert "attestation_sha256:" in output


def test_cli_airgap_socket_is_skipped_without_connecting(tmp_path, capsys, monkeypatch):
    def forbidden(*args, **kwargs):
        raise AssertionError("airgap mode must not open sockets")

    monkeypatch.setattr(wpb.urllib.request, "urlopen", forbidden)
    socket_path = tmp_path / "wright.sock"
    assert wpb.main(["--airgap", "--json", "--socket", str(socket_path)]) == 0
    data = json.loads(capsys.readouterr().out)
    ping = data["pillars"][0]["observations"]["socket_ping"]
    assert ping["requested"] == str(socket_path)
    assert ping["available"] is False
    assert ping["reason"] == "airgap mode: no sockets opened"


def test_cli_live_json_smoke(tmp_path, loopback_server, capsys, monkeypatch):
    tensa = _write_tensa_status(tmp_path / "tensa-status.json")
    countersign = _make_countersign_db(tmp_path / "countersign.db")
    kerneld = _write_elf(tmp_path / "wright-kerneld")
    ui = _write_elf(tmp_path / "wright-ui")
    monkeypatch.setattr(wpb, "DEFAULT_KONEKTIKA_TARGETS", _targets(loopback_server))
    monkeypatch.setattr(
        wpb,
        "DEFAULT_BOUND_TARGET",
        ("bound-health", "127.0.0.1", loopback_server, "/api/bound/health"),
    )
    monkeypatch.setattr(wpb, "TENSA_STATUS_PATH", tensa)
    monkeypatch.setattr(wpb, "COUNTERSIGN_DB_PATH", countersign)
    monkeypatch.setenv("WRIGHT_KERNELD", str(kerneld))
    monkeypatch.setenv("WRIGHT_UI", str(ui))

    assert wpb.main(["--live", "--samples", "3", "--json"]) == 0
    data = json.loads(capsys.readouterr().out)
    assert data["mode"] == "live"
    assert data["samples"] == 3
    pillar2 = data["pillars"][1]
    assert pillar2["status"] == "ok"
    for endpoint in pillar2["observations"]["endpoints"]:
        assert endpoint["responses_ok"] == 3
        assert endpoint["latency_ms"]["samples"] == 3
    assert data["pillars"][2]["observations"]["bound"]["ok"] is True
    assert len(data["attestation_sha256"]) == 64


def test_cli_rejects_cgroup_without_live():
    with pytest.raises(SystemExit) as excinfo:
        wpb.main(["--with-cgroup"])
    assert excinfo.value.code == 2


def test_cli_rejects_qemu_without_live():
    with pytest.raises(SystemExit) as excinfo:
        wpb.main(["--with-qemu"])
    assert excinfo.value.code == 2


def test_exit_code_semantics():
    assert wpb.exit_code(["ok", "ok"], strict=True) == 0
    assert wpb.exit_code(["ok", "skipped"], strict=True) == 1
    assert wpb.exit_code(["missing"], strict=False) == 0
