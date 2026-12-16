"""Unit tests for the Wright OSS v5.0 paradigm attestation demo.

Covers the air-gap zero-socket guarantee, the loopback/NIM/honeypot hard
blocks, the approved live port allowlist, bounded HTTP against a real mock
loopback server, read-only SQLite snapshots, the staged-binary manifest,
ELF trust-anchor parsing, module and widget wiring counts, KRE-first NLG
routing, the deterministic ``demo_sha256`` receipt (excerpts stripped,
verdicts covered), CLI rendering and exit codes.
"""

from __future__ import annotations

import contextlib
import dataclasses
import hashlib
import http.server
import json
import socket
import sqlite3
import sys
import threading
import urllib.request
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

import wright_oss_paradigm_demo as demo  # noqa: E402


# ---------------------------------------------------------------------------
# Fixtures and helpers
# ---------------------------------------------------------------------------


def elf_bytes(
    elf_class: int, markers: tuple[bytes, ...], machine: int = 3
) -> bytes:
    """Minimal ELF header plus marker payload."""
    header = bytearray(64)
    header[0:4] = b"\x7fELF"
    header[4] = elf_class
    header[5] = 1
    header[6] = 1
    header[16:18] = (2).to_bytes(2, "little")
    header[18:20] = machine.to_bytes(2, "little")
    return bytes(header) + b"\x00" * 32 + b"".join(markers)


def seed_developmental_stage(path: Path) -> None:
    """Create a developmental_stage table with two known rows."""
    connection = sqlite3.connect(path)
    try:
        connection.execute(
            "CREATE TABLE developmental_stage ("
            "id INTEGER PRIMARY KEY AUTOINCREMENT, "
            "current_stage INTEGER, stage_name TEXT, last_updated TEXT, "
            "operations INTEGER, evidence TEXT, metadata TEXT)"
        )
        rows = (
            (9, "Late Young Adult", "2026-12-15T00:00:00Z", 12345),
            (12, None, "2026-12-16T00:00:00Z", 127974),
        )
        for stage, name, stamp, operations in rows:
            connection.execute(
                "INSERT INTO developmental_stage "
                "(current_stage, stage_name, last_updated, operations) "
                "VALUES (?, ?, ?, ?)",
                (stage, name, stamp, operations),
            )
        connection.commit()
    finally:
        connection.close()


def seed_countersign(path: Path) -> None:
    """Create a countersign-shaped database with three entries."""
    connection = sqlite3.connect(path)
    try:
        connection.execute(
            "CREATE TABLE entries ("
            "id INTEGER PRIMARY KEY AUTOINCREMENT, kind TEXT, verdict TEXT)"
        )
        for kind, verdict in (
            ("claim", ""),
            ("claim", "accepted"),
            ("attestation", "accepted"),
        ):
            connection.execute(
                "INSERT INTO entries (kind, verdict) VALUES (?, ?)",
                (kind, verdict),
            )
        connection.commit()
    finally:
        connection.close()


def seed_staged(root: Path) -> Path:
    """Create a hardened tree with a matching STAGED.sha256 manifest."""
    hardened = root / "hardened"
    (hardened / "bin").mkdir(parents=True)
    (hardened / "nii").mkdir()
    contents = {
        "bin/tensa-s": b"tensa-binary-fixture",
        "nii/nii-orchestrator": b"nii-binary-fixture",
    }
    lines = []
    for relpath, content in contents.items():
        (hardened / relpath).write_bytes(content)
        digest = hashlib.sha256(content).hexdigest()
        lines.append(f"{digest}  {relpath}")
    manifest = hardened / "STAGED.sha256"
    manifest.write_text("\n".join(lines) + "\n", encoding="utf-8")
    return manifest


@pytest.fixture()
def demo_paths(tmp_path: Path) -> demo.DemoPaths:
    """Fully isolated DemoPaths tree under a pytest tmp directory."""
    root = tmp_path / "paradigm"
    root.mkdir()

    elf32 = root / "wright-oss.elf"
    elf32.write_bytes(elf_bytes(1, (b"Ring-3", b"ML-DSA-65", b"WROS v2")))
    elf64 = root / "wright-oss64.elf"
    elf64.write_bytes(
        elf_bytes(1, (b"Ring-3", b"ML-DSA-65", b"W64-LONGMODE-OK"))
    )

    maia = root / "sovereign_programs.json"
    maia.write_text(
        json.dumps(
            {
                "schema": "wright.maia.sovereign_programs/v1",
                "programs": [{"id": "alpha"}, {"id": "beta"}],
            }
        ),
        encoding="utf-8",
    )

    binaries = root / "bin"
    binaries.mkdir()
    kerneld = binaries / "wright-kerneld"
    ui = binaries / "wright-ui"
    for binary in (kerneld, ui):
        binary.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
        binary.chmod(0o755)

    crate_src = root / "crate" / "src"
    crate_src.mkdir(parents=True)
    (crate_src / "oss_alpha.rs").write_text("// alpha\n", encoding="utf-8")
    (crate_src / "oss_beta.rs").write_text("// beta\n", encoding="utf-8")
    (crate_src / "lib.rs").write_text("pub mod oss_alpha;\n", encoding="utf-8")

    ui_src = root / "ui" / "src"
    ui_src.mkdir(parents=True)
    for name in ("wright_alpha_widget.cpp", "wright_beta_widget.cpp"):
        (ui_src / name).write_text("// widget\n", encoding="utf-8")
    ui_cmake = root / "ui" / "CMakeLists.txt"
    ui_cmake.write_text(
        "wright_alpha_widget.cpp\nwright_beta_widget.cpp\n", encoding="utf-8"
    )

    konektika_db = root / "konektika.db"
    seed_developmental_stage(konektika_db)

    tensa_status = root / "tensa-status.json"
    tensa_status.write_text(
        json.dumps(
            {
                "overall_health": "Ok",
                "monitors": {"kernel": {"status": "Ok", "payload": {}}},
            }
        ),
        encoding="utf-8",
    )

    countersign_db = root / "countersign.db"
    seed_countersign(countersign_db)

    staged_manifest = seed_staged(root)

    return demo.DemoPaths(
        elf32=elf32,
        elf64=elf64,
        maia_programs=maia,
        kerneld=kerneld,
        ui=ui,
        rust_crate_src=crate_src,
        ui_src=ui_src,
        ui_cmake=ui_cmake,
        konektika_db=konektika_db,
        tensa_status=tensa_status,
        countersign_db=countersign_db,
        staged_manifest=staged_manifest,
        staged_root=staged_manifest.parent,
    )


def with_first_check(
    report: demo.ParadigmDemo, **changes: object
) -> demo.ParadigmDemo:
    """Return the report with fields of its first check replaced."""
    layer = report.layers[0]
    first = dataclasses.replace(layer.checks[0], **changes)
    updated = dataclasses.replace(
        layer, checks=(first,) + layer.checks[1:]
    )
    return dataclasses.replace(report, layers=(updated,) + report.layers[1:])


def checks_by_id(report: demo.ParadigmDemo) -> dict[str, demo.Check]:
    """Flatten every check of a demo by check id."""
    return {
        check.check_id: check
        for layer in report.layers
        for check in layer.checks
    }


def healthy_prober(**_: object) -> demo.HttpExchange:
    """Canned healthy HTTP exchange for every live endpoint."""
    return demo.HttpExchange(200, b'{"status": "ok"}')


def routing_prober(**kwargs: object) -> demo.HttpExchange:
    """Healthy exchanges; the NLG path reports a healthy KRE."""
    if kwargs.get("path") == demo.NLG_HEALTH_PATH:
        payload = {
            "status": "ok",
            "priority": ["go", "rust"],
            "backends": [
                {"name": "kre", "healthy": True},
                {"name": "go", "healthy": True},
            ],
        }
        return demo.HttpExchange(200, json.dumps(payload).encode("utf-8"))
    return demo.HttpExchange(200, b'{"status": "ok"}')


# ---------------------------------------------------------------------------
# Mock loopback HTTP server (real 127.0.0.1 socket, ephemeral port)
# ---------------------------------------------------------------------------


class _RouteHandler(http.server.BaseHTTPRequestHandler):
    routes: dict[tuple[str, str], tuple[int, bytes]] = {}

    def do_GET(self) -> None:  # noqa: N802 - stdlib naming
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
    handler = type("RouteHandler", (_RouteHandler,), {"routes": routes})
    server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), handler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        yield server
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=2.0)


# ---------------------------------------------------------------------------
# Air-gap guarantee and hard blocks
# ---------------------------------------------------------------------------


def test_airgap_mode_opens_zero_sockets(monkeypatch, demo_paths):
    def forbidden(*args, **kwargs):
        raise AssertionError("air-gap mode must not open a socket")

    monkeypatch.setattr(socket, "socket", forbidden)
    monkeypatch.setattr(socket, "create_connection", forbidden)
    monkeypatch.setattr(urllib.request, "urlopen", forbidden)
    monkeypatch.setattr(demo, "http_get", forbidden)

    report = demo.run_demo(live=False, paths=demo_paths)

    assert report.mode == demo.AIRGAP_MODE
    assert report.summary["fail"] == 0
    checks = checks_by_id(report)
    for probe in demo.LIVE_PROBE_PLAN:
        assert checks[probe.component].status == demo.STATUS_SKIP


@pytest.mark.parametrize("port", [2222, 3307, 5433, 6380])
def test_validate_rejects_honeypot_ports(port):
    with pytest.raises(ValueError, match="honeypot"):
        demo.validate_loopback_target("127.0.0.1", port)


def test_validate_rejects_nim_port():
    with pytest.raises(ValueError, match="NIM"):
        demo.validate_loopback_target("127.0.0.1", 8030)


@pytest.mark.parametrize(
    "host", ["8.8.8.8", "192.168.1.10", "example.com", "::2"]
)
def test_validate_rejects_non_loopback_hosts(host):
    with pytest.raises(ValueError, match="non-loopback"):
        demo.validate_loopback_target(host, 8767)


def test_validate_accepts_loopback_and_normalizes_localhost():
    assert demo.validate_loopback_target("localhost", 8767) == (
        "127.0.0.1",
        8767,
    )
    assert demo.validate_loopback_target("127.0.0.1", 8089) == (
        "127.0.0.1",
        8089,
    )
    assert demo.validate_loopback_target("::1", 8767) == ("::1", 8767)


def test_live_plan_uses_only_approved_loopback_ports():
    ports = {probe.port for probe in demo.LIVE_PROBE_PLAN}
    assert ports == set(demo.LIVE_PROBE_PORTS)
    assert ports.isdisjoint(demo.HONEYPOT_PORTS)
    assert demo.FORBIDDEN_NIM_PORT not in ports


def test_probe_check_refuses_unapproved_loopback_port():
    def forbidden(**kwargs):
        raise AssertionError("unapproved port must not be dialed")

    probe = demo.LoopbackProbe("valkey", 6379, "/health")
    check = demo.probe_check(probe, 4, forbidden)
    assert check.status == demo.STATUS_FAIL
    assert "outside the approved live probe set" in check.detail


# ---------------------------------------------------------------------------
# Bounded HTTP transport
# ---------------------------------------------------------------------------


def test_http_get_against_mock_loopback_server():
    routes = {("GET", "/api/health"): (200, b'{"status": "ok"}')}
    with serve(routes) as server:
        host, port = server.server_address[:2]
        exchange = demo.http_get(host, port, "/api/health")
    assert exchange.status == 200
    assert exchange.json_payload() == {"status": "ok"}


def test_http_get_records_http_error_status():
    routes = {("GET", "/health"): (503, b'{"status": "degraded"}')}
    with serve(routes) as server:
        host, port = server.server_address[:2]
        exchange = demo.http_get(host, port, "/health")
    assert exchange.status == 503
    status, detail = demo.classify_exchange(exchange)
    assert status == demo.STATUS_FAIL
    assert "HTTP 503" in detail


def test_http_get_rejects_forbidden_target_before_connecting(monkeypatch):
    def forbidden(*args, **kwargs):
        raise AssertionError("urlopen must not be reached")

    monkeypatch.setattr(urllib.request, "urlopen", forbidden)
    with pytest.raises(ValueError, match="NIM"):
        demo.http_get("127.0.0.1", 8030, "/health")
    with pytest.raises(ValueError, match="honeypot"):
        demo.http_get("127.0.0.1", 2222, "/health")
    with pytest.raises(ValueError, match="non-loopback"):
        demo.http_get("8.8.8.8", 8767, "/health")


# ---------------------------------------------------------------------------
# Deterministic receipt
# ---------------------------------------------------------------------------


def test_demo_sha256_is_deterministic_across_runs(demo_paths):
    first = demo.run_demo(paths=demo_paths)
    second = demo.run_demo(paths=demo_paths)
    assert first.demo_sha256 == second.demo_sha256
    assert len(first.demo_sha256) == 64
    assert demo.render_json(first) == demo.render_json(second)


def test_demo_sha256_is_tamper_sensitive_on_trust_anchor(demo_paths):
    baseline = demo.run_demo(paths=demo_paths)
    with demo_paths.elf32.open("ab") as handle:
        handle.write(b"\x00tampered")
    tampered = demo.run_demo(paths=demo_paths)
    assert tampered.demo_sha256 != baseline.demo_sha256


def test_demo_sha256_is_tamper_sensitive_on_ledger(demo_paths):
    baseline = demo.run_demo(paths=demo_paths)
    connection = sqlite3.connect(demo_paths.countersign_db)
    try:
        connection.execute(
            "INSERT INTO entries (kind, verdict) VALUES ('claim', '')"
        )
        connection.commit()
    finally:
        connection.close()
    grown = demo.run_demo(paths=demo_paths)
    assert grown.demo_sha256 != baseline.demo_sha256


def test_strip_volatile_excludes_excerpt_but_not_verdict(demo_paths):
    report = demo.run_demo(
        live=True, paths=demo_paths, prober=healthy_prober
    )
    excerpt_changed = with_first_check(report, excerpt="volatile body text")
    assert demo.compute_demo_sha256(excerpt_changed) == report.demo_sha256

    status_changed = with_first_check(report, status=demo.STATUS_FAIL)
    assert demo.compute_demo_sha256(status_changed) != report.demo_sha256

    detail_changed = with_first_check(report, detail="tampered evidence")
    assert demo.compute_demo_sha256(detail_changed) != report.demo_sha256


# ---------------------------------------------------------------------------
# Read-only SQLite snapshots
# ---------------------------------------------------------------------------


def test_readonly_sqlite_uri_is_mode_ro(demo_paths):
    uri = demo.readonly_sqlite_uri(demo_paths.konektika_db)
    assert uri.startswith("file://")
    assert uri.endswith("?mode=ro")


def test_developmental_stage_snapshot_is_read_only(demo_paths):
    before = demo_paths.konektika_db.read_bytes()
    check = demo.check_developmental_stage(demo_paths.konektika_db)
    after = demo_paths.konektika_db.read_bytes()
    assert check.status == demo.STATUS_OK
    assert "query_only=ON" in check.detail
    assert "current_stage=12" in check.detail
    assert "operations=127974" in check.detail
    assert "last_updated" not in check.detail
    assert before == after


def test_developmental_stage_missing_database_warns(tmp_path):
    check = demo.check_developmental_stage(tmp_path / "absent.db")
    assert check.status == demo.STATUS_WARN
    assert "absent" in check.detail


def test_countersign_ledger_counts(demo_paths):
    check = demo.check_countersign(demo_paths.countersign_db)
    assert check.status == demo.STATUS_OK
    assert check.detail == "entries=3"


# ---------------------------------------------------------------------------
# Staged binaries manifest
# ---------------------------------------------------------------------------


def test_staged_manifest_verifies(demo_paths):
    check = demo.check_staged_binaries(
        demo_paths.staged_manifest, demo_paths.staged_root
    )
    assert check.status == demo.STATUS_OK
    assert "staged=2/2" in check.detail


def test_staged_manifest_detects_tamper(demo_paths):
    (demo_paths.staged_root / "bin" / "tensa-s").write_bytes(b"tampered")
    check = demo.check_staged_binaries(
        demo_paths.staged_manifest, demo_paths.staged_root
    )
    assert check.status == demo.STATUS_WARN
    assert "mismatched=bin/tensa-s" in check.detail


def test_staged_manifest_absent_fails(tmp_path):
    check = demo.check_staged_binaries(tmp_path / "none.sha256", tmp_path)
    assert check.status == demo.STATUS_FAIL


def test_staged_manifest_rejects_malformed_lines(tmp_path):
    manifest = tmp_path / "STAGED.sha256"
    manifest.write_text("not-a-digest  bin/tensa-s\n", encoding="utf-8")
    check = demo.check_staged_binaries(manifest, tmp_path)
    assert check.status == demo.STATUS_FAIL
    assert "manifest invalid" in check.detail


# ---------------------------------------------------------------------------
# ELF trust anchors, MAIA corpus, modules and widgets
# ---------------------------------------------------------------------------


def test_elf_anchor_detects_class_markers_and_digest(demo_paths):
    check = demo.check_elf_anchor(
        1,
        "anchor",
        demo_paths.elf32,
        (
            ("Ring-3", b"Ring-3"),
            ("ML-DSA-65", b"ML-DSA-65"),
            ("WROS v2", b"WROS v2"),
        ),
        expected_class=demo.ELFCLASS32,
    )
    assert check.status == demo.STATUS_OK
    assert "elf=ELF32" in check.detail
    assert "markers=Ring-3,ML-DSA-65,WROS v2" in check.detail
    assert "sha256=" in check.detail


def test_elf_anchor_missing_markers_warns(tmp_path):
    path = tmp_path / "bare.elf"
    path.write_bytes(elf_bytes(1, ()))
    check = demo.check_elf_anchor(
        1,
        "anchor",
        path,
        (("Ring-3", b"Ring-3"),),
        expected_class=demo.ELFCLASS32,
    )
    assert check.status == demo.STATUS_WARN
    assert "missing=Ring-3" in check.detail


def test_elf_anchor_absent_fails(tmp_path):
    check = demo.check_elf_anchor(
        1,
        "anchor",
        tmp_path / "absent.elf",
        (),
        expected_class=demo.ELFCLASS32,
    )
    assert check.status == demo.STATUS_FAIL
    assert "absent" in check.detail


def test_elf64_anchor_accepts_multiboot_container_with_long_mode(demo_paths):
    check = demo.check_elf_anchor(
        1,
        "anchor",
        demo_paths.elf64,
        (
            ("Ring-3", b"Ring-3"),
            ("W64-LONGMODE-OK", b"W64-LONGMODE-OK"),
        ),
        expected_class=demo.ELFCLASS64,
        require_long_mode=True,
    )
    assert check.status == demo.STATUS_OK
    assert "container=multiboot32 long_mode=attested" in check.detail


def test_maia_programs_count_and_digest(demo_paths):
    check = demo.check_maia_programs(demo_paths.maia_programs)
    assert check.status == demo.STATUS_OK
    assert "programs=2" in check.detail
    assert "sha256=" in check.detail


def test_rust_module_wiring(demo_paths):
    facts = demo.read_rust_module_facts(demo_paths.rust_crate_src)
    assert facts.files == ("oss_alpha", "oss_beta")
    assert facts.wired == ("oss_alpha",)
    assert facts.unwired == ("oss_beta",)
    check = demo.check_rust_modules(demo_paths.rust_crate_src)
    assert check.status == demo.STATUS_WARN
    assert "wired=1 files=2" in check.detail


def test_frontier_widget_wiring(demo_paths):
    files, wired = demo.read_frontier_widgets(
        demo_paths.ui_src, demo_paths.ui_cmake
    )
    assert len(files) == 2
    assert files == wired
    check = demo.check_frontier_widgets(
        demo_paths.ui_src, demo_paths.ui_cmake
    )
    assert check.status == demo.STATUS_OK


# ---------------------------------------------------------------------------
# KRE-first routing and live probes
# ---------------------------------------------------------------------------


def test_kre_first_selection():
    assert (
        demo.select_kre_first_backend(("go", "rust"), ("go", "kre")) == "kre"
    )
    assert demo.select_kre_first_backend(("go", "rust"), ("go", "rust")) == "go"
    assert demo.select_kre_first_backend((), ()) is None


def test_nlg_routing_parse():
    routing = demo.parse_nlg_routing(
        {
            "priority": ["go", "rust"],
            "backends": [
                {"name": "kre", "healthy": True},
                {"name": "go", "healthy": False},
            ],
        }
    )
    assert routing.healthy == ("kre",)
    assert routing.selected == "kre"


def test_live_mode_probes_via_injected_prober(demo_paths):
    report = demo.run_demo(
        live=True, paths=demo_paths, prober=routing_prober
    )
    assert report.mode == demo.LIVE_MODE
    checks = checks_by_id(report)
    for probe in demo.LIVE_PROBE_PLAN:
        assert checks[probe.component].status == demo.STATUS_OK
    assert "kre_first=kre" in checks["konektika-nlg-kre-first"].detail
    assert checks["konektika-go-gateway"].excerpt == '{"status": "ok"}'


def test_live_mode_unreachable_service_fails(demo_paths):
    def unreachable(**kwargs: object) -> demo.HttpExchange:
        raise demo.TransportError("connection refused")

    report = demo.run_demo(
        live=True, paths=demo_paths, prober=unreachable
    )
    checks = checks_by_id(report)
    assert checks["bound-gateway"].status == demo.STATUS_FAIL
    assert "unreachable" in checks["bound-gateway"].detail
    assert report.summary["fail"] == len(demo.LIVE_PROBE_PLAN)


# ---------------------------------------------------------------------------
# Rendering and CLI
# ---------------------------------------------------------------------------


def test_json_payload_schema(demo_paths):
    report = demo.run_demo(paths=demo_paths)
    payload = json.loads(demo.render_json(report))
    assert payload["schema_version"] == demo.SCHEMA_VERSION
    assert payload["generator"] == demo.GENERATOR
    assert payload["mode"] == demo.AIRGAP_MODE
    assert [layer["number"] for layer in payload["layers"]] == [1, 2, 3, 4, 5]
    assert payload["demo_sha256"] == report.demo_sha256
    assert payload["summary"]["checks"] == sum(
        len(layer["checks"]) for layer in payload["layers"]
    )


def test_text_dashboard_shows_all_layers(demo_paths):
    report = demo.run_demo(paths=demo_paths)
    text = demo.format_text_dashboard(report)
    for number in range(1, 6):
        assert f"LAYER {number}" in text
    assert "MANTA-RAY" in text
    assert "Manta-Ray" in report.layers[2].name
    assert "demo_sha256:" in text
    assert "verdict:" in text


def test_cli_rejects_airgap_and_live_together():
    with pytest.raises(SystemExit) as excinfo:
        demo.build_parser().parse_args(["--airgap", "--live"])
    assert excinfo.value.code == 2


def test_strict_exit_code(monkeypatch, demo_paths, capsys):
    broken = dataclasses.replace(
        demo_paths, elf32=demo_paths.elf32.parent / "absent.elf"
    )
    monkeypatch.setattr(demo, "default_paths", lambda: broken)
    assert demo.main(["--airgap", "--json"]) == demo.EXIT_OK
    capsys.readouterr()
    assert (
        demo.main(["--airgap", "--json", "--strict"])
        == demo.EXIT_STRICT_FAILURE
    )


def test_cli_airgap_json_smoke(capsys):
    code = demo.main(["--airgap", "--json"])
    assert code == demo.EXIT_OK
    payload = json.loads(capsys.readouterr().out)
    assert payload["mode"] == demo.AIRGAP_MODE
    assert len(payload["demo_sha256"]) == 64
    checks = [
        check for layer in payload["layers"] for check in layer["checks"]
    ]
    assert any(check["status"] == demo.STATUS_SKIP for check in checks)


def test_cli_live_json_smoke(capsys):
    code = demo.main(["--live", "--json"])
    assert code == demo.EXIT_OK
    payload = json.loads(capsys.readouterr().out)
    assert payload["mode"] == demo.LIVE_MODE
    assert len(payload["demo_sha256"]) == 64
    checks = [
        check for layer in payload["layers"] for check in layer["checks"]
    ]
    assert not any(check["status"] == demo.STATUS_SKIP for check in checks)
