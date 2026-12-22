#!/usr/bin/env python3
"""Tests for Personal Wright MDE <-> Konektika SEI & Reference Lakehouse Harness."""

from __future__ import annotations

import json
import sys
from pathlib import Path

import pytest

OSS_SESSION_DIR = Path(__file__).resolve().parents[1]
if str(OSS_SESSION_DIR) not in sys.path:
    sys.path.insert(0, str(OSS_SESSION_DIR))

import wright_konektika_harness as kh  # noqa: E402


def test_loopback_endpoint_guard_blocks_external_nim_and_honeypots():
    kh.validate_loopback_endpoint("127.0.0.1", 8771)
    kh.validate_loopback_endpoint("127.0.0.1", 8772)
    for bad_host in ("0.0.0.0", "localhost", "192.168.1.10", "example.com"):
        with pytest.raises(ValueError, match="POLICY_BLOCKED"):
            kh.validate_loopback_endpoint(bad_host, 8771)
    for forbidden_port in (2222, 3307, 5433, 6380, 8030, 0, 70000):
        with pytest.raises(ValueError, match="POLICY_BLOCKED"):
            kh.validate_loopback_endpoint("127.0.0.1", forbidden_port)


def test_airgap_default_opens_zero_sockets_and_emits_deterministic_receipt(monkeypatch):
    monkeypatch.delenv("WRIGHT_PERSONAL_KONEKTIKA", raising=False)

    def _forbid_urlopen(*_a, **_kw):
        raise AssertionError("No socket may be opened in default airgap mode")

    monkeypatch.setattr(kh.urllib.request, "urlopen", _forbid_urlopen)

    r1 = kh.cmd_status(
        enable_loopback=False,
        ports=dict(kh.DEFAULT_PORTS),
        lake_root=Path("/nonexistent/lake"),
        oss_safe_only=False,
        timeout_s=2.0,
    )
    r2 = kh.cmd_status(
        enable_loopback=False,
        ports=dict(kh.DEFAULT_PORTS),
        lake_root=Path("/nonexistent/lake"),
        oss_safe_only=False,
        timeout_s=2.0,
    )
    assert r1["posture"] == "airgap"
    assert r1["sockets_opened"] == 0
    assert r1["receipt_sha256"] == r2["receipt_sha256"]


def test_strict_json_rejects_nan_and_infinity():
    assert kh.strict_json_loads('{"x": 1.5}') == {"x": 1.5}
    for bad in ('{"x": NaN}', '{"x": Infinity}', '{"x": -Infinity}'):
        with pytest.raises(ValueError, match="Non-RFC8259"):
            kh.strict_json_loads(bad)


def test_epistemic_honesty_detects_external_model_markers():
    ok, hits = kh.check_epistemic_honesty({"model": "konektika-sei-native", "reply": "verified"})
    assert ok is True and hits == []
    ok2, hits2 = kh.check_epistemic_honesty({"model": "ollama/llama3", "reply": "hi"})
    assert ok2 is False and "ollama" in hits2


def test_primitive_allowlist_fail_closed():
    with pytest.raises(ValueError, match="POLICY_BLOCKED"):
        kh.cmd_primitive(
            target="complex_systems",
            endpoint="../../etc/passwd",
            payload={},
            enable_loopback=False,
            ports=dict(kh.DEFAULT_PORTS),
            timeout_s=2.0,
        )
    with pytest.raises(ValueError, match="POLICY_BLOCKED"):
        kh.cmd_primitive(
            target="unified_dynamics",
            endpoint="shutdown",
            payload={},
            enable_loopback=False,
            ports=dict(kh.DEFAULT_PORTS),
            timeout_s=2.0,
        )


def test_lakehouse_view_sql_injection_and_oss_guard():
    with pytest.raises(ValueError, match="POLICY_BLOCKED"):
        kh.lakehouse_preview("std_iso3166_countries; DROP TABLE x")
    with pytest.raises(PermissionError, match="POLICY_BLOCKED"):
        kh.lakehouse_preview("fx_fred_all_series", oss_safe_only=True)


def test_lakehouse_live_readonly_preview_when_mounted():
    if not (kh.DEFAULT_LAKE_ROOT / "governance" / "lakehouse.duckdb").is_file():
        pytest.skip("Shared reference lakehouse not present")
    st = kh.lakehouse_status(kh.DEFAULT_LAKE_ROOT, oss_safe_only=False)
    assert st["available"] is True
    assert st["read_only"] is True
    assert st["views"] >= 48
    preview = kh.lakehouse_preview("std_iso3166_to_iso4217", limit=3)
    assert preview["available"] is True
    assert len(preview["rows"]) == 3
    # Must serialize under strict RFC-8259 allow_nan=False
    json.dumps(preview, allow_nan=False)


def test_cli_flags_accepted_before_and_after_subcommand():
    p = kh.build_parser()
    a1 = p.parse_args(["--enable-loopback", "--json", "status"])
    a2 = p.parse_args(["status", "--enable-loopback", "--json"])
    assert a1.command == a2.command == "status"
    assert a1.enable_loopback is True and a2.enable_loopback is True
    assert a1.json is True and a2.json is True
