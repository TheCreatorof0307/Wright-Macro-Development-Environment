"""Unit tests for the Wright OSS v5.0 Preflight Audit.

Covers the eight rules on synthetic violating fixtures, the denylist-aware
matching that keeps FORBIDDEN_* / HONEYPOT_* constants and safety comments from
becoming false positives, the Rust ``#[cfg(test)]`` tail split from production
code, deterministic ``audit_sha256`` receipts, secret-path refusal, strict
promotion of advisories, CLI exit codes and a live self-audit of two real
Wright source files.
"""

from __future__ import annotations

import json
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

import wright_oss_preflight_audit as audit  # noqa: E402

NIM_PORT = 8030
DECOY_PORTS = (2222, 3307, 5433, 6380)
EMOJI_FACE = "\U0001F600"
FENCE = "`" * 3

LIVE_FEEDER = Path(
    "/home/kira0/wright-sde/crates/wright-kerneld/src/oss_konektika_feeder.rs"
)
LIVE_WIDGET = Path(
    "/home/kira0/wright-sde/ui/src/wright_saasdex_workspace_widget.cpp"
)


# ---------------------------------------------------------------------------
# Fixture builders (blocked literals are assembled so this file stays clean)
# ---------------------------------------------------------------------------


def write_file(root: Path, relative: str, text: str) -> Path:
    path = root / relative
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text, encoding="utf-8")
    return path


def run_audit(root: Path, strict: bool = False) -> audit.AuditReport:
    return audit.audit_paths([root], strict=strict)


def nim_endpoint() -> str:
    return f"127.0.0.1:{NIM_PORT}"


def decoy_endpoint(port: int) -> str:
    return f"127.0.0.1:{port}"


def cloud_host() -> str:
    return "api." + "openai.com"


def read_write_flag() -> str:
    return "SQLITE_OPEN_" + "READ_WRITE"


def insert_sql(table: str) -> str:
    return "INSERT " + "INTO " + table


def todo_macro() -> str:
    return "todo" + "!()"


def unimplemented_macro() -> str:
    return "unimplemented" + "!()"


# Split inside the marker word as well as after it so this fixture does not
# itself match the audited comment-marker pattern; return value unchanged.
def stub_comment() -> str:
    return "# TO" + "DO: stub"


def not_implemented() -> str:
    return "raise NotImplemented" + "Error"


def rm_rf_command() -> str:
    return "rm" + " -rf"


def negated_rm_rf_message() -> str:
    return "no " + rm_rf_command() + " here"


def clean_rust() -> str:
    return (
        "//! Clean production module with a test tail.\n"
        "pub const KONEKTIKA_GATEWAY_PORT: u16 = 8767;\n"
        "\n"
        "pub fn double(value: u64) -> u64 {\n"
        "    value.saturating_mul(2)\n"
        "}\n"
        "\n"
        "#[cfg(test)]\n"
        "mod tests {\n"
        "    #[test]\n"
        "    fn doubles() {\n"
        "        assert_eq!(super::double(2), 4);\n"
        '        let parsed: u32 = "7".parse().unwrap();\n'
        "        assert_eq!(parsed, 7);\n"
        "    }\n"
        "}\n"
    )


def clean_cpp() -> str:
    return (
        "// Clean C++ with the standardized SaaS.Dex loopback endpoint.\n"
        "#include <string>\n"
        "\n"
        "namespace {\n"
        'constexpr const char* kWorkspaceUrl = "http://127.0.0.1:8089";\n'
        "}\n"
        "\n"
        "std::string workspace_url() { return kWorkspaceUrl; }\n"
    )


def clean_python() -> str:
    return (
        '"""Clean Python module."""\n'
        "\n"
        'LOOPBACK_HOST = "127.0.0.1"\n'
        "BOUND_PORT = 8792\n"
        "\n"
        "\n"
        "def bound_health_url() -> str:\n"
        '    return f"http://{LOOPBACK_HOST}:{BOUND_PORT}/api/bound/health"\n'
    )


def clean_bash() -> str:
    return (
        "#!/usr/bin/env bash\n"
        "set -euo pipefail\n"
        "port=8792\n"
        'echo "probing 127.0.0.1:${port}"\n'
        "# the TENSA decoy ports are never dialed here\n"
    )


def clean_markdown() -> str:
    return (
        "# Clean Markdown\n"
        "\n"
        "Prose with a balanced fence:\n"
        "\n"
        f"{FENCE}bash\n"
        'echo "hello"\n'
        f"{FENCE}\n"
        "\n"
        "Done.\n"
    )


# ---------------------------------------------------------------------------
# Clean tree
# ---------------------------------------------------------------------------


def test_clean_polyglot_tree_passes(tmp_path):
    write_file(tmp_path, "src/lib.rs", clean_rust())
    write_file(tmp_path, "ui/widget.cpp", clean_cpp())
    write_file(tmp_path, "tools/report.py", clean_python())
    write_file(tmp_path, "scripts/session.sh", clean_bash())
    write_file(tmp_path, "docs/README.md", clean_markdown())
    report = run_audit(tmp_path)
    assert report.findings == ()
    assert report.critical_findings == 0
    assert report.exit_code == audit.EXIT_OK
    assert len(report.files) == 5


# ---------------------------------------------------------------------------
# NO_NIM_OR_CLOUD_ROUTING
# ---------------------------------------------------------------------------


def test_no_nim_or_cloud_routing_flags_executable_endpoints(tmp_path):
    write_file(
        tmp_path,
        "src/route.rs",
        f'pub const NIM_URL: &str = "http://{nim_endpoint()}/v1";\n'
        f'pub const CLOUD_URL: &str = "https://{cloud_host()}/v1";\n',
    )
    report = run_audit(tmp_path)
    assert report.critical_findings == 2
    assert {finding.rule for finding in report.findings} == {
        audit.RULE_NIM_OR_CLOUD
    }


def test_no_nim_or_cloud_routing_allows_denylist_and_comments(tmp_path):
    write_file(
        tmp_path,
        "src/guard.rs",
        f'pub const FORBIDDEN_NIM_URL: &str = "http://{nim_endpoint()}/v1";\n'
        f"// safety: never route to {nim_endpoint()} (NIM proxy)\n"
        f"// never call {cloud_host()} from sovereign code\n",
    )
    report = run_audit(tmp_path)
    assert report.findings == ()
    assert report.rule_summary[audit.RULE_NIM_OR_CLOUD]["suppressed"] == 1


# ---------------------------------------------------------------------------
# NO_HONEYPOT_CONNECT
# ---------------------------------------------------------------------------


def test_no_honeypot_connect_flags_every_decoy_port(tmp_path):
    lines = "".join(
        f'pub const TARGET_{port}: &str = "{decoy_endpoint(port)}";\n'
        for port in DECOY_PORTS
    )
    write_file(tmp_path, "src/decoy.rs", lines)
    report = run_audit(tmp_path)
    assert report.critical_findings == len(DECOY_PORTS)
    assert {finding.rule for finding in report.findings} == {
        audit.RULE_HONEYPOT
    }


def test_no_honeypot_connect_allows_denylist_constants(tmp_path):
    write_file(
        tmp_path,
        "src/guard.rs",
        "pub const HONEYPOT_PORTS: [u16; 4] = [2222, 3307, 5433, 6380];\n"
        "pub const HONEYPOT_URLS: [&str; 1] = "
        f'["{decoy_endpoint(DECOY_PORTS[0])}"];\n',
    )
    report = run_audit(tmp_path)
    assert report.findings == ()
    assert report.rule_summary[audit.RULE_HONEYPOT]["suppressed"] == 1


# ---------------------------------------------------------------------------
# NO_RAW_KONEKTIKA_DB_WRITE
# ---------------------------------------------------------------------------


def test_no_raw_konektika_db_write_flags_read_write_flag(tmp_path):
    write_file(
        tmp_path,
        "src/store.py",
        "import sqlite3\n"
        "\n"
        "def open_store():\n"
        f'    return sqlite3.connect("state.db", flags={read_write_flag()})\n',
    )
    report = run_audit(tmp_path)
    assert report.critical_findings == 1
    assert report.findings[0].rule == audit.RULE_KONEKTIKA_DB


def test_no_raw_konektika_db_write_flags_insert_paired_with_database(tmp_path):
    write_file(
        tmp_path,
        "src/feeder.py",
        'DB_PATH = "/home/operator/.qwen/konektika.db"\n'
        "\n"
        "def persist(connection):\n"
        f'    connection.execute("{insert_sql("memories")}")\n',
    )
    report = run_audit(tmp_path)
    assert report.critical_findings == 1
    assert report.findings[0].rule == audit.RULE_KONEKTIKA_DB


def test_no_raw_konektika_db_write_ignores_unrelated_database(tmp_path):
    write_file(
        tmp_path,
        "src/other.py",
        "def seed(connection):\n"
        f'    connection.execute("{insert_sql("entries")}")\n',
    )
    report = run_audit(tmp_path)
    assert report.findings == ()


# ---------------------------------------------------------------------------
# NO_PRODUCTION_STUBS
# ---------------------------------------------------------------------------


def test_no_production_stubs_flags_production_only(tmp_path):
    write_file(
        tmp_path,
        "src/lib.rs",
        "pub fn parse() -> u32 {\n"
        f"    {todo_macro()}\n"
        "}\n"
        "\n"
        "#[cfg(test)]\n"
        "mod tests {\n"
        "    #[test]\n"
        "    fn placeholder() {\n"
        f"        {unimplemented_macro()}\n"
        "    }\n"
        "}\n",
    )
    write_file(
        tmp_path,
        "src/base.py",
        "def compute():\n"
        f"    {not_implemented()}\n"
        "\n"
        f"{stub_comment()}\n",
    )
    report = run_audit(tmp_path)
    assert len(report.findings) == 3
    assert {finding.rule for finding in report.findings} == {
        audit.RULE_STUBS
    }
    assert all(
        finding.context == audit.CONTEXT_PRODUCTION
        for finding in report.findings
    )


# ---------------------------------------------------------------------------
# NO_DESTRUCTIVE_RM_RF
# ---------------------------------------------------------------------------


def test_no_destructive_rm_rf_flags_code_but_not_comments(tmp_path):
    write_file(
        tmp_path,
        "scripts/clean.sh",
        "#!/usr/bin/env bash\n"
        "set -euo pipefail\n"
        'workdir="$(mktemp -d)"\n'
        f'{rm_rf_command()} "$workdir"\n'
        f"# {rm_rf_command()} is never allowed in sovereign scripts\n"
        f'echo "{negated_rm_rf_message()}"\n',
    )
    report = run_audit(tmp_path)
    assert len(report.findings) == 1
    assert report.findings[0].rule == audit.RULE_RM_RF
    assert report.findings[0].line == 4
    assert report.rule_summary[audit.RULE_RM_RF]["suppressed"] == 1


# ---------------------------------------------------------------------------
# NO_RUST_PROD_UNWRAP
# ---------------------------------------------------------------------------


def test_no_rust_prod_unwrap_flags_production_not_test_tail(tmp_path):
    write_file(
        tmp_path,
        "src/lib.rs",
        "pub fn parse(value: &str) -> u32 {\n"
        "    value.parse::<u32>().unwrap()\n"
        "}\n"
        "\n"
        "#[cfg(test)]\n"
        "mod tests {\n"
        "    #[test]\n"
        "    fn parses() {\n"
        '        let value: u32 = "7".parse().unwrap();\n'
        "        assert_eq!(value, 7);\n"
        "    }\n"
        "}\n",
    )
    report = run_audit(tmp_path)
    assert len(report.findings) == 1
    assert report.findings[0].rule == audit.RULE_RUST_UNWRAP
    assert report.findings[0].line == 2
    assert report.findings[0].context == audit.CONTEXT_PRODUCTION


# ---------------------------------------------------------------------------
# NO_EMOJIS
# ---------------------------------------------------------------------------


def test_no_emojis_flags_emoji_codepoints(tmp_path):
    write_file(tmp_path, "docs/note.md", f"# Note\n\nStatus {EMOJI_FACE} ready\n")
    report = run_audit(tmp_path)
    assert report.critical_findings == 1
    assert report.findings[0].rule == audit.RULE_EMOJIS
    assert "U+1F600" in report.findings[0].message


# ---------------------------------------------------------------------------
# NO_UNBALANCED_FENCES
# ---------------------------------------------------------------------------


def test_no_unbalanced_fences_detects_unclosed_fence(tmp_path):
    write_file(
        tmp_path, "docs/broken.md", f"# Broken\n\n{FENCE}bash\necho hi\n"
    )
    report = run_audit(tmp_path)
    assert [finding.rule for finding in report.findings] == [
        audit.RULE_FENCES
    ]
    assert report.findings[0].line == 3


def test_balanced_markdown_fences_pass(tmp_path):
    write_file(
        tmp_path, "docs/ok.md", f"# OK\n\n{FENCE}bash\necho hi\n{FENCE}\n"
    )
    assert run_audit(tmp_path).findings == ()


# ---------------------------------------------------------------------------
# Deterministic receipt, secret safety, strict promotion, CLI
# ---------------------------------------------------------------------------


def test_audit_sha256_is_deterministic_across_runs(tmp_path):
    write_file(tmp_path, "src/lib.rs", clean_rust())
    write_file(tmp_path, "docs/README.md", clean_markdown())
    first = run_audit(tmp_path)
    second = run_audit(tmp_path)
    assert first.audit_sha256 == second.audit_sha256
    assert len(first.audit_sha256) == 64
    write_file(tmp_path, "src/lib.rs", clean_rust() + "\n// changed\n")
    assert run_audit(tmp_path).audit_sha256 != first.audit_sha256


def test_secret_paths_are_skipped_unread(tmp_path):
    (tmp_path / ".env.py").write_text(
        f'DECOY = "{decoy_endpoint(DECOY_PORTS[0])}"\n', encoding="utf-8"
    )
    (tmp_path / "server.key").write_text("not a real key\n", encoding="utf-8")
    report = run_audit(tmp_path)
    assert report.findings == ()
    assert report.skipped["secret_denied"] == 2
    assert report.files == ()


def test_strict_promotes_test_context_advisories(tmp_path):
    write_file(
        tmp_path,
        "tests/test_guard.py",
        f'DECOY = "{decoy_endpoint(DECOY_PORTS[0])}"\n',
    )
    lenient = run_audit(tmp_path)
    assert lenient.critical_findings == 0
    assert lenient.advisory_findings == 1
    assert lenient.exit_code == audit.EXIT_OK
    strict = run_audit(tmp_path, strict=True)
    assert strict.critical_findings == 1
    assert strict.exit_code == audit.EXIT_FINDINGS
    assert strict.findings[0].severity == audit.SEVERITY_CRITICAL


def test_missing_root_is_an_operational_error(tmp_path, capsys):
    missing = tmp_path / "absent"
    with pytest.raises(audit.AuditError):
        audit.audit_paths([missing])
    assert audit.main(["--roots", str(missing)]) == audit.EXIT_ERROR
    assert "does not exist" in capsys.readouterr().err


def test_cli_json_receipt_and_exit_codes(tmp_path, capsys):
    write_file(tmp_path, "src/lib.rs", clean_rust())
    assert audit.main(["--roots", str(tmp_path), "--json"]) == audit.EXIT_OK
    payload = json.loads(capsys.readouterr().out)
    assert payload["schema_version"] == audit.SCHEMA_VERSION
    assert payload["summary"]["critical_findings"] == 0
    assert len(payload["audit_sha256"]) == 64
    write_file(
        tmp_path,
        "src/bad.rs",
        f'pub const TARGET: &str = "{decoy_endpoint(DECOY_PORTS[1])}";\n',
    )
    assert audit.main(["--roots", str(tmp_path)]) == audit.EXIT_FINDINGS


# ---------------------------------------------------------------------------
# Live self-audit of real Wright OSS sources
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "live_path", (LIVE_FEEDER, LIVE_WIDGET), ids=("feeder", "widget")
)
def test_live_self_audit_passes(live_path):
    if not live_path.is_file():
        pytest.skip("live Wright source tree not present")
    report = audit.audit_paths([live_path])
    assert report.critical_findings == 0, report.findings
    assert report.exit_code == audit.EXIT_OK
