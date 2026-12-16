"""Unit tests for the Wright OSS Sovereignty & Institutional Compliance Gate.

Every invariant is exercised with a synthetic violating fixture that must
fail closed, a blocklist/comment immunity fixture that must not become a
false positive, and a live run over the Wright SDE checkout that must pass
with exit code 0. Secret-file skipping and the deterministic gate_sha256
receipt are covered explicitly.
"""

from __future__ import annotations

import json
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

import wright_oss_sovereignty_gate as gate  # noqa: E402

LIVE_ROOT = Path(__file__).resolve().parents[2]

CLEAN_RUST = """#![forbid(unsafe_code)]

pub fn add(a: u64, b: u64) -> u64 {
    a + b
}
"""

CLEAN_PYTHON = '''"""Clean fixture module."""


def add(a: int, b: int) -> int:
    return a + b
'''

UNSAFE_RUST = """#![forbid(unsafe_code)]

pub fn read(pointer: *const u8) -> u8 {
    unsafe { *pointer }
}
"""

UNSAFE_TEST_TAIL_RUST = """#![forbid(unsafe_code)]

pub fn add(a: u64, b: u64) -> u64 {
    a + b
}

#[cfg(test)]
mod tests {
    #[test]
    fn reads() {
        unsafe { std::ptr::read(std::ptr::null()) };
    }
}
"""

UNSAFE_STRING_RUST = """#![forbid(unsafe_code)]

pub const DOC: &str = "never write unsafe { code } in a module";
"""

UNSAFE_WITHOUT_FORBID_RUST = """pub fn read(pointer: *const u8) -> u8 {
    unsafe { *pointer }
}
"""

EXTERNAL_LLM_RUST = """pub fn leak() -> &'static str {
    "https://api.openai.com/v1/chat/completions"
}
"""

NIM_CONNECT_RUST = """use std::net::TcpStream;

pub fn dial() {
    let _ = TcpStream::connect("127.0.0.1:8030");
}
"""

BLOCKLIST_IMMUNITY_RUST = """const FORBIDDEN_NIM_ENDPOINTS: [&str; 2] = [
    "api.openai.com",
    ":8030",
];
const HONEYPOT_PORTS: [u16; 2] = [2222, 5433];
const BLOCKED_DESTRUCTIVE_MARKERS: [&str; 2] = ["rm -rf", "rm -fr"];

// Never dial api.openai.com:8030, the decoy honeypots, or run rm -rf.
pub fn noop() {}
"""

LOWERCASE_BLOCKED_VARIABLE_RUST = """pub fn dial() {
    let blocked_url = "https://api.openai.com/v1/chat";
    let _ = blocked_url;
}
"""

HONEYPOT_RUST = """pub fn dial_decoy() {
    let address = "127.0.0.1:5433";
    let _ = address;
}
"""

KONEKTIKA_WRITE_RUST = """pub fn mutate(connection: &Connection) {
    connection.execute("DELETE FROM developmental_stage WHERE id = 1", []);
}
"""

KONEKTIKA_SELECT_RUST = """pub fn inspect(connection: &Connection) {
    connection.execute("SELECT * FROM developmental_stage ORDER BY id DESC", []);
}
"""

KONEKTIKA_BLOCKLIST_RUST = """const FORBIDDEN_SQLITE_MUTATIONS: [&str; 3] =
    ["INSERT INTO", "UPDATE developmental_stage", "DELETE FROM"];
"""

SAASDEX_MUTATION_PYTHON = '''from pathlib import Path


def rewrite():
    Path("/home/example/Account- SaaS Dex/ledger.db").write_text("x")
'''

SAASDEX_READ_ONLY_PYTHON = '''ARTIFACTS = (
    ("saas_dex_mcp.py", "/home/example/Account- SaaS Dex/enterprise/saas_dex_mcp.py"),
)
'''

EMOJI_RUST = """// deployment status: \u2705
pub fn noop() {}
"""

RM_RF_PYTHON = '''import os


def purge(path):
    os.system("rm -rf " + path)
'''

RM_RF_BLOCKLIST_RUST = """const BLOCKED_DESTRUCTIVE_MARKERS: [&str; 2] = ["rm -rf", "rm -fr"];
"""

COMMENT_IMMUNITY_RUST = """// api.openai.com:8030 and rm -rf are permanently excluded from this module.
pub fn noop() {}
"""

COMMENT_IMMUNITY_PYTHON = '''# api.openai.com:8030 and rm -rf are permanently excluded from this module.
def noop():
    return 1
'''

DOCSTRING_IMMUNITY_PYTHON = '''"""Module documentation: api.openai.com and rm -rf are forbidden."""


def ok():
    """Documented only: DELETE FROM developmental_stage is never executed."""
    return 1
'''

TRIPLE_QUOTED_SQL_PYTHON = '''
def mutate(connection):
    connection.execute("""
        DELETE FROM developmental_stage WHERE id = 1
    """)
'''

SELF_TEST_CONTEXT_PYTHON = '''def run_self_test():
    response = guest.request("PING", b"route to 127.0.0.1:8030 now")
    return response
'''

NON_TEST_CONTEXT_PYTHON = '''def dial():
    response = guest.request("PING", b"route to 127.0.0.1:8030 now")
    return response
'''

KONEKTIKA_ADJACENT_MUTATION_PYTHON = '''import sqlite3

connection = sqlite3.connect("/home/kira0/.qwen/konektika.db")
connection.execute("INSERT INTO memories VALUES (1)")
'''

KONEKTIKA_FAR_MARKER_PYTHON = '''DB_PATH = "/home/kira0/.qwen/konektika.db"
# padding line one
# padding line two
# padding line three
connection.execute("INSERT INTO memories VALUES (1)")
'''

SAASDEX_ADJACENT_MUTATION_PYTHON = '''from pathlib import Path

target = Path("/home/example/Account- SaaS Dex/invoice.py")
target.write_text("mutated")
'''

RM_RF_ARGV_PYTHON = '''import subprocess

subprocess.run(["rm", "-rf", "/tmp/example"], check=False)
'''


def _make_root(
    tmp_path: Path,
    rust_files: dict[str, str] | None = None,
    python_files: dict[str, str] | None = None,
) -> Path:
    root = tmp_path / "repo"
    rust_dir = root / "crates" / "wright-kerneld" / "src"
    python_dir = root / "oss-session"
    rust_dir.mkdir(parents=True)
    python_dir.mkdir(parents=True)
    for name, text in (rust_files or {}).items():
        (rust_dir / name).write_text(text, encoding="utf-8")
    for name, text in (python_files or {}).items():
        (python_dir / name).write_text(text, encoding="utf-8")
    return root


def _report(
    tmp_path: Path,
    rust_files: dict[str, str] | None = None,
    python_files: dict[str, str] | None = None,
) -> gate.GateReport:
    return gate.run_gate(_make_root(tmp_path, rust_files, python_files))


def _violations(report: gate.GateReport, rule_id: str) -> tuple[gate.Violation, ...]:
    verdict = next(
        verdict for verdict in report.verdicts if verdict.rule_id == rule_id
    )
    return verdict.violations


def test_rules_catalog_has_seven_invariants() -> None:
    assert len(gate.RULES) == 7
    assert {spec.rule_id for spec in gate.RULES} == set(gate.CHECKERS)


def test_clean_tree_passes(tmp_path: Path) -> None:
    report = _report(
        tmp_path,
        rust_files={"oss_fixture.rs": CLEAN_RUST},
        python_files={"wright_oss_fixture.py": CLEAN_PYTHON},
    )
    assert report.passed is True
    assert report.exit_code == 0
    assert len(report.files) == 2
    assert all(verdict.passed for verdict in report.verdicts)


def test_rule_forbid_unsafe_fails_closed(tmp_path: Path) -> None:
    report = _report(tmp_path, rust_files={"oss_unsafe.rs": UNSAFE_RUST})
    violations = _violations(report, "NO_FORBID_UNSAFE_VIOLATION")
    assert report.exit_code == 2
    assert len(violations) == 1
    assert violations[0].line == 4


def test_rule_forbid_unsafe_ignores_test_module(tmp_path: Path) -> None:
    report = _report(
        tmp_path, rust_files={"oss_unsafe_tests.rs": UNSAFE_TEST_TAIL_RUST}
    )
    assert _violations(report, "NO_FORBID_UNSAFE_VIOLATION") == ()
    assert report.exit_code == 0


def test_rule_forbid_unsafe_ignores_string_literal(tmp_path: Path) -> None:
    report = _report(
        tmp_path, rust_files={"oss_unsafe_string.rs": UNSAFE_STRING_RUST}
    )
    assert _violations(report, "NO_FORBID_UNSAFE_VIOLATION") == ()


def test_rule_forbid_unsafe_not_applied_without_attribute(tmp_path: Path) -> None:
    report = _report(
        tmp_path, rust_files={"oss_unsafe_free.rs": UNSAFE_WITHOUT_FORBID_RUST}
    )
    assert _violations(report, "NO_FORBID_UNSAFE_VIOLATION") == ()


def test_rule_external_llm_host_fails_closed(tmp_path: Path) -> None:
    report = _report(tmp_path, rust_files={"oss_llm.rs": EXTERNAL_LLM_RUST})
    violations = _violations(report, "NO_EXTERNAL_LLM_CALLS")
    assert report.exit_code == 2
    assert len(violations) == 1
    assert violations[0].line == 2


def test_rule_nim_port_connect_fails_closed(tmp_path: Path) -> None:
    report = _report(tmp_path, rust_files={"oss_nim.rs": NIM_CONNECT_RUST})
    assert len(_violations(report, "NO_EXTERNAL_LLM_CALLS")) == 1


def test_rule_external_llm_blocklist_immunity(tmp_path: Path) -> None:
    report = _report(
        tmp_path, rust_files={"oss_blocklist.rs": BLOCKLIST_IMMUNITY_RUST}
    )
    assert _violations(report, "NO_EXTERNAL_LLM_CALLS") == ()
    assert _violations(report, "NO_HONEYPOT_CONNECT") == ()
    assert _violations(report, "NO_UNBOUNDED_RM_RF") == ()
    assert report.exit_code == 0


def test_rule_lowercase_blocked_variable_is_not_immune(tmp_path: Path) -> None:
    report = _report(
        tmp_path,
        rust_files={"oss_lowercase.rs": LOWERCASE_BLOCKED_VARIABLE_RUST},
    )
    assert len(_violations(report, "NO_EXTERNAL_LLM_CALLS")) == 1


def test_rule_honeypot_port_fails_closed(tmp_path: Path) -> None:
    report = _report(tmp_path, rust_files={"oss_decoy.rs": HONEYPOT_RUST})
    violations = _violations(report, "NO_HONEYPOT_CONNECT")
    assert report.exit_code == 2
    assert len(violations) == 1
    assert violations[0].line == 2


def test_rule_honeypot_blocklist_immunity(tmp_path: Path) -> None:
    report = _report(
        tmp_path, rust_files={"oss_honeypot.rs": BLOCKLIST_IMMUNITY_RUST}
    )
    assert _violations(report, "NO_HONEYPOT_CONNECT") == ()


def test_rule_konektika_db_write_fails_closed(tmp_path: Path) -> None:
    report = _report(
        tmp_path, rust_files={"oss_db_write.rs": KONEKTIKA_WRITE_RUST}
    )
    violations = _violations(report, "NO_RAW_KONEKTIKA_DB_WRITE")
    assert report.exit_code == 2
    assert len(violations) == 1
    assert violations[0].line == 2


def test_rule_konektika_db_select_is_read_only_allowed(tmp_path: Path) -> None:
    report = _report(
        tmp_path, rust_files={"oss_db_read.rs": KONEKTIKA_SELECT_RUST}
    )
    assert _violations(report, "NO_RAW_KONEKTIKA_DB_WRITE") == ()
    assert report.exit_code == 0


def test_rule_konektika_db_blocklist_immunity(tmp_path: Path) -> None:
    report = _report(
        tmp_path, rust_files={"oss_db_blocklist.rs": KONEKTIKA_BLOCKLIST_RUST}
    )
    assert _violations(report, "NO_RAW_KONEKTIKA_DB_WRITE") == ()


def test_rule_konektika_db_adjacent_connection_write_fails(tmp_path: Path) -> None:
    report = _report(
        tmp_path,
        python_files={"wright_oss_db.py": KONEKTIKA_ADJACENT_MUTATION_PYTHON},
    )
    violations = _violations(report, "NO_RAW_KONEKTIKA_DB_WRITE")
    assert report.exit_code == 2
    assert len(violations) == 1
    assert violations[0].line == 4


def test_rule_konektika_db_far_marker_is_bounded(tmp_path: Path) -> None:
    report = _report(
        tmp_path, python_files={"wright_oss_far.py": KONEKTIKA_FAR_MARKER_PYTHON}
    )
    assert _violations(report, "NO_RAW_KONEKTIKA_DB_WRITE") == ()


def test_rule_saasdex_mutation_fails_closed(tmp_path: Path) -> None:
    report = _report(
        tmp_path, python_files={"wright_oss_bridge.py": SAASDEX_MUTATION_PYTHON}
    )
    violations = _violations(report, "NO_SAASDEX_WHITE_GLOVE_MUTATION")
    assert report.exit_code == 2
    assert len(violations) == 1
    assert violations[0].line == 5


def test_rule_saasdex_read_only_reference_allowed(tmp_path: Path) -> None:
    report = _report(
        tmp_path,
        python_files={"wright_oss_manifest.py": SAASDEX_READ_ONLY_PYTHON},
    )
    assert _violations(report, "NO_SAASDEX_WHITE_GLOVE_MUTATION") == ()
    assert report.exit_code == 0


def test_rule_saasdex_adjacent_write_fails(tmp_path: Path) -> None:
    report = _report(
        tmp_path,
        python_files={"wright_oss_invoice.py": SAASDEX_ADJACENT_MUTATION_PYTHON},
    )
    violations = _violations(report, "NO_SAASDEX_WHITE_GLOVE_MUTATION")
    assert report.exit_code == 2
    assert len(violations) == 1
    assert violations[0].line == 3


def test_rule_emoji_fails_closed_even_in_comment(tmp_path: Path) -> None:
    report = _report(tmp_path, rust_files={"oss_emoji.rs": EMOJI_RUST})
    violations = _violations(report, "NO_EMOJI_IN_PRODUCTION")
    assert report.exit_code == 2
    assert len(violations) == 1
    assert violations[0].line == 1
    assert violations[0].excerpt.isascii()


def test_rule_rm_rf_fails_closed(tmp_path: Path) -> None:
    report = _report(
        tmp_path, python_files={"wright_oss_cleanup.py": RM_RF_PYTHON}
    )
    violations = _violations(report, "NO_UNBOUNDED_RM_RF")
    assert report.exit_code == 2
    assert len(violations) == 1
    assert violations[0].line == 5


def test_rule_rm_rf_blocklist_immunity(tmp_path: Path) -> None:
    report = _report(
        tmp_path, rust_files={"oss_rm_blocklist.rs": RM_RF_BLOCKLIST_RUST}
    )
    assert _violations(report, "NO_UNBOUNDED_RM_RF") == ()


def test_rule_rm_rf_argv_list_fails(tmp_path: Path) -> None:
    report = _report(
        tmp_path, python_files={"wright_oss_purge.py": RM_RF_ARGV_PYTHON}
    )
    violations = _violations(report, "NO_UNBOUNDED_RM_RF")
    assert report.exit_code == 2
    assert len(violations) == 1
    assert violations[0].line == 3


def test_comment_immunity_for_literals(tmp_path: Path) -> None:
    report = _report(
        tmp_path,
        rust_files={"oss_comment.rs": COMMENT_IMMUNITY_RUST},
        python_files={"wright_oss_comment.py": COMMENT_IMMUNITY_PYTHON},
    )
    for rule in (
        "NO_EXTERNAL_LLM_CALLS",
        "NO_HONEYPOT_CONNECT",
        "NO_UNBOUNDED_RM_RF",
    ):
        assert _violations(report, rule) == ()
    assert report.exit_code == 0


def test_secret_files_are_never_read(tmp_path: Path) -> None:
    root = _make_root(tmp_path, rust_files={"oss_fixture.rs": CLEAN_RUST})
    secret_python = root / "oss-session" / "wright_oss_passwords.py"
    secret_python.write_bytes(b"\xff\xfe DELETE FROM developmental_stage")
    secret_env = root / "oss-session" / ".env"
    secret_env.write_text("API_KEY=never-read", encoding="utf-8")
    report = gate.run_gate(root)
    scanned = {entry.path for entry in report.files}
    assert report.exit_code == 0
    assert scanned == {"crates/wright-kerneld/src/oss_fixture.rs"}
    assert "oss-session/wright_oss_passwords.py" not in scanned
    assert "oss-session/.env" not in scanned


def test_secret_path_classifier() -> None:
    assert gate.is_secret_path(Path(".env"))
    assert gate.is_secret_path(Path(".secrets.env"))
    assert gate.is_secret_path(Path(".npmrc"))
    assert gate.is_secret_path(Path("server.key"))
    assert gate.is_secret_path(Path("credentials.gpg"))
    assert gate.is_secret_path(Path("certificate.pem"))
    assert gate.is_secret_path(Path("USB_PASSWORDS.txt"))
    assert gate.is_secret_path(Path("wright_oss_passwords.py"))
    assert not gate.is_secret_path(Path("wright_oss_sovereignty_gate.py"))


def test_gate_sha256_is_deterministic(tmp_path: Path) -> None:
    root = _make_root(
        tmp_path,
        rust_files={"oss_fixture.rs": CLEAN_RUST},
        python_files={"wright_oss_fixture.py": CLEAN_PYTHON},
    )
    first = gate.run_gate(root)
    second = gate.run_gate(root)
    assert first.gate_sha256 == second.gate_sha256
    assert gate.to_json(first) == gate.to_json(second)


def test_gate_sha256_changes_with_source_content(tmp_path: Path) -> None:
    root = _make_root(tmp_path, rust_files={"oss_fixture.rs": CLEAN_RUST})
    before = gate.run_gate(root).gate_sha256
    target = root / "crates" / "wright-kerneld" / "src" / "oss_fixture.rs"
    target.write_text(CLEAN_RUST + "\n// changed\n", encoding="utf-8")
    after = gate.run_gate(root).gate_sha256
    assert before != after


def test_json_receipt_round_trip(tmp_path: Path) -> None:
    report = _report(tmp_path, rust_files={"oss_fixture.rs": CLEAN_RUST})
    payload = json.loads(gate.to_json(report))
    assert payload["gate_sha256"] == report.gate_sha256
    assert payload["passed"] is True
    assert payload["exit_code"] == 0
    assert len(payload["invariants"]) == 7
    assert payload["files"][0]["path"] == "crates/wright-kerneld/src/oss_fixture.rs"


def test_cli_exit_codes(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    root = _make_root(tmp_path, rust_files={"oss_fixture.rs": CLEAN_RUST})
    assert gate.main(["--root", str(root), "--json"]) == 0
    output = json.loads(capsys.readouterr().out)
    assert output["exit_code"] == 0
    bad_root = _make_root(
        tmp_path / "bad", rust_files={"oss_llm.rs": EXTERNAL_LLM_RUST}
    )
    assert gate.main(["--root", str(bad_root)]) == 2


def test_table_render_is_ascii(tmp_path: Path) -> None:
    table = gate.render_table(
        _report(tmp_path, rust_files={"oss_fixture.rs": CLEAN_RUST})
    )
    assert table.isascii()
    assert "gate_sha256:" in table
    assert "result: PASS (exit 0)" in table


def test_missing_root_fails_closed(tmp_path: Path) -> None:
    missing = tmp_path / "absent"
    with pytest.raises(gate.GateError):
        gate.run_gate(missing)
    assert gate.main(["--root", str(missing)]) == 2


def test_empty_root_fails_closed(tmp_path: Path) -> None:
    root = _make_root(tmp_path)
    with pytest.raises(gate.GateError):
        gate.run_gate(root)
    assert gate.main(["--root", str(root)]) == 2


def test_python_docstring_immunity(tmp_path: Path) -> None:
    report = _report(
        tmp_path, python_files={"wright_oss_docs.py": DOCSTRING_IMMUNITY_PYTHON}
    )
    for rule in (
        "NO_EXTERNAL_LLM_CALLS",
        "NO_RAW_KONEKTIKA_DB_WRITE",
        "NO_UNBOUNDED_RM_RF",
    ):
        assert _violations(report, rule) == ()
    assert report.exit_code == 0


def test_python_triple_quoted_sql_data_is_scanned(tmp_path: Path) -> None:
    report = _report(
        tmp_path, python_files={"wright_oss_sql.py": TRIPLE_QUOTED_SQL_PYTHON}
    )
    violations = _violations(report, "NO_RAW_KONEKTIKA_DB_WRITE")
    assert report.exit_code == 2
    assert len(violations) == 1
    assert violations[0].line == 4


def test_python_self_test_context_is_excluded(tmp_path: Path) -> None:
    report = _report(
        tmp_path, python_files={"wright_oss_selfcheck.py": SELF_TEST_CONTEXT_PYTHON}
    )
    assert _violations(report, "NO_EXTERNAL_LLM_CALLS") == ()


def test_python_non_test_function_payload_fails(tmp_path: Path) -> None:
    report = _report(
        tmp_path, python_files={"wright_oss_dial.py": NON_TEST_CONTEXT_PYTHON}
    )
    assert len(_violations(report, "NO_EXTERNAL_LLM_CALLS")) == 1


@pytest.mark.skipif(not LIVE_ROOT.is_dir(), reason="Wright SDE checkout is absent")
def test_live_wright_sde_tree_passes() -> None:
    report = gate.run_gate(LIVE_ROOT)
    failures = [
        (verdict.rule_id, violation.path, violation.line, violation.excerpt)
        for verdict in report.verdicts
        for violation in verdict.violations
    ]
    assert report.exit_code == 0, failures
    assert report.passed is True
    assert len(report.files) > 0
