"""Unit tests for the Wright OSS read-only drift sentinel.

Run from the repository root:

    pytest -v oss-session/tests/test_wright_oss_drift_sentinel.py

Every database fixture is a throwaway SQLite file under ``tmp_path``. The
final smoke case runs the real CLI against the live PolyARCH paths strictly
read-only. No credential store is ever read and no socket is ever opened.
"""

import hashlib
import json
import socket
import sqlite3
import subprocess
import sys
from pathlib import Path

import pytest

# Under strict file ownership there is no conftest.py, so make the module
# under test importable regardless of the invocation directory.
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

import wright_oss_drift_sentinel as sentinel  # noqa: E402

ENTRIES_DDL = (
    "CREATE TABLE entries (id INTEGER PRIMARY KEY, prev_hash TEXT, "
    "entry_hash TEXT)"
)

LEDGER_DDL = (
    "CREATE TABLE ledger_entries (id INTEGER PRIMARY KEY, journal_id INTEGER, "
    "account_no TEXT, entry_date TEXT, description TEXT, debit TEXT, "
    "credit TEXT, reference TEXT, created_at TEXT, voided_at TEXT, "
    "void_reason TEXT)"
)


def sha(text: str) -> str:
    return hashlib.sha256(text.encode()).hexdigest()


def chain_rows(count: int = 3) -> list[tuple[int, str, str]]:
    """Build a well-formed prev_hash -> entry_hash chain."""

    rows = []
    previous = "0" * 64
    for index in range(1, count + 1):
        current = sha(f"entry-{index}")
        rows.append((index, previous, current))
        previous = current
    return rows


def make_staged_tree(tmp_path: Path, files: dict[str, bytes]) -> Path:
    """Create a staged tree plus its sha256sum-style manifest."""

    base = tmp_path / "staged"
    base.mkdir()
    lines = []
    for relpath, content in files.items():
        target = base / relpath
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_bytes(content)
        lines.append(f"{hashlib.sha256(content).hexdigest()}  {relpath}")
    manifest = base / "STAGED.sha256"
    manifest.write_text("\n".join(lines) + "\n", encoding="utf-8")
    return manifest


def make_countersign_db(path: Path, rows: list[tuple]) -> Path:
    connection = sqlite3.connect(path)
    try:
        connection.execute(ENTRIES_DDL)
        connection.executemany(
            "INSERT INTO entries (id, prev_hash, entry_hash) VALUES (?, ?, ?)",
            rows,
        )
        connection.commit()
    finally:
        connection.close()
    return path


def make_konektika_db(
    path: Path,
    stage: int = 12,
    operations: int = 100,
    memories: int = 7,
    connections: int = 9,
    optional: bool = False,
) -> Path:
    connection = sqlite3.connect(path)
    try:
        connection.execute(
            "CREATE TABLE developmental_stage (id INTEGER PRIMARY KEY, "
            "current_stage INTEGER, stage_name TEXT, last_updated TEXT, "
            "operations INTEGER, evidence INTEGER, metadata TEXT)"
        )
        if optional:
            connection.execute(
                "ALTER TABLE developmental_stage ADD COLUMN memories INTEGER"
            )
            connection.execute(
                "ALTER TABLE developmental_stage ADD COLUMN connections INTEGER"
            )
            connection.execute(
                "INSERT INTO developmental_stage (id, current_stage, "
                "stage_name, last_updated, operations, evidence, metadata, "
                "memories, connections) VALUES (1, ?, 'stage', '2026-01-01', "
                "?, 0, NULL, ?, ?)",
                (stage, operations, memories, connections),
            )
        else:
            connection.execute(
                "INSERT INTO developmental_stage (id, current_stage, "
                "stage_name, last_updated, operations, evidence, metadata) "
                "VALUES (1, ?, 'stage', '2026-01-01', ?, 0, NULL)",
                (stage, operations),
            )
        connection.commit()
    finally:
        connection.close()
    return path


def make_bi_db(
    path: Path, lines: list[tuple], with_table: bool = True
) -> Path:
    connection = sqlite3.connect(path)
    try:
        if with_table:
            connection.execute(LEDGER_DDL)
            for journal_id, debit, credit in lines:
                connection.execute(
                    "INSERT INTO ledger_entries (journal_id, account_no, "
                    "entry_date, debit, credit) VALUES (?, '1000', "
                    "'2026-01-01', ?, ?)",
                    (journal_id, debit, credit),
                )
        else:
            connection.execute("CREATE TABLE unrelated (id INTEGER PRIMARY KEY)")
        connection.commit()
    finally:
        connection.close()
    return path


def recompute_sentinel_sha256(report: dict) -> str:
    payload = {
        key: value for key, value in report.items() if key != "sentinel_sha256"
    }
    canonical = json.dumps(
        payload, sort_keys=True, separators=(",", ":"), ensure_ascii=True
    )
    return hashlib.sha256(canonical.encode()).hexdigest()


# ---------------------------------------------------------------------------
# Staged manifests
# ---------------------------------------------------------------------------


def test_manifest_valid_passes(tmp_path):
    manifest = make_staged_tree(
        tmp_path, {"bin/a": b"alpha", "nii/b": b"beta"}
    )
    result = sentinel.verify_staged_manifest("m", manifest)
    assert result.status == sentinel.STATUS_OK
    assert result.detail == "2/2 OK"
    assert result.metrics["mismatched"] == 0


def test_manifest_one_byte_tamper_fails_closed(tmp_path):
    manifest = make_staged_tree(tmp_path, {"bin/a": b"payload"})
    (tmp_path / "staged" / "bin" / "a").write_bytes(b"payloae")
    result = sentinel.verify_staged_manifest("m", manifest)
    assert result.status == sentinel.STATUS_FAIL
    assert result.metrics["mismatched"] == 1
    assert result.metrics["ok"] == 0


def test_manifest_missing_file_fails(tmp_path):
    manifest = make_staged_tree(tmp_path, {"bin/a": b"alpha"})
    (tmp_path / "staged" / "bin" / "a").unlink()
    result = sentinel.verify_staged_manifest("m", manifest)
    assert result.status == sentinel.STATUS_FAIL
    assert result.metrics["missing"] == 1


def test_manifest_malformed_line_fails(tmp_path):
    manifest = make_staged_tree(tmp_path, {"bin/a": b"alpha"})
    with manifest.open("a", encoding="utf-8") as handle:
        handle.write("this is not a sha256sum line\n")
    result = sentinel.verify_staged_manifest("m", manifest)
    assert result.status == sentinel.STATUS_FAIL
    assert result.metrics["malformed_lines"] == 1


def test_manifest_rejects_path_traversal(tmp_path):
    outside = tmp_path / "outside.bin"
    outside.write_bytes(b"escape")
    base = tmp_path / "staged"
    base.mkdir()
    manifest = base / "STAGED.sha256"
    digest = hashlib.sha256(b"escape").hexdigest()
    manifest.write_text(f"{digest}  ../outside.bin\n", encoding="utf-8")
    result = sentinel.verify_staged_manifest("m", manifest)
    assert result.status == sentinel.STATUS_FAIL
    assert result.metrics["malformed_lines"] == 1
    assert result.metrics["entries"] == 0


def test_manifest_absent_skips(tmp_path):
    result = sentinel.verify_staged_manifest("m", tmp_path / "nope.sha256")
    assert result.status == sentinel.STATUS_SKIP


# ---------------------------------------------------------------------------
# Countersign evidence chain
# ---------------------------------------------------------------------------


def test_countersign_valid_chain_passes(tmp_path):
    db = make_countersign_db(tmp_path / "c.db", chain_rows(4))
    result = sentinel.verify_countersign_chain(db)
    assert result.status == sentinel.STATUS_OK
    assert result.metrics["entries"] == 4
    assert result.metrics["chain_breaks"] == 0


def test_countersign_bad_hash_fails_closed(tmp_path):
    rows = chain_rows(3)
    rows[1] = (rows[1][0], rows[1][1], "not-a-64-hex-digest")
    db = make_countersign_db(tmp_path / "c.db", rows)
    result = sentinel.verify_countersign_chain(db)
    assert result.status == sentinel.STATUS_FAIL
    assert result.metrics["bad_entry_hash"] == 1


def test_countersign_chain_break_fails_closed(tmp_path):
    rows = chain_rows(3)
    rows[2] = (rows[2][0], sha("wrong-parent"), rows[2][2])
    db = make_countersign_db(tmp_path / "c.db", rows)
    result = sentinel.verify_countersign_chain(db)
    assert result.status == sentinel.STATUS_FAIL
    assert result.metrics["chain_breaks"] >= 1


def test_countersign_nonmonotonic_ids_detected():
    first, second = sha("one"), sha("two")
    audit = sentinel.audit_chain_rows(
        [(2, "0" * 64, second), (1, second, first)]
    )
    assert audit.id_violations == 1


def test_countersign_empty_prev_on_later_entry_is_break():
    first, second = sha("one"), sha("two")
    audit = sentinel.audit_chain_rows(
        [(1, "0" * 64, first), (2, "", second)]
    )
    assert audit.chain_breaks == 1


def test_countersign_missing_db_skips(tmp_path):
    result = sentinel.verify_countersign_chain(tmp_path / "absent.db")
    assert result.status == sentinel.STATUS_SKIP


# ---------------------------------------------------------------------------
# Read-only SQLite guarantees
# ---------------------------------------------------------------------------


def test_db_connections_use_read_only_uri(tmp_path, monkeypatch):
    # Build the fixtures before installing the spy: the helpers open their own
    # (read-write) connections, and only the sentinel's opens are under test.
    countersign_db = make_countersign_db(tmp_path / "c.db", chain_rows(2))
    konektika_db = make_konektika_db(tmp_path / "k.db")
    bi_db = make_bi_db(tmp_path / "bi.db", [(1, "10.00", "0"), (1, "0", "10.00")])

    calls = []
    real_connect = sqlite3.connect

    def spy(database, *args, **kwargs):
        calls.append((database, kwargs.get("uri", False)))
        return real_connect(database, *args, **kwargs)

    monkeypatch.setattr(sentinel.sqlite3, "connect", spy)
    sentinel.verify_countersign_chain(countersign_db)
    sentinel.verify_konektika_stage(konektika_db)
    sentinel.verify_saasdex_ledger(bi_db)
    assert len(calls) == 3
    for database, uri in calls:
        assert uri is True
        assert str(database).startswith("file:")
        assert str(database).endswith("?mode=ro")


def test_open_ro_rejects_writes(tmp_path):
    db = make_countersign_db(tmp_path / "c.db", chain_rows(1))
    connection = sentinel.open_ro(db)
    try:
        assert connection.execute("PRAGMA query_only").fetchone()[0] == 1
        with pytest.raises(sqlite3.OperationalError):
            connection.execute("CREATE TABLE forbidden (x)")
    finally:
        connection.close()


# ---------------------------------------------------------------------------
# Konektika developmental stage
# ---------------------------------------------------------------------------


def test_konektika_stage_passes_with_optional_columns(tmp_path):
    db = make_konektika_db(tmp_path / "k.db", optional=True)
    result = sentinel.verify_konektika_stage(db)
    assert result.status == sentinel.STATUS_OK
    assert result.metrics["absent_optional_columns"] == []
    assert result.metrics["negative_values"] == 0


def test_konektika_stage_reports_absent_optional_columns(tmp_path):
    db = make_konektika_db(tmp_path / "k.db", optional=False)
    result = sentinel.verify_konektika_stage(db)
    assert result.status == sentinel.STATUS_OK
    assert result.metrics["absent_optional_columns"] == [
        "memories",
        "connections",
    ]


def test_konektika_negative_operations_fails(tmp_path):
    db = make_konektika_db(tmp_path / "k.db", operations=-1)
    result = sentinel.verify_konektika_stage(db)
    assert result.status == sentinel.STATUS_FAIL
    assert result.metrics["negative_values"] == 1


def test_konektika_negative_memories_fails(tmp_path):
    db = make_konektika_db(tmp_path / "k.db", memories=-5, optional=True)
    result = sentinel.verify_konektika_stage(db)
    assert result.status == sentinel.STATUS_FAIL
    assert result.metrics["negative_values"] == 1


def test_konektika_missing_db_skips(tmp_path):
    result = sentinel.verify_konektika_stage(tmp_path / "absent.db")
    assert result.status == sentinel.STATUS_SKIP


# ---------------------------------------------------------------------------
# SaaS.Dex fixed-point ledger parity
# ---------------------------------------------------------------------------


def test_bi_balanced_ledger_passes(tmp_path):
    db = make_bi_db(
        tmp_path / "bi.db",
        [
            (1, "100.00", "0"),
            (1, "0", "100.00"),
            (2, "250.50", "0"),
            (2, "0", "250.50"),
        ],
    )
    result = sentinel.verify_saasdex_ledger(db)
    assert result.status == sentinel.STATUS_OK
    assert result.metrics["journals"] == 2
    assert result.metrics["balanced"] == 2
    assert result.metrics["worst_delta"] == "0"
    assert result.metrics["total_debit"] == "350.50"


def test_bi_one_centavo_drift_fails_closed(tmp_path):
    db = make_bi_db(
        tmp_path / "bi.db", [(1, "100.00", "0"), (1, "0", "99.99")]
    )
    result = sentinel.verify_saasdex_ledger(db)
    assert result.status == sentinel.STATUS_FAIL
    assert result.metrics["unbalanced"] == 1
    assert result.metrics["worst_delta"] == "0.01"


def test_bi_sub_centavo_drift_fails_closed(tmp_path):
    db = make_bi_db(
        tmp_path / "bi.db", [(1, "100.005", "0"), (1, "0", "100.005")]
    )
    result = sentinel.verify_saasdex_ledger(db)
    assert result.status == sentinel.STATUS_FAIL
    assert result.metrics["sub_centavo_amounts"] == 2


def test_bi_voided_lines_are_ignored(tmp_path):
    db = make_bi_db(
        tmp_path / "bi.db",
        [(1, "100.00", "0"), (1, "0", "100.00"), (2, "7.00", "0")],
    )
    connection = sqlite3.connect(db)
    try:
        connection.execute(
            "UPDATE ledger_entries SET voided_at = '2026-01-02' WHERE id = 3"
        )
        connection.commit()
    finally:
        connection.close()
    result = sentinel.verify_saasdex_ledger(db)
    assert result.status == sentinel.STATUS_OK
    assert result.metrics["voided_lines"] == 1
    assert result.metrics["journals"] == 1


def test_bi_missing_db_skips(tmp_path):
    result = sentinel.verify_saasdex_ledger(tmp_path / "absent.db")
    assert result.status == sentinel.STATUS_SKIP


def test_bi_missing_table_skips(tmp_path):
    db = make_bi_db(tmp_path / "bi.db", [], with_table=False)
    result = sentinel.verify_saasdex_ledger(db)
    assert result.status == sentinel.STATUS_SKIP


# ---------------------------------------------------------------------------
# Report determinism, exit codes and CLI
# ---------------------------------------------------------------------------


def test_sentinel_sha256_is_deterministic(tmp_path):
    manifest = make_staged_tree(tmp_path, {"bin/a": b"alpha"})
    countersign = make_countersign_db(tmp_path / "c.db", chain_rows(3))
    konektika = make_konektika_db(tmp_path / "k.db")
    bi = make_bi_db(tmp_path / "bi.db", [(1, "10.00", "0"), (1, "0", "10.00")])
    argv = [
        "--tensa-manifest", str(manifest),
        "--dropins-manifest", str(manifest),
        "--countersign-db", str(countersign),
        "--konektika-db", str(konektika),
        "--saasdex-db", str(bi),
    ]
    args = sentinel.build_parser().parse_args(argv)
    first = sentinel.build_report(sentinel.run_checks(args))
    second = sentinel.build_report(sentinel.run_checks(args))
    assert first["sentinel_sha256"] == second["sentinel_sha256"]
    assert first["sentinel_sha256"] == recompute_sentinel_sha256(first)


def test_sentinel_sha256_changes_with_payload(tmp_path):
    manifest = make_staged_tree(tmp_path, {"bin/a": b"alpha"})
    good = sentinel.verify_staged_manifest("m", manifest)
    (tmp_path / "staged" / "bin" / "a").write_bytes(b"beta")
    bad = sentinel.verify_staged_manifest("m", manifest)
    good_hash = sentinel.build_report([good])["sentinel_sha256"]
    bad_hash = sentinel.build_report([bad])["sentinel_sha256"]
    assert good_hash != bad_hash


def test_json_report_has_five_checks_and_round_trips(tmp_path):
    manifest = make_staged_tree(tmp_path, {"bin/a": b"alpha"})
    results = [
        sentinel.verify_staged_manifest(sentinel.CHECK_TENSA_MANIFEST, manifest),
        sentinel.verify_staged_manifest(
            sentinel.CHECK_KONEKTIKA_DROPINS, manifest
        ),
        sentinel.verify_countersign_chain(
            make_countersign_db(tmp_path / "c.db", chain_rows(2))
        ),
        sentinel.verify_konektika_stage(make_konektika_db(tmp_path / "k.db")),
        sentinel.verify_saasdex_ledger(
            make_bi_db(
                tmp_path / "bi.db", [(1, "1.00", "0"), (1, "0", "1.00")]
            )
        ),
    ]
    report = sentinel.build_report(results)
    decoded = json.loads(json.dumps(report))
    assert len(decoded["checks"]) == 5
    assert decoded["summary"]["checks"] == 5
    assert len(decoded["sentinel_sha256"]) == 64


def test_strict_exit_codes():
    failure = sentinel.CheckResult("x", sentinel.STATUS_FAIL, "broken")
    success = sentinel.CheckResult("x", sentinel.STATUS_OK, "fine")
    assert sentinel.exit_code([success], strict=False) == 0
    assert sentinel.exit_code([failure], strict=False) == 1
    assert sentinel.exit_code([failure], strict=True) == 2
    assert sentinel.exit_code([success], strict=True) == 0


def test_cli_json_and_strict_exit(tmp_path, capsys):
    manifest = make_staged_tree(tmp_path, {"bin/a": b"alpha"})
    countersign = make_countersign_db(tmp_path / "c.db", chain_rows(2))
    konektika = make_konektika_db(tmp_path / "k.db")
    bi = make_bi_db(tmp_path / "bi.db", [(1, "5.00", "0"), (1, "0", "5.00")])
    base_argv = [
        "--tensa-manifest", str(manifest),
        "--dropins-manifest", str(manifest),
        "--countersign-db", str(countersign),
        "--konektika-db", str(konektika),
        "--saasdex-db", str(bi),
        "--json",
    ]
    assert sentinel.main(base_argv) == 0
    report = json.loads(capsys.readouterr().out)
    assert report["summary"]["failed"] == 0
    assert report["sentinel_sha256"] == recompute_sentinel_sha256(report)

    (tmp_path / "staged" / "bin" / "a").write_bytes(b"tampered")
    assert sentinel.main(base_argv) == 1
    capsys.readouterr()
    assert sentinel.main(base_argv + ["--strict"]) == 2
    capsys.readouterr()


def test_no_sockets_opened(monkeypatch):
    def forbidden(*args, **kwargs):
        raise AssertionError("a socket was opened")

    monkeypatch.setattr(socket, "socket", forbidden)
    monkeypatch.setattr(socket, "create_connection", forbidden)
    args = sentinel.build_parser().parse_args([])
    results = sentinel.run_checks(args)
    assert len(results) == 5
    assert all(
        result.status in {sentinel.STATUS_OK, sentinel.STATUS_FAIL, sentinel.STATUS_SKIP}
        for result in results
    )


def test_live_read_only_smoke():
    script = Path(sentinel.__file__).resolve()
    completed = subprocess.run(
        [sys.executable, str(script), "--json"],
        capture_output=True,
        text=True,
        timeout=300,
        check=False,
    )
    assert completed.returncode in (0, 1, 2), completed.stderr
    report = json.loads(completed.stdout)
    names = [check["name"] for check in report["checks"]]
    assert names == [
        sentinel.CHECK_TENSA_MANIFEST,
        sentinel.CHECK_KONEKTIKA_DROPINS,
        sentinel.CHECK_COUNTERSIGN_CHAIN,
        sentinel.CHECK_KONEKTIKA_STAGE,
        sentinel.CHECK_SAASDEX_LEDGER,
    ]
    assert report["sentinel_sha256"] == recompute_sentinel_sha256(report)
