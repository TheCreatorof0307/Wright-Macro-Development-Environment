"""Unit tests for the Wright OSS sovereign chain verifier CLI.

Run from the repository root:

    pytest -v oss-session/tests/test_wright_oss_chain_verify.py

The tests build throwaway Countersign databases and JSONL ledgers under
``tmp_path``; the only live ledger touched is ``~/.qwen/countersign.db``,
opened strictly read-only in the final smoke case. No credential store is
ever read.
"""

import hashlib
import json
import sqlite3
import sys
from pathlib import Path

import pytest

# Under strict file ownership there is no conftest.py, so make the module under
# test importable regardless of the invocation directory.
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

import wright_oss_chain_verify as wcv  # noqa: E402

LIVE_COUNTERSIGN = Path.home() / ".qwen" / "countersign.db"

ENTRIES_DDL = """
CREATE TABLE entries (
    id INTEGER PRIMARY KEY,
    kind TEXT,
    claimant TEXT,
    statement TEXT,
    claim_hash TEXT,
    verdict TEXT,
    reason TEXT,
    ts REAL,
    prev_hash TEXT,
    entry_hash TEXT
)
"""

DEFAULT_KINDS = ("claim", "verdict", "claim", "verdict", "claim")


def entry_hash(index: int) -> str:
    return hashlib.sha256(f"entry-{index}".encode()).hexdigest()


def make_countersign_db(
    path: Path, kinds: tuple[str, ...] | list[str] = DEFAULT_KINDS
) -> Path:
    """Create a chained Countersign-style SQLite ledger at path."""

    connection = sqlite3.connect(path)
    try:
        connection.execute(ENTRIES_DDL)
        prev_hash = wcv.GENESIS_HASH
        for index, kind in enumerate(kinds, start=1):
            current_hash = entry_hash(index)
            connection.execute(
                "INSERT INTO entries (id, kind, claimant, statement, claim_hash, "
                "verdict, reason, ts, prev_hash, entry_hash) "
                "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                (
                    index,
                    kind,
                    "mallard",
                    f"statement {index}",
                    hashlib.sha3_256(f"claim-{index}".encode()).hexdigest(),
                    "verified" if kind == "verdict" else None,
                    "reason",
                    1.0,
                    prev_hash,
                    current_hash,
                ),
            )
            prev_hash = current_hash
        connection.commit()
    finally:
        connection.close()
    return path


def execute(db: Path, sql: str, parameters: tuple[object, ...]) -> None:
    connection = sqlite3.connect(db)
    try:
        connection.execute(sql, parameters)
        connection.commit()
    finally:
        connection.close()


def chain_records(count: int = 4, hash_key: str = "hash") -> list[dict]:
    """Build a seq-numbered, prev_hash-linked JSONL record chain."""

    records: list[dict] = []
    prev_hash: str | None = None
    for index in range(1, count + 1):
        digest = hashlib.sha256(f"record-{index}".encode()).hexdigest()
        record: dict = {"seq": index, hash_key: digest}
        if prev_hash is not None:
            record["prev_hash"] = prev_hash
        records.append(record)
        prev_hash = digest
    return records


def write_jsonl(path: Path, records: list[dict]) -> Path:
    lines = [json.dumps(record) for record in records]
    path.write_text("\n".join(lines) + "\n", encoding="utf-8")
    return path


# ---------------------------------------------------------------------------
# Hash formatting and secret-path denylist
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "value",
    [
        "0" * 64,
        hashlib.sha256(b"x").hexdigest(),
        "A" * 64,
    ],
)
def test_is_hash64_accepts_hex_digests(value: str) -> None:
    assert wcv.is_hash64(value)


@pytest.mark.parametrize(
    "value",
    ["", "abc", "g" * 64, "0" * 63, "0" * 65, None, 123],
)
def test_is_hash64_rejects_malformed_values(value: object) -> None:
    assert not wcv.is_hash64(value)


@pytest.mark.parametrize(
    "name",
    [".env", ".env.local", ".secrets.env", "server.key", "backup.gpg", "id_rsa"],
)
def test_secret_path_denylist_refuses_credentials(name: str) -> None:
    assert wcv.is_secret_path(Path("/tmp/example") / name)


@pytest.mark.parametrize(
    "name", ["countersign.db", "alerts.jsonl", "reactor_receipts.jsonl"]
)
def test_secret_path_denylist_allows_ledgers(name: str) -> None:
    assert not wcv.is_secret_path(Path("/tmp/example") / name)


# ---------------------------------------------------------------------------
# Countersign SQLite ledger
# ---------------------------------------------------------------------------


def test_countersign_valid_db_passes(tmp_path: Path) -> None:
    db = make_countersign_db(tmp_path / "countersign.db")
    report = wcv.verify_countersign(db)

    assert report.valid is True
    assert report.total_entries == 5
    assert report.claims == 3
    assert report.verdicts == 2
    assert report.other_kinds == {}
    assert report.linkage_breaks == ()
    assert report.id_breaks == ()
    assert report.hash_format_errors == ()
    assert report.tail_hash == entry_hash(5)


def test_countersign_db_bytes_bit_identical_before_after(tmp_path: Path) -> None:
    db = make_countersign_db(tmp_path / "countersign.db")
    before = db.read_bytes()
    listing_before = sorted(path.name for path in tmp_path.iterdir())

    report = wcv.verify_countersign(db)
    assert report.valid is True
    assert wcv.main(["--countersign", str(db), "--json"]) == 0

    assert db.read_bytes() == before
    assert sorted(path.name for path in tmp_path.iterdir()) == listing_before


def test_countersign_tampered_prev_hash_reports_exact_break(tmp_path: Path) -> None:
    db = make_countersign_db(tmp_path / "countersign.db")
    execute(db, "UPDATE entries SET prev_hash = ? WHERE id = ?", ("ab" * 32, 3))

    report = wcv.verify_countersign(db)

    assert report.valid is False
    assert report.linkage_breaks == (3,)


def test_countersign_tampered_prev_hash_strict_exit_2(tmp_path: Path) -> None:
    db = make_countersign_db(tmp_path / "countersign.db")
    execute(db, "UPDATE entries SET prev_hash = ? WHERE id = ?", ("ab" * 32, 3))

    assert wcv.main(["--countersign", str(db), "--strict"]) == 2


def test_countersign_tampered_prev_hash_non_strict_exit_2(tmp_path: Path) -> None:
    db = make_countersign_db(tmp_path / "countersign.db")
    execute(db, "UPDATE entries SET prev_hash = ? WHERE id = ?", ("ab" * 32, 3))

    assert wcv.main(["--countersign", str(db)]) == 2


def test_countersign_hash_format_error_detected(tmp_path: Path) -> None:
    db = make_countersign_db(tmp_path / "countersign.db")
    execute(db, "UPDATE entries SET entry_hash = ? WHERE id = ?", ("not-a-hash", 2))

    report = wcv.verify_countersign(db)

    assert report.valid is False
    assert report.hash_format_errors == (2,)
    assert 3 in report.linkage_breaks


def test_countersign_genesis_not_zero_warns_and_strict_fails(tmp_path: Path) -> None:
    db = make_countersign_db(tmp_path / "countersign.db")
    execute(db, "UPDATE entries SET prev_hash = ? WHERE id = ?", ("cd" * 32, 1))

    report = wcv.verify_countersign(db)
    assert report.valid is True
    assert any("genesis" in warning for warning in report.warnings)

    strict_report = wcv.verify_countersign(db, strict=True)
    assert strict_report.valid is False
    assert wcv.main(["--countersign", str(db), "--strict"]) == 2


def test_countersign_empty_db_warns(tmp_path: Path) -> None:
    db = make_countersign_db(tmp_path / "empty.db", kinds=[])

    report = wcv.verify_countersign(db)
    assert report.total_entries == 0
    assert report.tail_hash is None
    assert report.valid is True
    assert any("empty" in warning for warning in report.warnings)
    assert wcv.verify_countersign(db, strict=True).valid is False


def test_countersign_missing_db_exits_1(tmp_path: Path) -> None:
    assert wcv.main(["--countersign", str(tmp_path / "absent.db")]) == 1


def test_countersign_corrupt_db_exits_2(tmp_path: Path) -> None:
    corrupt = tmp_path / "corrupt.db"
    corrupt.write_bytes(b"this is definitely not a sqlite database\n" * 64)

    assert wcv.main(["--countersign", str(corrupt)]) == 2


def test_countersign_flag_without_value_uses_default(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    db = make_countersign_db(tmp_path / "countersign.db")
    monkeypatch.setattr(wcv, "DEFAULT_COUNTERSIGN_DB", db)

    assert wcv.main(["--countersign"]) == 0


# ---------------------------------------------------------------------------
# JSONL hash-chained ledger
# ---------------------------------------------------------------------------


def test_jsonl_valid_hash_chain_passes(tmp_path: Path) -> None:
    records = chain_records(4)
    ledger = write_jsonl(tmp_path / "alerts.jsonl", records)

    report = wcv.verify_jsonl(ledger)

    assert report.valid is True
    assert report.total_records == 4
    assert report.seq_present is True
    assert report.hash_chained is True
    assert report.first_hash == records[0]["hash"]
    assert report.last_hash == records[-1]["hash"]
    assert report.stream_sha256 == hashlib.sha256(ledger.read_bytes()).hexdigest()
    assert wcv.main(["--jsonl", str(ledger)]) == 0


def test_jsonl_corrupt_json_line_fails_closed(tmp_path: Path) -> None:
    lines = [json.dumps(record) for record in chain_records(4)]
    lines[2] = "{definitely not json"
    ledger = tmp_path / "alerts.jsonl"
    ledger.write_text("\n".join(lines) + "\n", encoding="utf-8")

    report = wcv.verify_jsonl(ledger)

    assert report.valid is False
    broken = [issue for issue in report.issues if issue.kind == "json_invalid"]
    assert len(broken) == 1
    assert broken[0].line == 3
    assert wcv.main(["--jsonl", str(ledger)]) == 2


def test_jsonl_sequence_gap_detected(tmp_path: Path) -> None:
    records = chain_records(5)
    records[3]["seq"] = 9
    ledger = write_jsonl(tmp_path / "reactor.jsonl", records)

    report = wcv.verify_jsonl(ledger)

    assert report.valid is False
    gaps = [issue for issue in report.issues if issue.kind == "seq_gap"]
    assert len(gaps) == 1
    assert gaps[0].line == 4


def test_jsonl_broken_prev_hash_detected(tmp_path: Path) -> None:
    records = chain_records(4)
    records[2]["prev_hash"] = "ab" * 32
    ledger = write_jsonl(tmp_path / "evidence.jsonl", records)

    report = wcv.verify_jsonl(ledger)

    assert report.valid is False
    breaks = [issue for issue in report.issues if issue.kind == "linkage_break"]
    assert len(breaks) == 1
    assert breaks[0].line == 3
    assert wcv.main(["--jsonl", str(ledger), "--strict"]) == 2


def test_jsonl_alternate_hash_keys_link(tmp_path: Path) -> None:
    digests = [hashlib.sha256(f"alt-{index}".encode()).hexdigest() for index in range(3)]
    records = [
        {"seq": 1, "sha256": digests[0]},
        {"seq": 2, "prev_hash": digests[0], "entry_hash": digests[1]},
        {"seq": 3, "prev_hash": digests[1], "hash": digests[2]},
    ]
    ledger = write_jsonl(tmp_path / "receipts.jsonl", records)

    report = wcv.verify_jsonl(ledger)

    assert report.valid is True
    assert report.hash_chained is True
    assert report.last_hash == digests[2]


def test_jsonl_unchained_ledger_warns_strict_fails(tmp_path: Path) -> None:
    records = [{"seq": index, "event": f"tick-{index}"} for index in range(1, 4)]
    ledger = write_jsonl(tmp_path / "plain.jsonl", records)

    report = wcv.verify_jsonl(ledger)
    assert report.valid is True
    assert any("prev_hash" in warning for warning in report.warnings)

    assert wcv.main(["--jsonl", str(ledger), "--strict"]) == 2


def test_jsonl_empty_ledger_warns(tmp_path: Path) -> None:
    ledger = tmp_path / "empty.jsonl"
    ledger.write_text("", encoding="utf-8")

    report = wcv.verify_jsonl(ledger)

    assert report.total_records == 0
    assert report.stream_sha256 == hashlib.sha256(b"").hexdigest()
    assert report.valid is True
    assert wcv.verify_jsonl(ledger, strict=True).valid is False


# ---------------------------------------------------------------------------
# Secret-path refusal
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("name", [".env", ".secrets.env", "server.key"])
def test_secret_named_countersign_refused(tmp_path: Path, name: str) -> None:
    secret = tmp_path / name
    secret.write_bytes(b"FAKE_SECRET=1\n")
    before = secret.read_bytes()

    assert wcv.main(["--countersign", str(secret)]) == 2
    assert secret.read_bytes() == before


@pytest.mark.parametrize("name", [".env", ".secrets.env", "backup.gpg"])
def test_secret_named_jsonl_refused(tmp_path: Path, name: str) -> None:
    secret = tmp_path / name
    secret.write_bytes(b'{"seq": 1}\n')
    before = secret.read_bytes()

    assert wcv.main(["--jsonl", str(secret)]) == 2
    assert secret.read_bytes() == before


def test_verify_jsonl_refuses_secret_path_before_opening(tmp_path: Path) -> None:
    with pytest.raises(wcv.SecretPathError):
        wcv.verify_jsonl(tmp_path / ".env")


# ---------------------------------------------------------------------------
# CLI output shapes
# ---------------------------------------------------------------------------


def test_cli_json_output_parses(tmp_path: Path, capsys: pytest.CaptureFixture) -> None:
    db = make_countersign_db(tmp_path / "countersign.db")

    assert wcv.main(["--countersign", str(db), "--json"]) == 0
    payload = json.loads(capsys.readouterr().out)

    assert payload["valid"] is True
    assert payload["format"] == "countersign-sqlite"
    assert payload["total_entries"] == 5


def test_cli_verifies_both_targets(
    tmp_path: Path, capsys: pytest.CaptureFixture
) -> None:
    db = make_countersign_db(tmp_path / "countersign.db")
    ledger = write_jsonl(tmp_path / "reactor.jsonl", chain_records(3))

    argv = ["--countersign", str(db), "--jsonl", str(ledger), "--json"]
    assert wcv.main(argv) == 0
    payload = json.loads(capsys.readouterr().out)

    assert payload["valid"] is True
    assert payload["countersign"]["valid"] is True
    assert payload["jsonl"]["valid"] is True


# ---------------------------------------------------------------------------
# Live read-only smoke
# ---------------------------------------------------------------------------


@pytest.mark.skipif(
    not LIVE_COUNTERSIGN.is_file(), reason="live Countersign ledger is not present"
)
def test_live_countersign_db_read_only_smoke() -> None:
    report = wcv.verify_countersign(LIVE_COUNTERSIGN)

    assert report.total_entries > 0
    assert report.tail_hash is not None
    assert wcv.is_hash64(report.tail_hash)
    assert report.linkage_breaks == ()
    assert report.valid is True
