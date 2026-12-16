#!/usr/bin/env python3
"""Sovereign flight-recorder and hash-chain audit verifier for Wright OSS.

Verifies two read-only audit-ledger formats:

- Countersign SQLite ledger (``--countersign``): walks the ``entries`` table
  in ``id ASC`` order, enforcing strict id monotonicity, ``prev_hash`` ->
  ``entry_hash`` linkage and 64-hex digest formatting.
- Generic JSONL hash-chained ledger (``--jsonl``): every non-blank line must
  be a JSON object; optional ``seq`` values must be contiguous and strictly
  increasing; optional ``prev_hash`` fields must link to the previous
  record's ``hash`` / ``entry_hash`` / ``sha256``; the exact SHA-256 of the
  raw byte stream is reported.

Security invariants
-------------------
- Read-only: the SQLite ledger is opened as ``file:<encoded>?mode=ro`` with
  ``PRAGMA query_only=ON``; nothing is ever written back.
- No network: no socket is ever created.
- Secret-safe: credential-pattern paths are refused before being opened.

Operator: M. Host: PolyARCH.
"""

import argparse
import hashlib
import json
import sqlite3
import sys
from dataclasses import dataclass
from pathlib import Path

PROG = "wright_oss_chain_verify.py"
SCHEMA_VERSION = "wright-oss-chain-verify-v1"

DEFAULT_COUNTERSIGN_DB = Path.home() / ".qwen" / "countersign.db"
GENESIS_HASH = "0" * 64
HASH_KEYS = ("hash", "entry_hash", "sha256")
HEX_DIGITS = frozenset("0123456789abcdefABCDEF")

EXIT_OK = 0
EXIT_ERROR = 1
EXIT_INVALID = 2

SECRET_EXACT_NAMES = frozenset(
    {
        ".env",
        ".secrets.env",
        ".redis_password",
        ".konektika_db_env",
        ".tensa_env",
        ".npmrc",
        ".autonomous_secret.key",
        "usb_passwords.txt",
        "tensa_config.json.gpg",
        "id_rsa",
        "id_dsa",
        "id_ecdsa",
        "id_ed25519",
    }
)

SECRET_SUFFIXES = (
    ".env",
    ".key",
    ".gpg",
    ".pem",
    ".p12",
    ".pfx",
    ".jks",
    ".keystore",
    ".secret",
    ".secrets",
)


class ChainVerifyError(ValueError):
    """An audit ledger is unreadable, malformed, or structurally unsupported."""


class SecretPathError(ValueError):
    """A credential-like path was about to be opened."""


@dataclass(frozen=True, slots=True)
class Issue:
    """One structural defect found while walking a ledger."""

    kind: str
    line: int | None
    detail: str

    def to_dict(self) -> dict[str, object]:
        return {"kind": self.kind, "line": self.line, "detail": self.detail}


@dataclass(frozen=True, slots=True)
class CountersignReport:
    """Verification outcome for one Countersign SQLite ledger."""

    db_path: str
    total_entries: int
    claims: int
    verdicts: int
    other_kinds: dict[str, int]
    linkage_breaks: tuple[int, ...]
    id_breaks: tuple[int, ...]
    hash_format_errors: tuple[int, ...]
    warnings: tuple[str, ...]
    tail_hash: str | None
    strict: bool
    valid: bool

    @property
    def error_count(self) -> int:
        return (
            len(self.linkage_breaks)
            + len(self.id_breaks)
            + len(self.hash_format_errors)
        )

    def to_dict(self) -> dict[str, object]:
        return {
            "schema_version": SCHEMA_VERSION,
            "format": "countersign-sqlite",
            "db_path": self.db_path,
            "total_entries": self.total_entries,
            "claims": self.claims,
            "verdicts": self.verdicts,
            "other_kinds": dict(self.other_kinds),
            "linkage_breaks": list(self.linkage_breaks),
            "id_breaks": list(self.id_breaks),
            "hash_format_errors": list(self.hash_format_errors),
            "warnings": list(self.warnings),
            "tail_hash": self.tail_hash,
            "strict": self.strict,
            "valid": self.valid,
        }


@dataclass(frozen=True, slots=True)
class JsonlReport:
    """Verification outcome for one JSONL hash-chained ledger."""

    path: str
    total_lines: int
    total_records: int
    blank_lines: int
    seq_present: bool
    hash_chained: bool
    first_hash: str | None
    last_hash: str | None
    stream_sha256: str
    issues: tuple[Issue, ...]
    warnings: tuple[str, ...]
    strict: bool
    valid: bool

    def to_dict(self) -> dict[str, object]:
        return {
            "schema_version": SCHEMA_VERSION,
            "format": "jsonl",
            "path": self.path,
            "total_lines": self.total_lines,
            "total_records": self.total_records,
            "blank_lines": self.blank_lines,
            "seq_present": self.seq_present,
            "hash_chained": self.hash_chained,
            "first_hash": self.first_hash,
            "last_hash": self.last_hash,
            "stream_sha256": self.stream_sha256,
            "issues": [issue.to_dict() for issue in self.issues],
            "warnings": list(self.warnings),
            "strict": self.strict,
            "valid": self.valid,
        }


def is_hash64(value: object) -> bool:
    """Return True when value is a 64-character hexadecimal digest string."""

    return (
        isinstance(value, str)
        and len(value) == 64
        and all(char in HEX_DIGITS for char in value)
    )


def is_secret_path(path: str | Path) -> bool:
    """Return True when a path's basename looks like a credential store.

    Matching is deliberately conservative: it is far safer to refuse a
    harmless file than to open a secret.
    """

    name = Path(path).name.lower()
    if not name:
        return False
    if name in SECRET_EXACT_NAMES:
        return True
    if name.startswith(".env."):
        return True
    return name.endswith(SECRET_SUFFIXES)


def readonly_sqlite_uri(path: Path) -> str:
    """Build a percent-encoded ``file:<path>?mode=ro`` SQLite URI."""

    return path.resolve().as_uri() + "?mode=ro"


def verify_countersign(
    db_path: str | Path = DEFAULT_COUNTERSIGN_DB,
    *,
    strict: bool = False,
) -> CountersignReport:
    """Verify a Countersign SQLite ledger strictly read-only.

    The ``entries`` table is walked in ``id ASC`` order. A row is a linkage
    break when its ``prev_hash`` differs from the previous row's
    ``entry_hash``; a row is a hash-format error when either digest is not
    64 hexadecimal characters. Warnings (genesis hash, empty ledger) only
    fail the report under ``strict``.
    """

    target = Path(db_path).expanduser()
    if is_secret_path(target):
        raise SecretPathError(f"refusing to open secret-pattern path: {target}")
    if not target.exists():
        raise FileNotFoundError(f"countersign database not found: {target}")

    uri = readonly_sqlite_uri(target)
    try:
        connection = sqlite3.connect(uri, uri=True)
    except sqlite3.Error as exc:
        raise ChainVerifyError(f"cannot open countersign ledger {target}: {exc}") from exc

    try:
        connection.execute("PRAGMA query_only=ON")
        table = connection.execute(
            "SELECT name FROM sqlite_master WHERE type='table' AND name='entries'"
        ).fetchone()
        if table is None:
            raise ChainVerifyError(f"{target} has no 'entries' table")
        rows = connection.execute(
            "SELECT id, kind, prev_hash, entry_hash FROM entries ORDER BY id ASC"
        ).fetchall()
    except sqlite3.DatabaseError as exc:
        raise ChainVerifyError(f"cannot read countersign ledger {target}: {exc}") from exc
    finally:
        connection.close()

    kinds: dict[str, int] = {}
    linkage_breaks: list[int] = []
    id_breaks: list[int] = []
    hash_format_errors: list[int] = []
    warnings: list[str] = []
    previous_id: int | None = None
    previous_entry_hash: str | None = None
    tail_hash: str | None = None

    for entry_id, kind, prev_hash, entry_hash in rows:
        kind_name = "" if kind is None else str(kind)
        kinds[kind_name] = kinds.get(kind_name, 0) + 1
        if previous_id is not None and entry_id <= previous_id:
            id_breaks.append(entry_id)
        if not (is_hash64(prev_hash) and is_hash64(entry_hash)):
            hash_format_errors.append(entry_id)
        if previous_entry_hash is not None and prev_hash != previous_entry_hash:
            linkage_breaks.append(entry_id)
        if previous_id is None and prev_hash != GENESIS_HASH:
            warnings.append(
                f"genesis entry {entry_id} prev_hash is not the zero hash"
            )
        previous_id = entry_id
        previous_entry_hash = entry_hash
        tail_hash = entry_hash

    if not rows:
        warnings.append("entries table is empty")

    claims = kinds.get("claim", 0)
    verdicts = kinds.get("verdict", 0)
    other_kinds = {
        name: count
        for name, count in sorted(kinds.items())
        if name not in ("claim", "verdict")
    }
    valid = not (linkage_breaks or id_breaks or hash_format_errors) and not (
        strict and warnings
    )
    return CountersignReport(
        db_path=str(target),
        total_entries=len(rows),
        claims=claims,
        verdicts=verdicts,
        other_kinds=other_kinds,
        linkage_breaks=tuple(linkage_breaks),
        id_breaks=tuple(id_breaks),
        hash_format_errors=tuple(hash_format_errors),
        warnings=tuple(warnings),
        tail_hash=tail_hash,
        strict=strict,
        valid=valid,
    )


def verify_jsonl(
    path: str | Path,
    *,
    strict: bool = False,
) -> JsonlReport:
    """Verify a generic JSONL hash-chained audit ledger.

    Every non-blank line must be a JSON object. When ``seq`` appears anywhere
    every record must carry it, and values must increase by exactly one.
    When ``prev_hash`` appears it must equal the previous record's ``hash``,
    ``entry_hash`` or ``sha256``. ``stream_sha256`` is the SHA-256 of the raw
    file bytes exactly as stored. Warnings only fail the report under
    ``strict``.
    """

    target = Path(path).expanduser()
    if is_secret_path(target):
        raise SecretPathError(f"refusing to open secret-pattern path: {target}")
    if not target.is_file():
        raise FileNotFoundError(f"JSONL ledger not found: {target}")

    digest = hashlib.sha256()
    records: list[tuple[int, dict[str, object]]] = []
    issues: list[Issue] = []
    blank_lines = 0
    total_lines = 0

    with target.open("rb") as handle:
        for line_no, raw in enumerate(handle, 1):
            total_lines = line_no
            digest.update(raw)
            try:
                text = raw.decode("utf-8")
            except UnicodeDecodeError as exc:
                issues.append(Issue("utf8_invalid", line_no, str(exc)))
                continue
            stripped = text.strip()
            if not stripped:
                blank_lines += 1
                continue
            try:
                data = json.loads(stripped)
            except json.JSONDecodeError as exc:
                issues.append(Issue("json_invalid", line_no, str(exc)))
                continue
            if not isinstance(data, dict):
                issues.append(
                    Issue(
                        "json_not_object",
                        line_no,
                        f"line is a JSON {type(data).__name__}, not an object",
                    )
                )
                continue
            records.append((line_no, data))

    warnings: list[str] = []
    seq_present = any("seq" in data for _, data in records)
    previous_seq: int | None = None
    for line_no, data in records:
        if not seq_present:
            continue
        if "seq" not in data:
            issues.append(Issue("seq_missing", line_no, "record has no 'seq' field"))
            continue
        value = data["seq"]
        if not isinstance(value, int) or isinstance(value, bool):
            issues.append(
                Issue("seq_invalid", line_no, f"seq is not an integer: {value!r}")
            )
            continue
        if previous_seq is not None:
            if value == previous_seq:
                issues.append(
                    Issue("seq_duplicate", line_no, f"seq {value} repeats")
                )
            elif value < previous_seq:
                issues.append(
                    Issue(
                        "seq_regression",
                        line_no,
                        f"seq {value} < previous {previous_seq}",
                    )
                )
            elif value != previous_seq + 1:
                issues.append(
                    Issue(
                        "seq_gap",
                        line_no,
                        f"expected seq {previous_seq + 1}, found {value}",
                    )
                )
        previous_seq = value

    previous_hash: str | None = None
    first_hash: str | None = None
    last_hash: str | None = None
    hash_chained = False
    seen_records = 0
    for line_no, data in records:
        seen_records += 1
        current_key = next((key for key in HASH_KEYS if key in data), None)
        current_hash = data.get(current_key) if current_key is not None else None
        prev_field = data.get("prev_hash") if "prev_hash" in data else None

        if prev_field is not None:
            hash_chained = True
            if not is_hash64(prev_field):
                issues.append(
                    Issue(
                        "hash_format",
                        line_no,
                        f"prev_hash is not 64-hex: {prev_field!r}",
                    )
                )
            if previous_hash is None:
                if seen_records > 1 and prev_field != GENESIS_HASH:
                    warnings.append(
                        f"line {line_no}: prev_hash has no parent record in this ledger"
                    )
            elif prev_field != previous_hash:
                issues.append(
                    Issue(
                        "linkage_break",
                        line_no,
                        f"prev_hash {prev_field} != previous hash {previous_hash}",
                    )
                )

        if current_key is not None:
            if not is_hash64(current_hash):
                issues.append(
                    Issue(
                        "hash_format",
                        line_no,
                        f"{current_key} is not 64-hex: {current_hash!r}",
                    )
                )
            elif previous_hash is not None and prev_field is None:
                warnings.append(
                    f"line {line_no}: hash without prev_hash restarts the chain"
                )
            if isinstance(current_hash, str):
                if first_hash is None:
                    first_hash = current_hash
                last_hash = current_hash
                previous_hash = current_hash
        elif prev_field is not None:
            warnings.append(
                f"line {line_no}: prev_hash present but no hash/entry_hash/sha256"
            )

    if not records:
        warnings.append("ledger is empty")
    elif not hash_chained:
        warnings.append("ledger carries no prev_hash linkage")

    valid = not issues and not (strict and warnings)
    return JsonlReport(
        path=str(target),
        total_lines=total_lines,
        total_records=len(records),
        blank_lines=blank_lines,
        seq_present=seq_present,
        hash_chained=hash_chained,
        first_hash=first_hash,
        last_hash=last_hash,
        stream_sha256=digest.hexdigest(),
        issues=tuple(issues),
        warnings=tuple(warnings),
        strict=strict,
        valid=valid,
    )


def format_countersign_human(report: CountersignReport) -> str:
    lines = [
        "Wright OSS Countersign Chain Verification",
        f"database: {report.db_path}",
        f"total_entries: {report.total_entries}",
        f"claims: {report.claims}",
        f"verdicts: {report.verdicts}",
        f"linkage_breaks: {len(report.linkage_breaks)}",
        f"id_breaks: {len(report.id_breaks)}",
        f"hash_format_errors: {len(report.hash_format_errors)}",
        f"tail_hash: {report.tail_hash}",
    ]
    if report.other_kinds:
        lines.append(f"other_kinds: {report.other_kinds}")
    for entry_id in report.linkage_breaks:
        lines.append(f"  linkage break at entry id {entry_id}")
    for entry_id in report.id_breaks:
        lines.append(f"  non-monotonic id at entry {entry_id}")
    for entry_id in report.hash_format_errors:
        lines.append(f"  malformed 64-hex hash at entry id {entry_id}")
    for warning in report.warnings:
        lines.append(f"  warning: {warning}")
    lines.append(f"valid: {'true' if report.valid else 'false'}")
    return "\n".join(lines)


def format_jsonl_human(report: JsonlReport) -> str:
    lines = [
        "Wright OSS JSONL Hash-Chain Verification",
        f"ledger: {report.path}",
        f"total_records: {report.total_records}",
        f"seq_present: {'true' if report.seq_present else 'false'}",
        f"hash_chained: {'true' if report.hash_chained else 'false'}",
        f"first_hash: {report.first_hash}",
        f"last_hash: {report.last_hash}",
        f"stream_sha256: {report.stream_sha256}",
        f"issues: {len(report.issues)}",
    ]
    for issue in report.issues:
        lines.append(f"  line {issue.line}: {issue.kind}: {issue.detail}")
    for warning in report.warnings:
        lines.append(f"  warning: {warning}")
    lines.append(f"valid: {'true' if report.valid else 'false'}")
    return "\n".join(lines)


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog=PROG,
        description=(
            "Verify sovereign audit ledgers (Countersign SQLite hash chain and "
            "generic JSONL hash-chained ledgers), strictly read-only."
        ),
        epilog=(
            "Exit codes: 0 valid, 1 operational error, "
            "2 broken/corrupt/tampered ledger or refused path."
        ),
    )
    parser.add_argument(
        "--countersign",
        nargs="?",
        const=str(DEFAULT_COUNTERSIGN_DB),
        metavar="DB_PATH",
        default=None,
        help=(
            "verify a Countersign SQLite ledger "
            f"(default target when none is given: {DEFAULT_COUNTERSIGN_DB})"
        ),
    )
    parser.add_argument(
        "--jsonl",
        metavar="PATH",
        default=None,
        help="verify a JSONL hash-chained audit ledger",
    )
    parser.add_argument(
        "--json",
        action="store_true",
        help="emit machine-readable JSON on stdout",
    )
    parser.add_argument(
        "--strict",
        action="store_true",
        help="treat warnings as verification failures",
    )
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)

    countersign_target = args.countersign
    jsonl_target = args.jsonl
    if countersign_target is None and jsonl_target is None:
        countersign_target = str(DEFAULT_COUNTERSIGN_DB)

    try:
        countersign_report = (
            verify_countersign(countersign_target, strict=args.strict)
            if countersign_target is not None
            else None
        )
        jsonl_report = (
            verify_jsonl(jsonl_target, strict=args.strict)
            if jsonl_target is not None
            else None
        )
    except SecretPathError as exc:
        print(f"{PROG}: refused: {exc}", file=sys.stderr)
        return EXIT_INVALID
    except ChainVerifyError as exc:
        print(f"{PROG}: invalid: {exc}", file=sys.stderr)
        return EXIT_INVALID
    except OSError as exc:
        print(f"{PROG}: error: {exc}", file=sys.stderr)
        return EXIT_ERROR

    reports = [
        report
        for report in (countersign_report, jsonl_report)
        if report is not None
    ]
    valid = all(report.valid for report in reports)

    if args.json:
        if countersign_report is not None and jsonl_report is not None:
            payload: dict[str, object] = {
                "schema_version": SCHEMA_VERSION,
                "valid": valid,
                "countersign": countersign_report.to_dict(),
                "jsonl": jsonl_report.to_dict(),
            }
        elif countersign_report is not None:
            payload = countersign_report.to_dict()
        else:
            payload = jsonl_report.to_dict()
        print(json.dumps(payload, indent=2))
    else:
        if countersign_report is not None:
            print(format_countersign_human(countersign_report))
        if countersign_report is not None and jsonl_report is not None:
            print()
        if jsonl_report is not None:
            print(format_jsonl_human(jsonl_report))

    return EXIT_OK if valid else EXIT_INVALID


if __name__ == "__main__":
    raise SystemExit(main())
