#!/usr/bin/env python3
"""Wright OSS v5.0 - read-only cryptographic integrity and drift sentinel.

One command re-verifies five live PolyARCH integrity invariants without ever
mutating state:

1. TENSA/NII/Decoy staged manifest (``STAGED.sha256``): every listed artifact
   is re-hashed and compared against its recorded SHA-256 digest.
2. Konektika staged systemd drop-ins (``STAGED.sha256``): same recompute,
   fail closed on any mismatch, missing file or malformed entry.
3. Countersign evidence chain (``~/.qwen/countersign.db``): strictly
   monotonic ids, non-empty 64-hex ``entry_hash`` values and intact
   ``prev_hash`` linkage across every entry.
4. Konektika developmental stage (``~/.qwen/konektika.db``): the
   ``developmental_stage`` table is readable, its metric columns are
   non-negative and a table-scoped ``PRAGMA integrity_check`` reports no
   corruption. Columns absent from the live schema are reported, not guessed.
5. SaaS.Dex commercial ledger (``~/.local/share/saasdex/mallard_company_bi.db``):
   journal lines are re-summed with exact fixed-point ``Decimal`` arithmetic
   at 0-centavo tolerance. An absent database, table or incompatible schema
   is skipped gracefully.

Every SQLite database is opened as ``file:<path>?mode=ro`` and immediately
switched to ``PRAGMA query_only=ON``. No socket is ever created, no secret
file is read, and nothing is written anywhere.

Operator: M. Host: PolyARCH.
"""

import argparse
import hashlib
import json
import sqlite3
from dataclasses import dataclass, field
from decimal import Decimal, InvalidOperation
from pathlib import Path

PROG = "wright_oss_drift_sentinel.py"
TOOL = "wright_oss_drift_sentinel"
TOOL_VERSION = "5.0"
SCHEMA_VERSION = "wright-oss-drift-sentinel-v1"

STATUS_OK = "ok"
STATUS_FAIL = "fail"
STATUS_SKIP = "skip"

CHECK_TENSA_MANIFEST = "tensa_nii_decoy_staged_manifest"
CHECK_KONEKTIKA_DROPINS = "konektika_systemd_dropins_staged"
CHECK_COUNTERSIGN_CHAIN = "countersign_evidence_chain"
CHECK_KONEKTIKA_STAGE = "konektika_developmental_stage"
CHECK_SAASDEX_LEDGER = "saasdex_ledger_fixed_point_parity"

DEFAULT_TENSA_MANIFEST = Path("/home/kira0/tensa/build/hardened/STAGED.sha256")
DEFAULT_DROPINS_MANIFEST = Path(
    "/home/kira0/konektika-unified/build/systemd-dropins-staged/STAGED.sha256"
)
DEFAULT_COUNTERSIGN_DB = Path.home() / ".qwen" / "countersign.db"
DEFAULT_KONEKTIKA_DB = Path.home() / ".qwen" / "konektika.db"
DEFAULT_SAASDEX_BI_DB = (
    Path.home() / ".local" / "share" / "saasdex" / "mallard_company_bi.db"
)

HEX_DIGITS = frozenset("0123456789abcdef")
STAGE_REQUIRED_COLUMNS = ("current_stage", "operations")
STAGE_OPTIONAL_COLUMNS = ("memories", "connections")
MAX_REPORTED_INTEGRITY_ERRORS = 5
HASH_CHUNK = 1 << 20


@dataclass
class CheckResult:
    """Outcome of one integrity invariant."""

    name: str
    status: str
    detail: str
    metrics: dict = field(default_factory=dict)

    def to_dict(self) -> dict:
        return {
            "name": self.name,
            "status": self.status,
            "detail": self.detail,
            "metrics": self.metrics,
        }


@dataclass
class ChainAudit:
    """Aggregate structural audit of a Countersign evidence chain."""

    entries: int = 0
    id_violations: int = 0
    bad_entry_hash: int = 0
    bad_prev_hash: int = 0
    chain_breaks: int = 0
    first_id: int | None = None
    last_id: int | None = None


@dataclass
class LedgerAudit:
    """Aggregate fixed-point audit of a double-entry journal."""

    lines: int = 0
    voided_lines: int = 0
    journals: int = 0
    balanced: int = 0
    unbalanced: int = 0
    orphan_lines: int = 0
    unparseable_amounts: int = 0
    sub_centavo_amounts: int = 0
    total_debit: Decimal = Decimal("0")
    total_credit: Decimal = Decimal("0")
    worst_delta: Decimal = Decimal("0")

    @property
    def clean(self) -> bool:
        return (
            self.unbalanced == 0
            and self.orphan_lines == 0
            and self.unparseable_amounts == 0
            and self.sub_centavo_amounts == 0
        )


def is_sha256_hex(value: object) -> bool:
    """True when value is exactly 64 lowercase hexadecimal characters."""

    return (
        isinstance(value, str)
        and len(value) == 64
        and all(char in HEX_DIGITS for char in value)
    )


def sha256_file(path: Path) -> str:
    """Stream a file through SHA-256 without loading it all into memory."""

    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for block in iter(lambda: handle.read(HASH_CHUNK), b""):
            digest.update(block)
    return digest.hexdigest()


def ro_uri(db_path: Path) -> str:
    """Build a percent-safe ``file:<path>?mode=ro`` SQLite URI."""

    text = Path(db_path).as_posix()
    for char, encoded in (("%", "%25"), ("?", "%3F"), ("#", "%23")):
        text = text.replace(char, encoded)
    return f"file:{text}?mode=ro"


def open_ro(db_path: Path) -> sqlite3.Connection:
    """Open a SQLite database strictly read-only and enforce it."""

    connection = sqlite3.connect(ro_uri(db_path), uri=True)
    connection.execute("PRAGMA query_only=ON")
    return connection


def _safe_relative_entry(relpath: str) -> bool:
    """Reject absolute, parent-escaping or NUL-bearing manifest entries."""

    if not relpath or relpath.startswith("/") or "\x00" in relpath:
        return False
    if "\\" in relpath:
        return False
    return all(part != ".." for part in relpath.split("/"))


def parse_manifest_text(text: str) -> tuple[list[tuple[str, str]], list[int]]:
    """Parse sha256sum-style lines into (digest, relpath) pairs.

    Returns the valid entries plus the 1-based line numbers of malformed
    lines. Blank lines and ``#`` comments are ignored.
    """

    entries: list[tuple[str, str]] = []
    malformed: list[int] = []
    for lineno, raw in enumerate(text.splitlines(), start=1):
        line = raw.rstrip("\r")
        stripped = line.strip()
        if not stripped or stripped.startswith("#"):
            continue
        if len(line) < 67:
            malformed.append(lineno)
            continue
        digest = line[:64]
        rest = line[64:]
        if not is_sha256_hex(digest) or not rest.startswith(("  ", " *")):
            malformed.append(lineno)
            continue
        relpath = rest[2:]
        if not _safe_relative_entry(relpath):
            malformed.append(lineno)
            continue
        entries.append((digest, relpath))
    return entries, malformed


def verify_staged_manifest(name: str, manifest_path: Path) -> CheckResult:
    """Recompute every digest listed in a staged manifest, fail closed."""

    manifest_path = Path(manifest_path)
    if not manifest_path.is_file():
        return CheckResult(name, STATUS_SKIP, "staged manifest absent")
    try:
        text = manifest_path.read_text(encoding="utf-8")
    except (OSError, UnicodeDecodeError) as exc:
        return CheckResult(
            name, STATUS_FAIL, f"manifest unreadable: {type(exc).__name__}"
        )

    entries, malformed = parse_manifest_text(text)
    base = manifest_path.parent
    ok = 0
    mismatch = 0
    missing = 0
    for digest, relpath in entries:
        target = base / relpath
        if not target.is_file():
            missing += 1
            continue
        try:
            actual = sha256_file(target)
        except OSError:
            missing += 1
            continue
        if actual == digest:
            ok += 1
        else:
            mismatch += 1

    total = len(entries)
    metrics = {
        "entries": total,
        "ok": ok,
        "mismatched": mismatch,
        "missing": missing,
        "malformed_lines": len(malformed),
    }
    parts = [f"{ok}/{total} OK"]
    if mismatch:
        parts.append(f"{mismatch} mismatched")
    if missing:
        parts.append(f"{missing} missing")
    if malformed:
        parts.append(f"{len(malformed)} malformed")
    detail = ", ".join(parts)
    if total == 0:
        return CheckResult(name, STATUS_FAIL, "manifest lists no entries", metrics)
    if mismatch or missing or malformed:
        return CheckResult(name, STATUS_FAIL, detail, metrics)
    return CheckResult(name, STATUS_OK, detail, metrics)


def audit_chain_rows(rows: list[tuple]) -> ChainAudit:
    """Audit (id, prev_hash, entry_hash) rows for monotonicity and linkage."""

    audit = ChainAudit()
    previous_id: int | None = None
    previous_hash: str | None = None
    for index, (entry_id, prev_hash, entry_hash) in enumerate(rows):
        audit.entries += 1
        if audit.first_id is None:
            audit.first_id = entry_id
        audit.last_id = entry_id
        if previous_id is not None and (entry_id is None or entry_id <= previous_id):
            audit.id_violations += 1
        previous_id = entry_id
        if not is_sha256_hex(entry_hash):
            audit.bad_entry_hash += 1
        prev = prev_hash or ""
        if index == 0:
            if prev and not is_sha256_hex(prev):
                audit.bad_prev_hash += 1
        elif not prev:
            audit.chain_breaks += 1
        elif not is_sha256_hex(prev):
            audit.bad_prev_hash += 1
            audit.chain_breaks += 1
        elif prev != previous_hash:
            audit.chain_breaks += 1
        previous_hash = entry_hash
    return audit


def verify_countersign_chain(db_path: Path) -> CheckResult:
    """Verify the Countersign evidence chain strictly read-only."""

    db_path = Path(db_path)
    name = CHECK_COUNTERSIGN_CHAIN
    if not db_path.is_file():
        return CheckResult(name, STATUS_SKIP, "countersign database absent")
    try:
        connection = open_ro(db_path)
    except sqlite3.Error as exc:
        return CheckResult(name, STATUS_FAIL, f"cannot open read-only: {exc}")
    try:
        table = connection.execute(
            "SELECT name FROM sqlite_master WHERE type='table' AND name='entries'"
        ).fetchone()
        if table is None:
            return CheckResult(name, STATUS_FAIL, "entries table absent")
        rows = connection.execute(
            "SELECT id, prev_hash, entry_hash FROM entries ORDER BY id ASC"
        ).fetchall()
    except sqlite3.DatabaseError as exc:
        return CheckResult(name, STATUS_FAIL, f"database error: {exc}")
    finally:
        connection.close()

    audit = audit_chain_rows(rows)
    metrics = {
        "entries": audit.entries,
        "first_id": audit.first_id,
        "last_id": audit.last_id,
        "id_violations": audit.id_violations,
        "bad_entry_hash": audit.bad_entry_hash,
        "bad_prev_hash": audit.bad_prev_hash,
        "chain_breaks": audit.chain_breaks,
    }
    detail = (
        f"{audit.chain_breaks} chain breaks, {audit.bad_entry_hash} bad hashes "
        f"across {audit.entries} entries"
    )
    if audit.id_violations:
        detail += f", {audit.id_violations} id violations"
    broken = (
        audit.id_violations
        or audit.bad_entry_hash
        or audit.bad_prev_hash
        or audit.chain_breaks
    )
    return CheckResult(name, STATUS_FAIL if broken else STATUS_OK, detail, metrics)


def verify_konektika_stage(db_path: Path) -> CheckResult:
    """Verify Konektika's developmental_stage table strictly read-only."""

    db_path = Path(db_path)
    name = CHECK_KONEKTIKA_STAGE
    if not db_path.is_file():
        return CheckResult(name, STATUS_SKIP, "konektika database absent")
    try:
        connection = open_ro(db_path)
    except sqlite3.Error as exc:
        return CheckResult(name, STATUS_FAIL, f"cannot open read-only: {exc}")
    try:
        table = connection.execute(
            "SELECT name FROM sqlite_master "
            "WHERE type='table' AND name='developmental_stage'"
        ).fetchone()
        if table is None:
            return CheckResult(name, STATUS_FAIL, "developmental_stage absent")
        columns = [
            row[1]
            for row in connection.execute(
                "PRAGMA table_info(developmental_stage)"
            ).fetchall()
        ]
        missing_required = [
            column for column in STAGE_REQUIRED_COLUMNS if column not in columns
        ]
        if missing_required:
            return CheckResult(
                name,
                STATUS_FAIL,
                f"required columns absent: {', '.join(missing_required)}",
            )
        optional_present = [
            column for column in STAGE_OPTIONAL_COLUMNS if column in columns
        ]
        optional_absent = [
            column for column in STAGE_OPTIONAL_COLUMNS if column not in columns
        ]
        checked = list(STAGE_REQUIRED_COLUMNS) + optional_present
        rows = connection.execute(
            f"SELECT id, {', '.join(checked)} FROM developmental_stage ORDER BY id"
        ).fetchall()
        negative_values = 0
        non_integer_values = 0
        for row in rows:
            for value in row[1:]:
                if isinstance(value, bool) or not isinstance(value, int):
                    non_integer_values += 1
                elif value < 0:
                    negative_values += 1
        integrity_rows = connection.execute(
            "PRAGMA integrity_check(developmental_stage)"
        ).fetchall()
        integrity_errors = [
            row[0] for row in integrity_rows if row and row[0] != "ok"
        ]
    except sqlite3.DatabaseError as exc:
        return CheckResult(name, STATUS_FAIL, f"database error: {exc}")
    finally:
        connection.close()

    latest = rows[-1] if rows else None
    metrics = {
        "rows": len(rows),
        "latest_stage": latest[1] if latest else None,
        "latest_operations": latest[2] if latest else None,
        "checked_columns": checked,
        "absent_optional_columns": optional_absent,
        "negative_values": negative_values,
        "non_integer_values": non_integer_values,
        "integrity_errors": len(integrity_errors),
    }
    detail = (
        f"{len(rows)} rows, latest stage {metrics['latest_stage']}, "
        f"{negative_values} negative values, integrity "
        f"{'ok' if not integrity_errors else 'FAILED'}"
    )
    if optional_absent:
        detail += f" (schema note: {', '.join(optional_absent)} absent)"
    if not rows:
        return CheckResult(name, STATUS_FAIL, "no developmental rows", metrics)
    if negative_values or non_integer_values or integrity_errors:
        if integrity_errors:
            metrics["first_integrity_errors"] = integrity_errors[
                :MAX_REPORTED_INTEGRITY_ERRORS
            ]
        return CheckResult(name, STATUS_FAIL, detail, metrics)
    return CheckResult(name, STATUS_OK, detail, metrics)


def _parse_amount(value: object) -> tuple[Decimal | None, str]:
    """Parse one ledger amount into an exact Decimal.

    Returns (amount, reason) where reason is ``ok``, ``invalid`` or
    ``sub_centavo`` (more precision than a centavo, i.e. float drift).
    """

    if value is None:
        return Decimal("0"), "ok"
    text = str(value).strip()
    if not text:
        return Decimal("0"), "ok"
    try:
        amount = Decimal(text)
    except InvalidOperation:
        return None, "invalid"
    if not amount.is_finite():
        return None, "invalid"
    if amount.as_tuple().exponent < -2:
        return None, "sub_centavo"
    return amount, "ok"


def audit_ledger_rows(rows: list[tuple]) -> LedgerAudit:
    """Audit (journal_id, debit, credit, voided_at) rows at 0-centavo."""

    audit = LedgerAudit()
    totals: dict[object, list[Decimal]] = {}
    for journal_id, debit, credit, voided_at in rows:
        audit.lines += 1
        if voided_at:
            audit.voided_lines += 1
            continue
        if journal_id is None:
            audit.orphan_lines += 1
            continue
        debit_amount, debit_reason = _parse_amount(debit)
        credit_amount, credit_reason = _parse_amount(credit)
        for reason in (debit_reason, credit_reason):
            if reason == "invalid":
                audit.unparseable_amounts += 1
            elif reason == "sub_centavo":
                audit.sub_centavo_amounts += 1
        if debit_reason != "ok" or credit_reason != "ok":
            continue
        account = totals.setdefault(journal_id, [Decimal("0"), Decimal("0")])
        account[0] += debit_amount
        account[1] += credit_amount
        audit.total_debit += debit_amount
        audit.total_credit += credit_amount
    for debit_total, credit_total in totals.values():
        audit.journals += 1
        delta = debit_total - credit_total
        if delta == 0:
            audit.balanced += 1
        else:
            audit.unbalanced += 1
            if abs(delta) > abs(audit.worst_delta):
                audit.worst_delta = delta
    return audit


def _decimal_text(value: Decimal) -> str:
    """Render a Decimal deterministically as fixed-point text."""

    if value == 0:
        value = abs(value)
    return format(value, "f")


def verify_saasdex_ledger(db_path: Path) -> CheckResult:
    """Verify SaaS.Dex journal parity read-only, skipping absent inputs."""

    db_path = Path(db_path)
    name = CHECK_SAASDEX_LEDGER
    if not db_path.is_file():
        return CheckResult(name, STATUS_SKIP, "saasdex BI database absent")
    try:
        connection = open_ro(db_path)
    except sqlite3.Error as exc:
        return CheckResult(name, STATUS_FAIL, f"cannot open read-only: {exc}")
    try:
        table = connection.execute(
            "SELECT name FROM sqlite_master "
            "WHERE type='table' AND name='ledger_entries'"
        ).fetchone()
        if table is None:
            return CheckResult(name, STATUS_SKIP, "ledger_entries table absent")
        rows = connection.execute(
            "SELECT journal_id, debit, credit, voided_at "
            "FROM ledger_entries ORDER BY journal_id, id"
        ).fetchall()
    except sqlite3.OperationalError as exc:
        return CheckResult(name, STATUS_SKIP, f"ledger schema differs: {exc}")
    except sqlite3.DatabaseError as exc:
        return CheckResult(name, STATUS_FAIL, f"database error: {exc}")
    finally:
        connection.close()

    audit = audit_ledger_rows(rows)
    metrics = {
        "lines": audit.lines,
        "voided_lines": audit.voided_lines,
        "journals": audit.journals,
        "balanced": audit.balanced,
        "unbalanced": audit.unbalanced,
        "orphan_lines": audit.orphan_lines,
        "unparseable_amounts": audit.unparseable_amounts,
        "sub_centavo_amounts": audit.sub_centavo_amounts,
        "total_debit": _decimal_text(audit.total_debit),
        "total_credit": _decimal_text(audit.total_credit),
        "worst_delta": _decimal_text(audit.worst_delta),
    }
    detail = (
        f"{audit.balanced}/{audit.journals} journals balanced, "
        f"worst delta {metrics['worst_delta']}"
    )
    if audit.unbalanced:
        detail += f", {audit.unbalanced} unbalanced"
    if audit.sub_centavo_amounts:
        detail += f", {audit.sub_centavo_amounts} sub-centavo"
    if audit.unparseable_amounts:
        detail += f", {audit.unparseable_amounts} unparseable"
    if audit.orphan_lines:
        detail += f", {audit.orphan_lines} orphan"
    return CheckResult(
        name, STATUS_OK if audit.clean else STATUS_FAIL, detail, metrics
    )


def run_checks(args: argparse.Namespace) -> list[CheckResult]:
    """Run all five invariants against the configured paths."""

    return [
        verify_staged_manifest(CHECK_TENSA_MANIFEST, args.tensa_manifest),
        verify_staged_manifest(CHECK_KONEKTIKA_DROPINS, args.dropins_manifest),
        verify_countersign_chain(args.countersign_db),
        verify_konektika_stage(args.konektika_db),
        verify_saasdex_ledger(args.saasdex_db),
    ]


def build_report(results: list[CheckResult]) -> dict:
    """Build a deterministic report with a canonical ``sentinel_sha256``."""

    summary = {
        "checks": len(results),
        "ok": sum(result.status == STATUS_OK for result in results),
        "failed": sum(result.status == STATUS_FAIL for result in results),
        "skipped": sum(result.status == STATUS_SKIP for result in results),
    }
    payload = {
        "schema": SCHEMA_VERSION,
        "tool": TOOL,
        "version": TOOL_VERSION,
        "mode": "read-only",
        "checks": [result.to_dict() for result in results],
        "summary": summary,
    }
    canonical = json.dumps(
        payload, sort_keys=True, separators=(",", ":"), ensure_ascii=True
    )
    payload["sentinel_sha256"] = hashlib.sha256(
        canonical.encode("utf-8")
    ).hexdigest()
    return payload


def render_text(report: dict) -> str:
    """Render the report as a plain aligned text table."""

    header = ("CHECK", "STATUS", "DETAIL")
    rows = [
        (check["name"], check["status"], check["detail"])
        for check in report["checks"]
    ]
    widths = [
        max([len(header[index])] + [len(row[index]) for row in rows])
        for index in range(len(header))
    ]
    lines = [
        "Wright OSS v5.0 - Read-Only Cryptographic Integrity & Drift Sentinel",
        "",
        "  ".join(
            cell.ljust(width) for cell, width in zip(header, widths)
        ),
        "  ".join("-" * width for width in widths),
    ]
    for row in rows:
        lines.append(
            "  ".join(cell.ljust(width) for cell, width in zip(row, widths))
        )
    summary = report["summary"]
    lines.extend(
        [
            "",
            (
                f"summary: {summary['ok']} ok, {summary['failed']} failed, "
                f"{summary['skipped']} skipped"
            ),
            f"sentinel_sha256: {report['sentinel_sha256']}",
        ]
    )
    return "\n".join(lines)


def exit_code(results: list[CheckResult], strict: bool) -> int:
    """Map results to the documented exit codes."""

    if any(result.status == STATUS_FAIL for result in results):
        return 2 if strict else 1
    return 0


def build_parser() -> argparse.ArgumentParser:
    """Construct the CLI parser with live defaults and test overrides."""

    parser = argparse.ArgumentParser(
        prog=PROG,
        description=(
            "Read-only cryptographic integrity and drift sentinel for the "
            "five live PolyARCH invariants."
        ),
    )
    parser.add_argument(
        "--json", action="store_true", help="emit a deterministic JSON report"
    )
    parser.add_argument(
        "--strict",
        action="store_true",
        help="exit 2 instead of 1 when any integrity check fails",
    )
    parser.add_argument(
        "--tensa-manifest",
        type=Path,
        default=DEFAULT_TENSA_MANIFEST,
        help="TENSA/NII/Decoy staged STAGED.sha256 path",
    )
    parser.add_argument(
        "--dropins-manifest",
        type=Path,
        default=DEFAULT_DROPINS_MANIFEST,
        help="Konektika systemd drop-ins staged STAGED.sha256 path",
    )
    parser.add_argument(
        "--countersign-db",
        type=Path,
        default=DEFAULT_COUNTERSIGN_DB,
        help="Countersign evidence database path",
    )
    parser.add_argument(
        "--konektika-db",
        type=Path,
        default=DEFAULT_KONEKTIKA_DB,
        help="Konektika runtime database path",
    )
    parser.add_argument(
        "--saasdex-db",
        type=Path,
        default=DEFAULT_SAASDEX_BI_DB,
        help="SaaS.Dex commercial BI database path",
    )
    return parser


def main(argv: list[str] | None = None) -> int:
    """CLI entry point."""

    args = build_parser().parse_args(argv)
    results = run_checks(args)
    report = build_report(results)
    if args.json:
        print(json.dumps(report, indent=2, sort_keys=True))
    else:
        print(render_text(report))
    return exit_code(results, args.strict)


if __name__ == "__main__":
    raise SystemExit(main())
