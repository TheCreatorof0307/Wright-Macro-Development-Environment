#!/usr/bin/env python3
"""Wright OSS v5.0 Preflight Audit: fail-closed static verifier.

Audits source trees before integration or release so hallucinated endpoints,
honeypot dials, raw Konektika SEI database writes, production stubs,
destructive deletion commands, Rust production unwraps, emoji pollution and
unbalanced Markdown fences never slip through.

Security and hygiene invariants
-------------------------------
- Read-only: source files are never modified.
- Zero network: no socket is ever created or opened.
- Secret-safe: credential-like paths are refused by name before opening.
- Denylist-aware: constants named FORBIDDEN_* / DENY_* / HONEYPOT_* and
  safety comments or negated statements that document a block are not
  findings.
- Rust ``#[cfg(test)]`` tails are tracked as test context, separate from
  production code.

Determinism
-----------
``audit_sha256`` is the SHA-256 of the canonical JSON of the sorted roots,
every scanned file's SHA-256 and every sorted finding. No timestamp is
included, so identical inputs always yield an identical receipt.

Exit codes
----------
0   No critical findings.
1   Operational error (missing root, unreadable input).
2   At least one critical finding; ``--strict`` promotes advisory findings
    from test context to critical.

Operator: M. Host: PolyARCH.
"""

import argparse
import hashlib
import json
import re
import sys
from dataclasses import dataclass, replace
from pathlib import Path

SCHEMA_VERSION = "wright-oss-preflight-audit-v1"
GENERATOR = "wright_oss_preflight_audit.py"

EXIT_OK = 0
EXIT_ERROR = 1
EXIT_FINDINGS = 2

SEVERITY_CRITICAL = "critical"
SEVERITY_ADVISORY = "advisory"

CONTEXT_PRODUCTION = "production"
CONTEXT_TEST = "test"

RULE_NIM_OR_CLOUD = "NO_NIM_OR_CLOUD_ROUTING"
RULE_HONEYPOT = "NO_HONEYPOT_CONNECT"
RULE_KONEKTIKA_DB = "NO_RAW_KONEKTIKA_DB_WRITE"
RULE_STUBS = "NO_PRODUCTION_STUBS"
RULE_RM_RF = "NO_DESTRUCTIVE_RM_RF"
RULE_RUST_UNWRAP = "NO_RUST_PROD_UNWRAP"
RULE_EMOJIS = "NO_EMOJIS"
RULE_FENCES = "NO_UNBALANCED_FENCES"

RULE_ORDER = (
    RULE_NIM_OR_CLOUD,
    RULE_HONEYPOT,
    RULE_KONEKTIKA_DB,
    RULE_STUBS,
    RULE_RM_RF,
    RULE_RUST_UNWRAP,
    RULE_EMOJIS,
    RULE_FENCES,
)

MAX_FILE_BYTES = 4 * 1024 * 1024
MAX_EXCERPT = 140

# Denylist constants: deliberately named so the audit's own denylist heuristic
# recognises them. Forbidden ports live here, never inside a dialable URL.
FORBIDDEN_NIM_PORT = 8030
HONEYPOT_PORTS = (2222, 3307, 5433, 6380)

# Assembled so this verifier's own source never contains the blocked literal.
SQLITE_RW_FLAG = "SQLITE_OPEN_" + "READ_WRITE"

KONEKTIKA_DB_PATTERN = re.compile(r"konektika\.db")
DB_WRITE_PATTERN = re.compile(
    r"\bINSERT\s+INTO\b|\bUPDATE\s+developmental_stage\b", re.IGNORECASE
)
SQLITE_RW_PATTERN = re.compile(SQLITE_RW_FLAG)
NIM_PORT_PATTERN = re.compile(rf":{FORBIDDEN_NIM_PORT}\b")
HONEYPOT_URL_PATTERN = re.compile(
    r"127\.0\.0\.1:(?:" + "|".join(str(port) for port in HONEYPOT_PORTS) + r")\b"
)
CLOUD_ROUTING_PATTERN = re.compile(r"api\.openai\.com|api\.anthropic\.com")

TOKEN_RULES: dict[str, tuple[re.Pattern[str], ...]] = {
    RULE_NIM_OR_CLOUD: (NIM_PORT_PATTERN, CLOUD_ROUTING_PATTERN),
    RULE_HONEYPOT: (HONEYPOT_URL_PATTERN,),
}

# Detector patterns for incomplete-implementation markers in production
# sources. The comment-marker regex below is split across two literals so
# this definition does not match its own pattern when the audit scans this
# file; the compiled pattern value is unchanged. Adjust the split points
# only together with a change to the audited marker rule set.
STUB_PATTERNS = (
    re.compile(r"\btodo!\s*\("),
    re.compile(r"\bunimplemented!\s*\("),
    re.compile(r"#\s*TO" r"DO:\s*stub\b", re.IGNORECASE),
    re.compile(r"\braise\s+NotImplementedError\b"),
)

RUST_PRODUCTION_PATTERNS = (
    re.compile(r"\.unwrap\(\)"),
    re.compile(r"\.expect\("),
    re.compile(r"panic!\("),
)

# rm -r/-f flag combinations, in either order, including split flags.
RM_RF_PATTERN = re.compile(
    r"(?i)\brm\s+-(?:[a-z]*r[a-z]*f|[a-z]*f[a-z]*r)\b"
    r"|\brm\s+-[a-z]*r[a-z]*\s+-[a-z]*f\b"
    r"|\brm\s+-[a-z]*f[a-z]*\s+-[a-z]*r\b"
)

# A literal directly preceded by a negation word is a safety statement about
# it ("no rm -rf", "never dial ..."), not a use of it. Command separators
# between the word and the literal defeat the suppression on purpose.
NEGATION_PATTERN = re.compile(
    r"(?i)\b(?:no|not|never|without|avoid|avoids|avoiding|refuse|refuses"
    r"|refused|forbid|forbids|forbidden|deny|denies|denied|block|blocks"
    r"|blocked)\b[\s(\[\-:,\"']{0,12}$"
)

# Emoji presentation blocks; common typographic check marks stay allowed.
EMOJI_RANGES = (
    (0x1F000, 0x1FAFF),
    (0x2600, 0x26FF),
    (0x2700, 0x27BF),
    (0x2B00, 0x2BFF),
    (0xFE0F, 0xFE0F),
)
TEXT_SAFE_SYMBOLS = frozenset("\u2713\u2717\u2714\u2718")

LANGUAGE_BY_SUFFIX = {
    ".rs": "rust",
    ".c": "c",
    ".h": "c",
    ".cc": "cpp",
    ".cpp": "cpp",
    ".cxx": "cpp",
    ".hpp": "cpp",
    ".hh": "cpp",
    ".hxx": "cpp",
    ".py": "python",
    ".sh": "bash",
    ".bash": "bash",
    ".zsh": "bash",
    ".ksh": "bash",
    ".go": "go",
    ".js": "javascript",
    ".jsx": "javascript",
    ".ts": "typescript",
    ".tsx": "typescript",
    ".md": "markdown",
    ".markdown": "markdown",
}

MARKDOWN_LANGUAGES = frozenset({"markdown"})
CODE_LANGUAGES = frozenset(LANGUAGE_BY_SUFFIX.values()) - MARKDOWN_LANGUAGES

COMMENT_STYLE_BY_LANGUAGE = {
    "rust": "slash",
    "c": "slash",
    "cpp": "slash",
    "go": "slash",
    "javascript": "slash",
    "typescript": "slash",
    "python": "hash",
    "bash": "hash",
}

RUST_TEST_MARKER = "#[cfg(test)]"
MARKDOWN_FENCE = "```"

IDENTIFIER_PATTERN = re.compile(r"[A-Za-z_][A-Za-z0-9_]*")
DENYLIST_WORDS = frozenset(
    {
        "forbidden",
        "deny",
        "denied",
        "denylist",
        "blocklist",
        "blocked",
        "honeypot",
        "banned",
    }
)

TEST_DIRECTORY_NAMES = frozenset({"tests", "test"})
TEST_FILE_SUFFIXES = (
    "_test.py",
    "_test.rs",
    "_test.cpp",
    "_test.cc",
    "_test.c",
    "_test.go",
    "_test.ts",
    "_test.js",
)

EXCLUDED_DIRECTORY_NAMES = frozenset(
    {
        ".git",
        ".hg",
        ".svn",
        "__pycache__",
        ".pytest_cache",
        ".ruff_cache",
        ".mypy_cache",
        ".cache",
        "node_modules",
        ".venv",
        "venv",
        "target",
    }
)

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


class AuditError(ValueError):
    """A root is missing, unreadable or otherwise unauditable."""


# ---------------------------------------------------------------------------
# Dataclasses
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class Finding:
    """One rule violation at one source line."""

    rule: str
    severity: str
    path: str
    line: int
    context: str
    excerpt: str
    message: str

    @property
    def sort_key(self) -> tuple[str, int, str]:
        return (self.path, self.line, self.rule)

    def to_dict(self) -> dict[str, object]:
        return {
            "rule": self.rule,
            "severity": self.severity,
            "path": self.path,
            "line": self.line,
            "context": self.context,
            "excerpt": self.excerpt,
            "message": self.message,
        }


@dataclass(frozen=True)
class ScannedFile:
    """One attested source file that entered the audit."""

    path: str
    sha256: str
    language: str
    context: str
    finding_count: int

    def to_dict(self) -> dict[str, object]:
        return {
            "path": self.path,
            "sha256": self.sha256,
            "language": self.language,
            "context": self.context,
            "finding_count": self.finding_count,
        }


@dataclass(frozen=True)
class AuditReport:
    """A complete deterministic audit report sealed with audit_sha256."""

    roots: tuple[str, ...]
    strict: bool
    files: tuple[ScannedFile, ...]
    findings: tuple[Finding, ...]
    rule_summary: dict[str, dict[str, int]]
    skipped: dict[str, int]
    audit_sha256: str

    @property
    def critical_findings(self) -> int:
        return sum(
            1
            for finding in self.findings
            if finding.severity == SEVERITY_CRITICAL
        )

    @property
    def advisory_findings(self) -> int:
        return len(self.findings) - self.critical_findings

    @property
    def skipped_total(self) -> int:
        return sum(self.skipped.values())

    @property
    def exit_code(self) -> int:
        return EXIT_FINDINGS if self.critical_findings else EXIT_OK


# ---------------------------------------------------------------------------
# Path classification
# ---------------------------------------------------------------------------


def is_secret_path(path: Path) -> bool:
    """Refuse credential-like paths by name, before anything is opened."""
    name = path.name.lower()
    if not name:
        return False
    if name in SECRET_EXACT_NAMES:
        return True
    if name.startswith(".env."):
        return True
    return name.endswith(SECRET_SUFFIXES)


def is_test_path(path: Path) -> bool:
    """Classify a path as test context from its directories and name."""
    if any(part.lower() in TEST_DIRECTORY_NAMES for part in path.parent.parts):
        return True
    name = path.name.lower()
    return name.startswith("test_") or name.endswith(TEST_FILE_SUFFIXES)


def language_for(path: Path) -> str | None:
    return LANGUAGE_BY_SUFFIX.get(path.suffix.lower())


# ---------------------------------------------------------------------------
# Comment masking and denylist awareness
# ---------------------------------------------------------------------------


def mask_comments(
    line: str, language: str, block_open: bool
) -> tuple[str, bool]:
    """Blank out comment spans while keeping string literals intact.

    Returns the masked line (comment characters replaced by spaces so column
    positions are preserved) and whether a ``/* ... */`` block comment is
    still open at the end of the line. The scanner is deliberately
    conservative: when quote tracking is ambiguous it keeps text as code, so
    an uncertain line can only produce an extra finding, never hide one.
    """
    style = COMMENT_STYLE_BY_LANGUAGE.get(language)
    if style is None:
        return line, False
    chars = list(line)
    length = len(line)
    index = 0
    if block_open:
        end = line.find("*/")
        if end < 0:
            return " " * length, True
        for position in range(end + 2):
            chars[position] = " "
        index = end + 2
    block_open = False
    quote = ""
    while index < length:
        char = line[index]
        if quote:
            if char == "\\":
                index += 2
                continue
            if char == quote:
                quote = ""
            index += 1
            continue
        if char in "\"'":
            quote = char
            index += 1
            continue
        if style == "hash" and char == "#":
            for position in range(index, length):
                chars[position] = " "
            break
        if style == "slash" and line.startswith("//", index):
            for position in range(index, length):
                chars[position] = " "
            break
        if style == "slash" and line.startswith("/*", index):
            end = line.find("*/", index + 2)
            if end < 0:
                for position in range(index, length):
                    chars[position] = " "
                block_open = True
                break
            for position in range(index, end + 2):
                chars[position] = " "
            index = end + 2
            continue
        index += 1
    return "".join(chars), block_open


def has_denylist_identifier(code: str) -> bool:
    """True when the code names a denylist constant such as HONEYPOT_PORTS."""
    for token in IDENTIFIER_PATTERN.findall(code):
        lowered = token.lower()
        parts = {part for part in lowered.split("_") if part}
        if parts & DENYLIST_WORDS:
            return True
        if any(lowered.startswith(word) for word in DENYLIST_WORDS):
            return True
    return False


def first_match(
    patterns: tuple[re.Pattern[str], ...], text: str
) -> re.Match[str] | None:
    for pattern in patterns:
        match = pattern.search(text)
        if match is not None:
            return match
    return None


def is_negated(text: str, start: int) -> bool:
    """True when a literal at ``start`` is directly preceded by a negation."""
    window = text[max(0, start - 48) : start]
    return NEGATION_PATTERN.search(window) is not None


def find_emoji(text: str) -> str | None:
    """Return the first emoji codepoint as U+XXXX, or None."""
    for char in text:
        if char in TEXT_SAFE_SYMBOLS:
            continue
        codepoint = ord(char)
        for low, high in EMOJI_RANGES:
            if low <= codepoint <= high:
                return f"U+{codepoint:04X}"
    return None


# ---------------------------------------------------------------------------
# Per-file scanning
# ---------------------------------------------------------------------------


def scan_source(
    text: str,
    display_path: str,
    language: str,
    base_context: str,
) -> tuple[tuple[Finding, ...], dict[str, int]]:
    """Apply every rule to one decoded source file.

    Findings in test context stay advisory (promoted only by ``--strict``);
    the raw Konektika database write rule is always critical.
    """
    findings: list[Finding] = []
    suppressed = {rule: 0 for rule in RULE_ORDER}
    is_code = language in CODE_LANGUAGES
    is_markdown = language in MARKDOWN_LANGUAGES
    file_mentions_db = KONEKTIKA_DB_PATTERN.search(text) is not None
    block_open = False
    rust_test_tail = False
    open_fence: tuple[int, str] | None = None

    for number, raw in enumerate(text.splitlines(), 1):
        if language == "rust" and raw.strip().startswith(RUST_TEST_MARKER):
            rust_test_tail = True
        context = (
            CONTEXT_TEST
            if rust_test_tail or base_context == CONTEXT_TEST
            else CONTEXT_PRODUCTION
        )
        severity = (
            SEVERITY_ADVISORY
            if context == CONTEXT_TEST
            else SEVERITY_CRITICAL
        )
        excerpt = raw.strip()[:MAX_EXCERPT]

        emoji = find_emoji(raw)
        if emoji is not None:
            findings.append(
                Finding(
                    rule=RULE_EMOJIS,
                    severity=severity,
                    path=display_path,
                    line=number,
                    context=context,
                    excerpt=excerpt,
                    message=f"emoji codepoint {emoji} in source or docs",
                )
            )

        if is_markdown:
            if raw.lstrip().startswith(MARKDOWN_FENCE):
                if open_fence is None:
                    open_fence = (number, excerpt)
                else:
                    open_fence = None
            continue

        if not is_code:
            continue

        masked, block_open = mask_comments(raw, language, block_open)
        denylisted = has_denylist_identifier(masked)

        for rule_id, patterns in TOKEN_RULES.items():
            match = first_match(patterns, masked)
            if match is None:
                continue
            if denylisted or is_negated(masked, match.start()):
                suppressed[rule_id] += 1
                continue
            findings.append(
                Finding(
                    rule=rule_id,
                    severity=severity,
                    path=display_path,
                    line=number,
                    context=context,
                    excerpt=excerpt,
                    message=f"blocked literal {match.group(0)!r}",
                )
            )

        if context == CONTEXT_PRODUCTION:
            stub = first_match(STUB_PATTERNS, raw)
            if stub is not None:
                if denylisted:
                    suppressed[RULE_STUBS] += 1
                else:
                    findings.append(
                        Finding(
                            rule=RULE_STUBS,
                            severity=SEVERITY_CRITICAL,
                            path=display_path,
                            line=number,
                            context=context,
                            excerpt=excerpt,
                            message=(
                                "production stub marker "
                                f"{stub.group(0)!r}"
                            ),
                        )
                    )

        rm_match = RM_RF_PATTERN.search(masked)
        if rm_match is not None:
            if denylisted or is_negated(masked, rm_match.start()):
                suppressed[RULE_RM_RF] += 1
            else:
                findings.append(
                    Finding(
                        rule=RULE_RM_RF,
                        severity=severity,
                        path=display_path,
                        line=number,
                        context=context,
                        excerpt=excerpt,
                        message=(
                            "destructive recursive delete "
                            f"{rm_match.group(0)!r}"
                        ),
                    )
                )

        if language == "rust" and context == CONTEXT_PRODUCTION:
            unsafe = first_match(RUST_PRODUCTION_PATTERNS, masked)
            if unsafe is not None:
                if denylisted:
                    suppressed[RULE_RUST_UNWRAP] += 1
                else:
                    findings.append(
                        Finding(
                            rule=RULE_RUST_UNWRAP,
                            severity=SEVERITY_CRITICAL,
                            path=display_path,
                            line=number,
                            context=context,
                            excerpt=excerpt,
                            message=(
                                "Rust production panic path "
                                f"{unsafe.group(0)!r}"
                            ),
                        )
                    )

        db_match = SQLITE_RW_PATTERN.search(masked)
        if db_match is None and file_mentions_db:
            db_match = DB_WRITE_PATTERN.search(masked)
        if db_match is not None:
            if denylisted:
                suppressed[RULE_KONEKTIKA_DB] += 1
            else:
                findings.append(
                    Finding(
                        rule=RULE_KONEKTIKA_DB,
                        severity=SEVERITY_CRITICAL,
                        path=display_path,
                        line=number,
                        context=context,
                        excerpt=excerpt,
                        message=(
                            "raw Konektika SEI database access "
                            f"{db_match.group(0)!r}"
                        ),
                    )
                )

    if is_markdown and open_fence is not None:
        number, excerpt = open_fence
        severity = (
            SEVERITY_ADVISORY
            if base_context == CONTEXT_TEST
            else SEVERITY_CRITICAL
        )
        findings.append(
            Finding(
                rule=RULE_FENCES,
                severity=severity,
                path=display_path,
                line=number,
                context=base_context,
                excerpt=excerpt,
                message="unclosed triple-backtick code fence",
            )
        )

    return tuple(findings), suppressed


# ---------------------------------------------------------------------------
# Tree collection and report assembly
# ---------------------------------------------------------------------------


def normalize_targets(targets: list[str]) -> tuple[Path, ...]:
    """Resolve every root; a missing root is a hard operational error."""
    normalized: list[Path] = []
    for target in targets:
        path = Path(target).expanduser()
        if not path.exists():
            raise AuditError(f"root does not exist: {path}")
        normalized.append(path.resolve())
    return tuple(sorted(set(normalized), key=str))


def collect_candidates(roots: tuple[Path, ...]) -> tuple[Path, ...]:
    """Walk every root once, pruning build, cache and VCS directories."""
    candidates: set[Path] = set()
    for root in roots:
        if not root.is_dir():
            candidates.add(root)
            continue
        stack = [root]
        while stack:
            directory = stack.pop()
            try:
                entries = sorted(directory.iterdir(), key=str)
            except OSError:
                continue
            for entry in entries:
                if entry.is_symlink():
                    candidates.add(entry)
                    continue
                if entry.is_dir():
                    if entry.name not in EXCLUDED_DIRECTORY_NAMES:
                        stack.append(entry)
                    continue
                candidates.add(entry)
    return tuple(sorted(candidates, key=str))


def audit_paths(
    targets: list[str] | list[Path],
    strict: bool = False,
) -> AuditReport:
    """Audit every file under the given roots (files may be roots too)."""
    roots = normalize_targets([str(target) for target in targets])
    skipped = {
        "secret_denied": 0,
        "symlink": 0,
        "too_large": 0,
        "unsupported_suffix": 0,
    }
    selected: list[Path] = []
    for path in collect_candidates(roots):
        if path.is_symlink():
            skipped["symlink"] += 1
            continue
        if not path.is_file():
            continue
        if is_secret_path(path):
            skipped["secret_denied"] += 1
            continue
        if language_for(path) is None:
            skipped["unsupported_suffix"] += 1
            continue
        try:
            size = path.stat().st_size
        except OSError as exc:
            raise AuditError(f"cannot stat {path}: {exc}") from exc
        if size > MAX_FILE_BYTES:
            skipped["too_large"] += 1
            continue
        selected.append(path)

    findings: list[Finding] = []
    scanned: list[ScannedFile] = []
    rule_summary = {
        rule: {"findings": 0, "suppressed": 0} for rule in RULE_ORDER
    }
    for path in selected:
        language = language_for(path)
        if language is None:  # defensive; selection already filtered
            skipped["unsupported_suffix"] += 1
            continue
        try:
            raw_bytes = path.read_bytes()
        except OSError as exc:
            raise AuditError(f"cannot read {path}: {exc}") from exc
        digest = hashlib.sha256(raw_bytes).hexdigest()
        text = raw_bytes.decode("utf-8", "replace")
        context = (
            CONTEXT_TEST if is_test_path(path) else CONTEXT_PRODUCTION
        )
        file_findings, file_suppressed = scan_source(
            text, str(path), language, context
        )
        findings.extend(file_findings)
        for rule, count in file_suppressed.items():
            rule_summary[rule]["suppressed"] += count
        for finding in file_findings:
            rule_summary[finding.rule]["findings"] += 1
        scanned.append(
            ScannedFile(
                path=str(path),
                sha256=digest,
                language=language,
                context=context,
                finding_count=len(file_findings),
            )
        )

    if strict:
        findings = [
            replace(finding, severity=SEVERITY_CRITICAL)
            if finding.severity == SEVERITY_ADVISORY
            else finding
            for finding in findings
        ]

    report = AuditReport(
        roots=tuple(str(root) for root in roots),
        strict=strict,
        files=tuple(sorted(scanned, key=lambda entry: entry.path)),
        findings=tuple(sorted(findings, key=lambda finding: finding.sort_key)),
        rule_summary=rule_summary,
        skipped=skipped,
        audit_sha256="",
    )
    return replace(report, audit_sha256=compute_audit_sha256(report))


# ---------------------------------------------------------------------------
# Deterministic receipt
# ---------------------------------------------------------------------------


def canonical_json(payload: object) -> str:
    """Stable JSON encoding used for hashing."""
    return json.dumps(
        payload, sort_keys=True, separators=(",", ":"), ensure_ascii=True
    )


def report_payload(report: AuditReport) -> dict[str, object]:
    """Canonical content of a report, excluding its own hash."""
    return {
        "schema_version": SCHEMA_VERSION,
        "generator": GENERATOR,
        "strict": report.strict,
        "roots": list(report.roots),
        "files": [entry.to_dict() for entry in report.files],
        "findings": [finding.to_dict() for finding in report.findings],
        "rule_summary": report.rule_summary,
        "skipped": dict(sorted(report.skipped.items())),
    }


def compute_audit_sha256(report: AuditReport) -> str:
    """SHA-256 over the canonical report payload."""
    return hashlib.sha256(
        canonical_json(report_payload(report)).encode("utf-8")
    ).hexdigest()


def report_to_dict(report: AuditReport) -> dict[str, object]:
    """Report payload plus derived summary and its receipt hash."""
    payload = report_payload(report)
    payload["summary"] = {
        "findings_total": len(report.findings),
        "critical_findings": report.critical_findings,
        "advisory_findings": report.advisory_findings,
    }
    payload["audit_sha256"] = report.audit_sha256
    return payload


def render_json(report: AuditReport) -> str:
    """Deterministic, sorted JSON rendering with a trailing newline."""
    return json.dumps(report_to_dict(report), indent=2, sort_keys=True) + "\n"


# ---------------------------------------------------------------------------
# Human rendering
# ---------------------------------------------------------------------------


def format_text_report(report: AuditReport) -> str:
    """Institutional plain-text report (no emojis, no color)."""
    lines = [
        "Wright OSS v5.0 Preflight Audit (fail-closed static verifier)",
        f"schema: {SCHEMA_VERSION}",
        f"strict: {'on' if report.strict else 'off'}",
    ]
    for root in report.roots:
        lines.append(f"root: {root}")
    lines.append(
        f"files: {len(report.files)} scanned, {report.skipped_total} skipped"
    )
    if report.skipped_total:
        detail = ", ".join(
            f"{reason}={count}"
            for reason, count in sorted(report.skipped.items())
            if count
        )
        lines.append(f"skipped: {detail}")
    lines.append(f"rules: {len(RULE_ORDER)} enabled")
    for finding in report.findings:
        lines.append("")
        lines.append(
            f"{finding.severity.upper():8} {finding.rule} "
            f"{finding.path}:{finding.line} [{finding.context}]"
        )
        lines.append(f"  {finding.message}")
        if finding.excerpt:
            lines.append(f"  > {finding.excerpt}")
    lines.append("")
    lines.append(
        f"summary: findings={len(report.findings)} "
        f"critical={report.critical_findings} "
        f"advisory={report.advisory_findings}"
    )
    for rule in RULE_ORDER:
        stats = report.rule_summary.get(rule, {})
        lines.append(
            f"  {rule:<26} findings={stats.get('findings', 0)} "
            f"suppressed={stats.get('suppressed', 0)}"
        )
    lines.append(f"audit_sha256: {report.audit_sha256}")
    verdict = "FAIL" if report.exit_code else "PASS"
    lines.append(f"result: {verdict} (exit {report.exit_code})")
    return "\n".join(lines)


# ---------------------------------------------------------------------------
# CLI
# ---------------------------------------------------------------------------


def build_parser() -> argparse.ArgumentParser:
    """Command line interface for the preflight audit."""
    parser = argparse.ArgumentParser(
        prog=GENERATOR,
        description=(
            "Wright OSS v5.0 Preflight Audit: fail-closed static verifier "
            "for hallucinated endpoints, honeypot dials, raw Konektika SEI "
            "database writes, production stubs, destructive deletes, Rust "
            "production unwraps, emojis and unbalanced Markdown fences."
        ),
        epilog=(
            "Exit codes: 0 no critical findings, 1 operational error, "
            "2 critical findings (advisories are promoted by --strict)."
        ),
    )
    parser.add_argument(
        "--roots",
        nargs="+",
        required=True,
        metavar="PATH",
        help="source root directories (or individual files) to audit",
    )
    parser.add_argument(
        "--json",
        action="store_true",
        help="emit deterministic JSON with audit_sha256",
    )
    parser.add_argument(
        "--strict",
        action="store_true",
        help="promote advisory findings from test context to critical",
    )
    return parser


def main(argv: list[str] | None = None) -> int:
    """Entry point; returns the process exit code."""
    args = build_parser().parse_args(argv)
    try:
        report = audit_paths(args.roots, strict=args.strict)
    except AuditError as exc:
        sys.stderr.write(f"{GENERATOR}: error: {exc}\n")
        return EXIT_ERROR
    if args.json:
        sys.stdout.write(render_json(report))
    else:
        sys.stdout.write(format_text_report(report))
        sys.stdout.write("\n")
    return report.exit_code


if __name__ == "__main__":
    raise SystemExit(main())
