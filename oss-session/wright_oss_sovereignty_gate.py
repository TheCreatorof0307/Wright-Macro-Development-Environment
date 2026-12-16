#!/usr/bin/env python3
"""Wright OSS Sovereignty & Institutional Compliance Gate.

Fast, zero-dependency, fail-closed static enforcement of seven hard
sovereignty paradigm invariants across the Wright OSS Rust kernel modules
and the Wright OSS Python session tooling.

Scope
-----
Rust: ``crates/wright-kerneld/src/oss_*.rs``
Python: ``oss-session/wright_oss_*.py`` (test modules excluded)

Invariants
----------
1. Forbid-unsafe modules never contain an unsafe block in production code.
2. No outbound call to an external LLM vendor or the NIM thinking proxy.
3. No connection target is a decoy honeypot port.
4. No raw SQL mutation targets the live SEI database or developmental stage.
5. No file-write operation targets a protected SaaS.Dex product root.
6. No Unicode emoji appears in scanned production sources.
7. No recursive removal invocation appears in production code.

Guarantees
----------
- Pure static analysis: zero sockets, zero builds, zero subprocesses.
- Read-only: source files are only ever opened for reading.
- Secret files (credential stores, private keys, env files) are skipped
  by name before any read is attempted.
- Deterministic: the same tree yields the same ``gate_sha256`` receipt.

Exit codes
----------
0   every invariant passed
2   at least one invariant failed
"""

from __future__ import annotations

import argparse
import hashlib
import json
import re
import sys
from dataclasses import dataclass
from pathlib import Path

GATE_NAME = "wright-oss-sovereignty-gate"
GATE_VERSION = "1.0.0"
DEFAULT_ROOT = Path(__file__).resolve().parent.parent
RUST_SOURCE_DIR = Path("crates") / "wright-kerneld" / "src"
PYTHON_SOURCE_DIR = Path("oss-session")
RUST_SOURCE_GLOB = "oss_*.rs"
PYTHON_SOURCE_GLOB = "wright_oss_*.py"
EXIT_PASS = 0
EXIT_VIOLATION = 2
UTF8 = "utf-8"
MAX_EXCERPT = 140
MAX_TABLE_WIDTH = 96

# ---------------------------------------------------------------------------
# Blocklist definitions
#
# Every forbidden literal lives inside a constant whose name carries a
# blocklist keyword, so the gate never reports its own denylist as a
# violation. Detection patterns are assembled from these constants instead
# of repeating the literals.
# ---------------------------------------------------------------------------

BLOCKED_EXTERNAL_LLM_HOSTS: tuple[str, ...] = (
    "api.openai.com",
    "api.anthropic.com",
    "generativelanguage.googleapis.com",
    "integrate.api.nvidia.com",
)
BLOCKED_NIM_PORT = 8030
HONEYPOT_PORTS: tuple[int, ...] = (2222, 3307, 5433, 6380)
PROTECTED_SEI_DB_MARKERS: tuple[str, ...] = (
    "konektika.db",
    "developmental_stage",
)
BLOCKED_SQL_MUTATION_VERBS: tuple[str, ...] = (
    "INSERT",
    "UPDATE",
    "DELETE",
    "DROP",
    "ALTER",
)
PROTECTED_PRODUCT_ROOTS: tuple[str, ...] = (
    "Account- SaaS Dex",
    "SaaS-Dex-Shipping",
)
BLOCKED_RM_RF_MARKERS: tuple[str, ...] = (
    "rm -rf",
    "rm -fr",
    "rm -r -f",
    "rm -f -r",
    "rm --recursive --force",
    "rm --force --recursive",
)
BLOCKED_SECRET_NAME_MARKERS: tuple[str, ...] = (
    ".env",
    ".secrets",
    ".key",
    ".gpg",
    ".pem",
    ".p12",
    ".pfx",
    ".npmrc",
    "password",
    "credential",
    "id_rsa",
)
BLOCKED_WRITE_VERBS: tuple[str, ...] = (
    "open(",
    "write_text",
    "write_bytes",
    "unlink",
    "remove(",
    "remove_file",
    "remove_dir",
    "rmtree",
    "rename",
    "replace(",
    "copyfile",
    "copytree",
    "shutil.copy",
    "shutil.move",
    "mkdir",
    "rmdir",
    "touch",
    "chmod",
    "truncate",
    "File::create",
    "OpenOptions",
    "fs::write",
    "set_permissions",
)
EMOJI_RANGES: tuple[tuple[int, int], ...] = (
    (0x1F000, 0x1FAFF),
    (0x2600, 0x26FF),
    (0x2700, 0x27BF),
    (0x2B00, 0x2BFF),
    (0xFE0F, 0xFE0F),
)
TEXT_SAFE_CODEPOINTS = frozenset({0x2713, 0x2714, 0x2717, 0x2718})

BLOCKLIST_NAME_KEYWORDS: tuple[str, ...] = (
    "BLOCK",
    "FORBID",
    "DENY",
    "HONEYPOT",
    "REFUS",
    "BANNED",
    "PROHIBIT",
    "DECOY",
    "QUARANTINE",
    "PROTECT",
)
BLOCKLIST_CONTEXT_WORDS = frozenset(
    {
        "never",
        "no",
        "not",
        "without",
        "avoid",
        "avoids",
        "avoiding",
        "refuse",
        "refuses",
        "refused",
        "forbid",
        "forbids",
        "forbidden",
        "deny",
        "denies",
        "denied",
        "block",
        "blocks",
        "blocked",
        "honeypot",
        "honeypots",
        "decoy",
        "decoys",
        "banned",
        "prohibited",
        "quarantine",
        "quarantined",
        "unroutable",
        "airgap",
        "air-gapped",
        "reject",
        "rejects",
        "rejected",
    }
)

# ---------------------------------------------------------------------------
# Detection patterns (assembled from the blocklists above)
# ---------------------------------------------------------------------------

BLOCKED_EXTERNAL_LLM_HOST_RE = re.compile(
    "|".join(re.escape(host) for host in BLOCKED_EXTERNAL_LLM_HOSTS),
    re.IGNORECASE,
)
BLOCKED_NIM_PORT_RE = re.compile(
    rf"(?<![0-9A-Za-z_]){BLOCKED_NIM_PORT}(?![0-9A-Za-z_])"
)
HONEYPOT_PORT_RE = re.compile(
    r"(?<![0-9A-Za-z_])(?:"
    + "|".join(str(port) for port in HONEYPOT_PORTS)
    + r")(?![0-9A-Za-z_])"
)
BLOCKED_SQL_MUTATION_RE = re.compile(
    r"\b(?:" + "|".join(BLOCKED_SQL_MUTATION_VERBS) + r")\b",
    re.IGNORECASE,
)
PROTECTED_SEI_DB_RE = re.compile(
    "|".join(re.escape(marker) for marker in PROTECTED_SEI_DB_MARKERS),
    re.IGNORECASE,
)
PROTECTED_PRODUCT_ROOT_RE = re.compile(
    "|".join(re.escape(root) for root in PROTECTED_PRODUCT_ROOTS),
    re.IGNORECASE,
)
BLOCKED_WRITE_VERB_RE = re.compile(
    "|".join(re.escape(verb) for verb in BLOCKED_WRITE_VERBS),
    re.IGNORECASE,
)
RM_RF_SEPARATOR = r"(?:\s+|[\"']?\s*,\s*[\"']?)"
BLOCKED_RM_RF_RE = re.compile(
    "(?i)"
    + "|".join(
        r"\b" + RM_RF_SEPARATOR.join(re.escape(part) for part in marker.split())
        for marker in BLOCKED_RM_RF_MARKERS
    )
)
CONNECT_CONTEXT_RE = re.compile(
    r"(?i)\b(?:https?|url|uri|endpoint|connect|socket|tcp|client|request"
    r"|post|proxy|addr|address|dial|fetch|curl|wget)\b"
)
TEST_CONTEXT_RE = re.compile(
    r"(?i)(?:^|_)(?:test|tests|selftest|deny|denylist|reject|block|blocked"
    r"|refuse|refusal|adversarial|fixture|demo)(?:_|$)"
)
FORBID_UNSAFE_ATTRIBUTE_RE = re.compile(r"#!\[forbid\(unsafe_code\)\]")
UNSAFE_KEYWORD_RE = re.compile(r"\bunsafe\b")
RUST_TEST_MARKER_RE = re.compile(r"^\s*#\[cfg\(test\)\]")
RUST_RAW_STRING_RE = re.compile(r'(?:br|r)(#*)"')
RUST_CHAR_RE = re.compile(
    r"'(?:\\(?:[nrt0\\'\"x]|u\{[0-9a-fA-F]+\})|[^\\'\n])'"
)
PYTHON_DEF_RE = re.compile(r"^(?:async\s+)?def\s+([A-Za-z_][A-Za-z0-9_]*)")
TOP_LEVEL_ASSIGN_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*\s*(?::[^=]*)?=")
IDENTIFIER_RE = re.compile(r"[A-Za-z_][A-Za-z0-9_]*")
ALL_CAPS_RE = re.compile(r"^_*[A-Z][A-Z0-9_]*$")
BLOCKLIST_KEY_LINE_RE = re.compile(r'^\s*"([A-Za-z0-9_]+)"\s*:')
DECLARATION_RE = re.compile(
    r"^\s*(?:pub\s+)?(?:const|static)\s+([A-Za-z_][A-Za-z0-9_]*)"
    r"|^\s*([A-Z][A-Z0-9_]*)\s*(?::[^=]*)?="
)
REGEX_COMPILE_RE = re.compile(r"\bre\.compile\s*\(")


# ---------------------------------------------------------------------------
# Rule catalog
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class RuleSpec:
    """One enforced sovereignty invariant."""

    rule_id: str
    title: str


RULES: tuple[RuleSpec, ...] = (
    RuleSpec(
        "NO_FORBID_UNSAFE_VIOLATION",
        "forbid(unsafe_code) modules stay unsafe-free in production",
    ),
    RuleSpec(
        "NO_EXTERNAL_LLM_CALLS",
        "zero outbound external LLM or NIM proxy calls",
    ),
    RuleSpec(
        "NO_HONEYPOT_CONNECT",
        "zero connections to decoy honeypot ports",
    ),
    RuleSpec(
        "NO_RAW_KONEKTIKA_DB_WRITE",
        "zero raw SQL mutations against the live SEI database",
    ),
    RuleSpec(
        "NO_SAASDEX_WHITE_GLOVE_MUTATION",
        "zero file writes into protected SaaS.Dex product roots",
    ),
    RuleSpec(
        "NO_EMOJI_IN_PRODUCTION",
        "zero Unicode emoji in scanned production sources",
    ),
    RuleSpec(
        "NO_UNBOUNDED_RM_RF",
        "zero recursive removal invocations in production code",
    ),
)


# ---------------------------------------------------------------------------
# Dataclasses
# ---------------------------------------------------------------------------


class GateError(ValueError):
    """The requested root is missing or otherwise unauditable."""


@dataclass(frozen=True)
class Violation:
    """One invariant violation at one source line."""

    rule_id: str
    path: str
    line: int
    excerpt: str


@dataclass(frozen=True)
class FileDigest:
    """One attested source file."""

    path: str
    sha256: str


@dataclass(frozen=True)
class RuleVerdict:
    """The verdict of one invariant across every scanned file."""

    rule_id: str
    title: str
    violations: tuple[Violation, ...]

    @property
    def passed(self) -> bool:
        return not self.violations


@dataclass(frozen=True)
class GateReport:
    """A complete deterministic gate report sealed with gate_sha256."""

    root: str
    files: tuple[FileDigest, ...]
    verdicts: tuple[RuleVerdict, ...]
    gate_sha256: str
    passed: bool
    exit_code: int


@dataclass(frozen=True)
class SourceView:
    """One decoded source file with its masked and classified lines."""

    path: Path
    relative_path: str
    language: str
    sha256: str
    lines: tuple[str, ...]
    code_lines: tuple[str, ...]
    structure_lines: tuple[str, ...]
    test_context: tuple[bool, ...]
    allowlisted: tuple[bool, ...]
    regex_region: tuple[bool, ...]


# ---------------------------------------------------------------------------
# Path classification and safe loading
# ---------------------------------------------------------------------------


def is_secret_path(path: Path) -> bool:
    """Refuse credential-like paths by name, before anything is opened."""
    name = path.name.lower()
    if not name:
        return False
    if name in {".env", ".npmrc"} or name.startswith(".env."):
        return True
    if name.startswith(".secrets") or ".secrets." in name:
        return True
    if name.endswith((".key", ".gpg", ".pem", ".p12", ".pfx")):
        return True
    if "password" in name or "credential" in name:
        return True
    return name in {"id_rsa", "id_dsa", "id_ecdsa", "id_ed25519"}


def discover_source_files(root: Path) -> tuple[Path, ...]:
    """List the Rust kernel modules and Python session tools to scan."""
    candidates: list[Path] = []
    rust_dir = root / RUST_SOURCE_DIR
    if rust_dir.is_dir():
        candidates.extend(sorted(rust_dir.glob(RUST_SOURCE_GLOB)))
    python_dir = root / PYTHON_SOURCE_DIR
    if python_dir.is_dir():
        for path in sorted(python_dir.glob(PYTHON_SOURCE_GLOB)):
            if path.name.startswith("test_"):
                continue
            candidates.append(path)
    return tuple(
        path
        for path in candidates
        if path.is_file() and not is_secret_path(path)
    )


def load_source(path: Path) -> bytes:
    """Read one source file, refusing secret paths before any open."""
    if is_secret_path(path):
        raise PermissionError(f"secret path is never read: {path.name}")
    return path.read_bytes()


# ---------------------------------------------------------------------------
# Masking: comments, strings, docstrings
# ---------------------------------------------------------------------------


def _split_masked(chars: list[str]) -> tuple[str, ...]:
    return tuple("".join(chars).split("\n"))


def _previous_is_identifier(text: str, index: int) -> bool:
    if index == 0:
        return False
    previous = text[index - 1]
    return previous.isalnum() or previous == "_"


def _rust_masks(text: str) -> tuple[tuple[str, ...], tuple[str, ...]]:
    """Blank comments in both views and strings in the structure view."""
    length = len(text)
    no_comments = list(text)
    structure = list(text)
    index = 0
    while index < length:
        pair = text[index : index + 2]
        if pair == "//":
            end = text.find("\n", index)
            if end < 0:
                end = length
            for position in range(index, end):
                no_comments[position] = " "
                structure[position] = " "
            index = end
            continue
        if pair == "/*":
            depth = 1
            end = index + 2
            while end < length and depth:
                if text.startswith("/*", end):
                    depth += 1
                    end += 2
                elif text.startswith("*/", end):
                    depth -= 1
                    end += 2
                else:
                    end += 1
            for position in range(index, min(end, length)):
                if text[position] != "\n":
                    no_comments[position] = " "
                    structure[position] = " "
            index = end
            continue
        raw_match = None
        if text[index] in "br" and not _previous_is_identifier(text, index):
            raw_match = RUST_RAW_STRING_RE.match(text, index)
        if raw_match is not None:
            hashes = raw_match.group(1)
            closing = '"' + hashes
            end = text.find(closing, raw_match.end())
            end = length if end < 0 else end + len(closing)
            for position in range(index, end):
                if text[position] != "\n":
                    structure[position] = " "
            index = end
            continue
        if text[index] == '"':
            end = index + 1
            while end < length:
                inner = text[end]
                if inner == "\\":
                    end += 2
                    continue
                if inner == '"':
                    end += 1
                    break
                end += 1
            for position in range(index, min(end, length)):
                if text[position] != "\n":
                    structure[position] = " "
            index = end
            continue
        if text[index] == "'":
            char_match = RUST_CHAR_RE.match(text, index)
            if char_match is not None:
                end = char_match.end()
                for position in range(index, end):
                    if text[position] != "\n":
                        structure[position] = " "
                index = end
                continue
        index += 1
    return _split_masked(no_comments), _split_masked(structure)


def _python_masks(text: str) -> tuple[tuple[str, ...], tuple[str, ...]]:
    """Blank comments and docstrings in both views, strings in structure."""
    length = len(text)
    no_comments = list(text)
    structure = list(text)
    depth = 0
    index = 0
    while index < length:
        char = text[index]
        if char == "#":
            end = text.find("\n", index)
            if end < 0:
                end = length
            for position in range(index, end):
                no_comments[position] = " "
                structure[position] = " "
            index = end
            continue
        triple = text[index : index + 3]
        if triple in ('"""', "'''"):
            line_start = text.rfind("\n", 0, index) + 1
            prefix = text[line_start:index].strip()
            is_doc = depth == 0 and re.fullmatch(r"[rRuUbB]*", prefix) is not None
            end = text.find(triple, index + 3)
            end = length if end < 0 else end + 3
            for position in range(index, end):
                if text[position] == "\n":
                    continue
                structure[position] = " "
                if is_doc:
                    no_comments[position] = " "
            index = end
            continue
        if char in ('"', "'"):
            quote = char
            end = index + 1
            while end < length:
                inner = text[end]
                if inner == "\\":
                    end += 2
                    continue
                if inner == quote:
                    end += 1
                    break
                if inner == "\n":
                    break
                end += 1
            for position in range(index, min(end, length)):
                if text[position] != "\n":
                    structure[position] = " "
            index = end
            continue
        if char in "([{":
            depth += 1
        elif char in ")]}":
            depth = max(0, depth - 1)
        index += 1
    return _split_masked(no_comments), _split_masked(structure)


# ---------------------------------------------------------------------------
# Context classification
# ---------------------------------------------------------------------------


def _rust_test_context(structure_lines: tuple[str, ...]) -> tuple[bool, ...]:
    flags: list[bool] = []
    in_tests = False
    for line in structure_lines:
        if RUST_TEST_MARKER_RE.match(line):
            in_tests = True
        flags.append(in_tests)
    return tuple(flags)


def _python_test_context(code_lines: tuple[str, ...]) -> tuple[bool, ...]:
    flags: list[bool] = []
    current = ""
    for line in code_lines:
        if re.match(r"^(?:async\s+)?def\s+", line):
            match = PYTHON_DEF_RE.match(line)
            current = match.group(1) if match else ""
        elif current and line and not line[0].isspace():
            stripped = line.lstrip()
            if (
                stripped.startswith(("def ", "async def ", "class ", "if __name__", "@"))
                or TOP_LEVEL_ASSIGN_RE.match(line)
            ):
                current = ""
        flags.append(bool(current) and TEST_CONTEXT_RE.search(current) is not None)
    return tuple(flags)


def _bracket_balance(line: str) -> int:
    balance = 0
    for char in line:
        if char in "([{":
            balance += 1
        elif char in ")]}":
            balance -= 1
    return balance


def _continues(raw_line: str, structure_line: str) -> bool:
    raw = raw_line.rstrip()
    if raw.lstrip().startswith(("//", "#", "/*", "*")):
        return True
    if raw.endswith(("=", ",", "(", "[", "{", "\\")):
        return True
    return _bracket_balance(structure_line) > 0


def _is_region_terminal(structure_line: str) -> bool:
    stripped = structure_line.strip()
    if not stripped:
        return False
    return stripped[0] in "])}," or stripped.endswith(";")


def _has_blocklist_keyword(name: str) -> bool:
    upper = name.upper()
    return any(keyword in upper for keyword in BLOCKLIST_NAME_KEYWORDS)


def _blocklist_declaration(structure_line: str) -> bool:
    match = DECLARATION_RE.match(structure_line)
    if match is None:
        return False
    name = next((group for group in match.groups() if group), "")
    return _has_blocklist_keyword(name)


def _regex_compile_start(structure_line: str) -> bool:
    return REGEX_COMPILE_RE.search(structure_line) is not None


def _declaration_regions(
    raw_lines: tuple[str, ...],
    structure_lines: tuple[str, ...],
    start_predicate,
) -> tuple[bool, ...]:
    """Mark multi-line constant/pattern definition regions."""
    flags: list[bool] = []
    active = False
    depth = 0
    for raw, structure in zip(raw_lines, structure_lines):
        if not active:
            if start_predicate(structure):
                active = True
                depth = _bracket_balance(structure)
                flags.append(True)
                if depth <= 0 and not _continues(raw, structure):
                    active = False
            else:
                flags.append(False)
            continue
        depth += _bracket_balance(structure)
        if depth <= 0 and not _continues(raw, structure):
            flags.append(_is_region_terminal(structure))
            active = False
        else:
            flags.append(True)
    return tuple(flags)


def _line_is_allowlisted(code: str) -> bool:
    if not code.strip():
        return True
    key_match = BLOCKLIST_KEY_LINE_RE.match(code)
    if key_match is not None and _has_blocklist_keyword(key_match.group(1)):
        return True
    for token in IDENTIFIER_RE.findall(code):
        if ALL_CAPS_RE.match(token) and _has_blocklist_keyword(token):
            return True
        if token.lower() in BLOCKLIST_CONTEXT_WORDS:
            return True
    return False


# ---------------------------------------------------------------------------
# Source view construction
# ---------------------------------------------------------------------------


def build_source_view(path: Path, root: Path) -> SourceView:
    """Decode, mask and classify one source file without writing anything."""
    raw = load_source(path)
    text = raw.decode(UTF8)
    if path.suffix == ".rs":
        language = "rust"
        code_lines, structure_lines = _rust_masks(text)
        test_context = _rust_test_context(structure_lines)
    else:
        language = "python"
        code_lines, structure_lines = _python_masks(text)
        test_context = _python_test_context(code_lines)
    raw_lines = tuple(text.split("\n"))
    blocklist_regions = _declaration_regions(
        raw_lines, structure_lines, _blocklist_declaration
    )
    regex_regions = _declaration_regions(
        raw_lines, structure_lines, _regex_compile_start
    )
    allowlisted = tuple(
        region or _line_is_allowlisted(code)
        for region, code in zip(blocklist_regions, code_lines)
    )
    return SourceView(
        path=path,
        relative_path=path.relative_to(root).as_posix(),
        language=language,
        sha256=hashlib.sha256(raw).hexdigest(),
        lines=raw_lines,
        code_lines=code_lines,
        structure_lines=structure_lines,
        test_context=test_context,
        allowlisted=allowlisted,
        regex_region=regex_regions,
    )


# ---------------------------------------------------------------------------
# Invariant checkers
# ---------------------------------------------------------------------------


def _ascii_excerpt(text: str) -> str:
    escaped = text.strip().encode("ascii", "backslashreplace").decode("ascii")
    if len(escaped) > MAX_EXCERPT:
        escaped = escaped[: MAX_EXCERPT - 3] + "..."
    return escaped


def _violation(rule_id: str, view: SourceView, index: int) -> Violation:
    return Violation(
        rule_id=rule_id,
        path=view.relative_path,
        line=index + 1,
        excerpt=_ascii_excerpt(view.lines[index]),
    )


def _production_indices(view: SourceView):
    for index, line in enumerate(view.code_lines):
        if view.test_context[index] or view.allowlisted[index]:
            continue
        if not line.strip():
            continue
        yield index


CONTEXT_WINDOW_RADIUS = 2


def _context_window(view: SourceView, index: int) -> tuple[int, ...]:
    """Production line indices within the marker window around ``index``."""
    low = max(0, index - CONTEXT_WINDOW_RADIUS)
    high = min(len(view.code_lines), index + CONTEXT_WINDOW_RADIUS + 1)
    return tuple(
        near for near in range(low, high) if not view.test_context[near]
    )


def check_forbid_unsafe(view: SourceView) -> list[Violation]:
    """Invariant 1: forbid(unsafe_code) modules stay unsafe-free."""
    if view.language != "rust":
        return []
    if not any(
        FORBID_UNSAFE_ATTRIBUTE_RE.search(line)
        for line in view.structure_lines
    ):
        return []
    violations: list[Violation] = []
    for index in _production_indices(view):
        if UNSAFE_KEYWORD_RE.search(view.structure_lines[index]):
            violations.append(
                _violation("NO_FORBID_UNSAFE_VIOLATION", view, index)
            )
    return violations


def check_external_llm(view: SourceView) -> list[Violation]:
    """Invariant 2: zero outbound external LLM or NIM proxy calls."""
    violations: list[Violation] = []
    for index in _production_indices(view):
        line = view.code_lines[index]
        host_hit = BLOCKED_EXTERNAL_LLM_HOST_RE.search(line)
        port_hit = BLOCKED_NIM_PORT_RE.search(line) and CONNECT_CONTEXT_RE.search(
            line
        )
        if host_hit or port_hit:
            violations.append(_violation("NO_EXTERNAL_LLM_CALLS", view, index))
    return violations


def check_honeypot(view: SourceView) -> list[Violation]:
    """Invariant 3: zero connections to decoy honeypot ports."""
    violations: list[Violation] = []
    for index in _production_indices(view):
        if HONEYPOT_PORT_RE.search(view.code_lines[index]):
            violations.append(_violation("NO_HONEYPOT_CONNECT", view, index))
    return violations


def check_konektika_db_write(view: SourceView) -> list[Violation]:
    """Invariant 4: zero raw SQL mutations against the live SEI database."""
    violations: list[Violation] = []
    for index in _production_indices(view):
        if view.regex_region[index]:
            continue
        line = view.code_lines[index]
        if not BLOCKED_SQL_MUTATION_RE.search(line):
            continue
        if any(
            PROTECTED_SEI_DB_RE.search(view.code_lines[near])
            for near in _context_window(view, index)
        ):
            violations.append(
                _violation("NO_RAW_KONEKTIKA_DB_WRITE", view, index)
            )
    return violations


def check_saasdex_mutation(view: SourceView) -> list[Violation]:
    """Invariant 5: zero file writes into protected SaaS.Dex roots."""
    violations: list[Violation] = []
    for index in _production_indices(view):
        line = view.code_lines[index]
        if not PROTECTED_PRODUCT_ROOT_RE.search(line):
            continue
        if any(
            BLOCKED_WRITE_VERB_RE.search(view.code_lines[near])
            for near in _context_window(view, index)
        ):
            violations.append(
                _violation("NO_SAASDEX_WHITE_GLOVE_MUTATION", view, index)
            )
    return violations


def _contains_emoji(text: str) -> bool:
    for char in text:
        code_point = ord(char)
        if code_point in TEXT_SAFE_CODEPOINTS:
            continue
        for low, high in EMOJI_RANGES:
            if low <= code_point <= high:
                return True
    return False


def check_emoji(view: SourceView) -> list[Violation]:
    """Invariant 6: zero Unicode emoji anywhere in a scanned source file."""
    violations: list[Violation] = []
    for index, line in enumerate(view.lines):
        if _contains_emoji(line):
            violations.append(_violation("NO_EMOJI_IN_PRODUCTION", view, index))
    return violations


def check_rm_rf(view: SourceView) -> list[Violation]:
    """Invariant 7: zero recursive removal invocations."""
    violations: list[Violation] = []
    for index in _production_indices(view):
        if BLOCKED_RM_RF_RE.search(view.code_lines[index]):
            violations.append(_violation("NO_UNBOUNDED_RM_RF", view, index))
    return violations


CHECKERS = {
    "NO_FORBID_UNSAFE_VIOLATION": check_forbid_unsafe,
    "NO_EXTERNAL_LLM_CALLS": check_external_llm,
    "NO_HONEYPOT_CONNECT": check_honeypot,
    "NO_RAW_KONEKTIKA_DB_WRITE": check_konektika_db_write,
    "NO_SAASDEX_WHITE_GLOVE_MUTATION": check_saasdex_mutation,
    "NO_EMOJI_IN_PRODUCTION": check_emoji,
    "NO_UNBOUNDED_RM_RF": check_rm_rf,
}


# ---------------------------------------------------------------------------
# Gate execution and deterministic receipt
# ---------------------------------------------------------------------------


def canonical_json(payload: object) -> str:
    """Stable JSON encoding used for hashing."""
    return json.dumps(
        payload, sort_keys=True, separators=(",", ":"), ensure_ascii=True
    )


def _compute_gate_sha256(
    files: tuple[FileDigest, ...], verdicts: tuple[RuleVerdict, ...]
) -> str:
    receipt = {
        "gate": GATE_NAME,
        "version": GATE_VERSION,
        "files": [
            {"path": entry.path, "sha256": entry.sha256} for entry in files
        ],
        "invariants": [
            {
                "rule": verdict.rule_id,
                "passed": verdict.passed,
                "findings": [
                    [violation.path, violation.line]
                    for violation in verdict.violations
                ],
            }
            for verdict in verdicts
        ],
    }
    return hashlib.sha256(canonical_json(receipt).encode(UTF8)).hexdigest()


def run_gate(root: Path | str) -> GateReport:
    """Run every invariant against the tree under ``root``."""
    resolved = Path(root).expanduser().resolve()
    if not resolved.is_dir():
        raise GateError(f"root is not a directory: {resolved}")
    paths = discover_source_files(resolved)
    if not paths:
        raise GateError(f"no scannable sources under root: {resolved}")
    views = tuple(build_source_view(path, resolved) for path in paths)
    files = tuple(
        FileDigest(path=view.relative_path, sha256=view.sha256)
        for view in views
    )
    verdicts: list[RuleVerdict] = []
    for spec in RULES:
        checker = CHECKERS[spec.rule_id]
        violations: list[Violation] = []
        for view in views:
            violations.extend(checker(view))
        violations.sort(key=lambda entry: (entry.path, entry.line))
        verdicts.append(
            RuleVerdict(
                rule_id=spec.rule_id,
                title=spec.title,
                violations=tuple(violations),
            )
        )
    sealed = tuple(verdicts)
    digest = _compute_gate_sha256(files, sealed)
    passed = all(verdict.passed for verdict in sealed)
    return GateReport(
        root=str(resolved),
        files=files,
        verdicts=sealed,
        gate_sha256=digest,
        passed=passed,
        exit_code=EXIT_PASS if passed else EXIT_VIOLATION,
    )


# ---------------------------------------------------------------------------
# Rendering
# ---------------------------------------------------------------------------


def _render_table(headers: tuple[str, ...], rows: list[tuple[str, ...]]) -> list[str]:
    widths = [len(header) for header in headers]
    for row in rows:
        for position, cell in enumerate(row):
            widths[position] = max(widths[position], len(cell))
    widths = [min(width, MAX_TABLE_WIDTH) for width in widths]
    separator = "+" + "+".join("-" * (width + 2) for width in widths) + "+"

    def render_row(row: tuple[str, ...]) -> str:
        cells = []
        for cell, width in zip(row, widths):
            clipped = cell if len(cell) <= width else cell[: width - 3] + "..."
            cells.append(" " + clipped.ljust(width) + " ")
        return "|" + "|".join(cells) + "|"

    lines = [separator, render_row(headers), separator]
    lines.extend(render_row(row) for row in rows)
    lines.append(separator)
    return lines


def render_table(report: GateReport) -> str:
    """Render the human-readable ASCII report."""
    lines = [
        f"{GATE_NAME} v{GATE_VERSION}",
        f"root: {report.root}",
        f"files scanned: {len(report.files)}",
        "",
    ]
    lines.extend(
        _render_table(
            ("invariant", "verdict", "findings"),
            [
                (
                    verdict.rule_id,
                    "PASS" if verdict.passed else "FAIL",
                    str(len(verdict.violations)),
                )
                for verdict in report.verdicts
            ],
        )
    )
    lines.append("")
    lines.extend(
        _render_table(
            ("file", "sha256"),
            [(entry.path, entry.sha256) for entry in report.files],
        )
    )
    detail = [
        (
            f"{violation.rule_id} {violation.path}:{violation.line}: "
            f"{violation.excerpt}"
        )
        for verdict in report.verdicts
        for violation in verdict.violations
    ]
    if detail:
        lines.append("")
        lines.extend(f"FAIL {entry}" for entry in detail)
    lines.append("")
    lines.append(f"gate_sha256: {report.gate_sha256}")
    lines.append(
        f"result: {'PASS' if report.passed else 'FAIL'} "
        f"(exit {report.exit_code})"
    )
    return "\n".join(lines)


def to_json(report: GateReport) -> str:
    """Render the machine-readable deterministic receipt."""
    payload = {
        "gate": GATE_NAME,
        "version": GATE_VERSION,
        "root": report.root,
        "passed": report.passed,
        "exit_code": report.exit_code,
        "gate_sha256": report.gate_sha256,
        "files": [
            {"path": entry.path, "sha256": entry.sha256}
            for entry in report.files
        ],
        "invariants": [
            {
                "rule": verdict.rule_id,
                "title": verdict.title,
                "passed": verdict.passed,
                "findings": [
                    {
                        "path": violation.path,
                        "line": violation.line,
                        "excerpt": violation.excerpt,
                    }
                    for violation in verdict.violations
                ],
            }
            for verdict in report.verdicts
        ],
    }
    return json.dumps(payload, indent=2, sort_keys=True)


# ---------------------------------------------------------------------------
# CLI
# ---------------------------------------------------------------------------


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog=GATE_NAME,
        description=(
            "Static sovereignty and institutional compliance gate for the "
            "Wright OSS ecosystem (read-only, no network, no builds)."
        ),
    )
    parser.add_argument(
        "--root",
        type=Path,
        default=DEFAULT_ROOT,
        help="repository root to scan (default: the Wright SDE checkout)",
    )
    parser.add_argument(
        "--json",
        action="store_true",
        help="emit the deterministic JSON receipt instead of the ASCII table",
    )
    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    try:
        report = run_gate(args.root)
    except GateError as error:
        print(f"error: {error}", file=sys.stderr)
        return EXIT_VIOLATION
    if args.json:
        print(to_json(report))
    else:
        print(render_table(report))
    return report.exit_code


if __name__ == "__main__":
    sys.exit(main())
