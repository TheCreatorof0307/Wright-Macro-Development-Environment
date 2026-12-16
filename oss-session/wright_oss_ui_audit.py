#!/usr/bin/env python3
"""Wright OSS Frontier Qt6 UI Consistency & Decoupling Auditor.

Audits every decoupled Frontier OSS Qt6 widget pair (``.hpp`` + ``.cpp``)
against the Wright UI invariants:

- the pair exists and both files are listed in ``CMakeLists.txt``;
- the widget is decoupled from the kernel IPC client (no
  ``#include "kernel_client.hpp"``);
- the widget owns no polling timer (no ``QTimer`` object, no repeating
  timer, no bare ``QTimer`` include);
- the header declares ``Q_OBJECT`` inside ``namespace wright::ui``;
- no Unicode emoji appears in source, strings, or comments;
- the implementation aligns with ``wright_theme.hpp`` tokens or carries
  dark Atelier styling.

One-shot ``QTimer::singleShot`` UI affordances
---------------------------------------------
A static ``QTimer::singleShot`` call schedules one transient callback
(restoring a button label, dismissing a toast); it constructs no timer
object and starts no polling loop. Such a file is recorded as a note in
the receipt, never as a failure, while any timer object or repeating
timer is a hard ``QTIMER_POLLING_FORBIDDEN`` finding.

Comment masking
---------------
``kernel_client.hpp`` and ``QTimer`` mentions inside C++ comments are
documentation, not coupling or polling. Comments are masked before any
rule is applied, so a header that explains what it deliberately avoids
is not penalized.

Determinism
-----------
``ui_audit_sha256`` is the SHA-256 of the canonical JSON of the audited
directories, the CMakeLists digest, and every widget entry with its
sorted findings and notes. No timestamp is included, so identical
inputs always yield an identical receipt.

Exit codes
----------
0   No failures (warnings allowed unless ``--strict``).
1   Operational error (missing UI directory or CMakeLists).
2   At least one failure; ``--strict`` promotes warnings to failures.

Operator: M. Host: PolyARCH.
"""

import argparse
import hashlib
import json
import re
import sys
from collections.abc import Sequence
from dataclasses import dataclass, replace
from pathlib import Path

SCHEMA_VERSION = "wright-oss-ui-audit-v1"
GENERATOR = "wright_oss_ui_audit.py"

EXIT_OK = 0
EXIT_ERROR = 1
EXIT_FINDINGS = 2

SEVERITY_FAILURE = "failure"
SEVERITY_WARNING = "warning"

FILE_LEVEL_LINE = 0
MAX_EXCERPT = 120

SCRIPT_PATH = Path(__file__).resolve()
REPO_ROOT = SCRIPT_PATH.parent.parent
DEFAULT_UI_DIR = REPO_ROOT / "ui" / "src"
DEFAULT_CMAKE = REPO_ROOT / "CMakeLists.txt"

RULE_MISSING_PAIR = "MISSING_PAIR"
RULE_MISSING_FROM_CMAKE = "MISSING_FROM_CMAKE"
RULE_KERNEL_CLIENT_COUPLED = "KERNEL_CLIENT_COUPLED"
RULE_QTIMER_POLLING_FORBIDDEN = "QTIMER_POLLING_FORBIDDEN"
RULE_MISSING_Q_OBJECT = "MISSING_Q_OBJECT"
RULE_MISSING_NAMESPACE = "MISSING_NAMESPACE"
RULE_EMOJI_FORBIDDEN = "EMOJI_FORBIDDEN"
RULE_THEME_MISALIGNED = "THEME_MISALIGNED"

RULE_ORDER = (
    RULE_MISSING_PAIR,
    RULE_MISSING_FROM_CMAKE,
    RULE_KERNEL_CLIENT_COUPLED,
    RULE_QTIMER_POLLING_FORBIDDEN,
    RULE_MISSING_Q_OBJECT,
    RULE_MISSING_NAMESPACE,
    RULE_EMOJI_FORBIDDEN,
    RULE_THEME_MISALIGNED,
)

# The decoupled Frontier OSS Qt6 widget registry audited on every run.
CANONICAL_WIDGETS = (
    "wright_maia_live_widget",
    "wright_oss_fabric_widget",
    "wright_konektika_immune_widget",
    "wright_konektika_telemetry_widget",
    "wright_compute_mesh_widget",
    "wright_oss_command_hud",
    "wright_oss_telemetry_charts",
    "wright_sovereign_workflow_widget",
    "wright_saasdex_workspace_widget",
    "wright_audit_sentinel_widget",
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

KERNEL_CLIENT_INCLUDE = re.compile(
    r'#\s*include\s*[<"]kernel_client\.hpp[>"]'
)
QTIMER_INCLUDE = re.compile(r'#\s*include\s*[<"]QTimer[>"]')
QTIMER_MENTION = re.compile(r"\bQTimer\b")
QTIMER_SINGLE_SHOT = re.compile(r"^\s*::\s*singleShot\b")
Q_OBJECT_MACRO = re.compile(r"\bQ_OBJECT\b")
WRIGHT_UI_NAMESPACE = re.compile(r"\bnamespace\s+wright\s*::\s*ui\b")
THEME_INCLUDE = re.compile(r'#\s*include\s*"wright_theme\.hpp"')
THEME_TOKEN = re.compile(r"\bwright::theme::")
ATELIER_MARKER = re.compile(r"(?i)\batelier\b")
DARK_HEX_COLOR = re.compile(r"#[01][0-9A-Fa-f]{5}\b")
CMAKE_SOURCE = re.compile(r"[A-Za-z0-9_./-]+\.(?:hpp|cpp)")


class AuditError(ValueError):
    """The UI tree or CMakeLists is missing or unreadable."""


# ---------------------------------------------------------------------------
# Dataclasses
# ---------------------------------------------------------------------------


@dataclass(frozen=True, slots=True)
class UiFinding:
    """One invariant violation inside one widget file."""

    rule: str
    severity: str
    widget: str
    path: str
    line: int
    message: str
    excerpt: str

    @property
    def sort_key(self) -> tuple[str, str, int, str]:
        return (self.widget, self.path, self.line, self.rule)

    def to_dict(self) -> dict[str, object]:
        return {
            "rule": self.rule,
            "severity": self.severity,
            "widget": self.widget,
            "path": self.path,
            "line": self.line,
            "message": self.message,
            "excerpt": self.excerpt,
        }


@dataclass(frozen=True, slots=True)
class WidgetAudit:
    """The attested state of one widget pair at audit time."""

    widget: str
    hpp: str
    cpp: str
    hpp_sha256: str | None
    cpp_sha256: str | None
    in_cmake: bool
    findings: tuple[UiFinding, ...]
    notes: tuple[str, ...]

    @property
    def failure_count(self) -> int:
        return sum(
            1
            for finding in self.findings
            if finding.severity == SEVERITY_FAILURE
        )

    @property
    def passed(self) -> bool:
        return self.failure_count == 0

    def to_dict(self) -> dict[str, object]:
        return {
            "widget": self.widget,
            "hpp": self.hpp,
            "cpp": self.cpp,
            "hpp_sha256": self.hpp_sha256,
            "cpp_sha256": self.cpp_sha256,
            "in_cmake": self.in_cmake,
            "passed": self.passed,
            "findings": [finding.to_dict() for finding in self.findings],
            "notes": list(self.notes),
        }


@dataclass(frozen=True, slots=True)
class UiAuditReport:
    """A complete deterministic UI audit sealed with ui_audit_sha256."""

    ui_dir: str
    cmake: str
    cmake_sha256: str
    strict: bool
    widgets: tuple[WidgetAudit, ...]
    ui_audit_sha256: str

    @property
    def findings(self) -> tuple[UiFinding, ...]:
        flat = (
            finding
            for widget in self.widgets
            for finding in widget.findings
        )
        return tuple(sorted(flat, key=lambda finding: finding.sort_key))

    @property
    def failures(self) -> tuple[UiFinding, ...]:
        return tuple(
            finding
            for finding in self.findings
            if finding.severity == SEVERITY_FAILURE
        )

    @property
    def warnings(self) -> tuple[UiFinding, ...]:
        return tuple(
            finding
            for finding in self.findings
            if finding.severity == SEVERITY_WARNING
        )

    @property
    def passed_widgets(self) -> int:
        return sum(1 for widget in self.widgets if widget.passed)

    @property
    def failed_widgets(self) -> int:
        return len(self.widgets) - self.passed_widgets

    @property
    def rule_summary(self) -> dict[str, int]:
        summary = {rule: 0 for rule in RULE_ORDER}
        for finding in self.findings:
            summary[finding.rule] = summary.get(finding.rule, 0) + 1
        return summary

    @property
    def exit_code(self) -> int:
        return EXIT_FINDINGS if self.failures else EXIT_OK


# ---------------------------------------------------------------------------
# Text helpers
# ---------------------------------------------------------------------------


def sha256_text(text: str) -> str:
    """SHA-256 of the UTF-8 encoding of decoded source text."""
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def read_source(path: Path) -> str:
    """Read one UTF-8 source file, failing closed on decode errors."""
    try:
        return path.read_text(encoding="utf-8")
    except (OSError, UnicodeDecodeError) as exc:
        raise AuditError(f"cannot read {path}: {exc}") from exc


def mask_cpp_comments(text: str) -> str:
    """Blank C++ comments while preserving strings, newlines and offsets.

    The scanner is deliberately conservative: ambiguous quotes keep text
    as code, so an uncertain line can only produce an extra finding,
    never hide one.
    """
    output: list[str] = []
    index = 0
    length = len(text)
    in_block = False
    quote = ""
    while index < length:
        char = text[index]
        if in_block:
            if text.startswith("*/", index):
                output.append("  ")
                index += 2
                in_block = False
            else:
                output.append("\n" if char == "\n" else " ")
                index += 1
            continue
        if quote:
            output.append(char)
            if char == "\\" and index + 1 < length:
                output.append(text[index + 1])
                index += 2
                continue
            if char == quote:
                quote = ""
            index += 1
            continue
        if text.startswith("//", index):
            end = text.find("\n", index)
            if end < 0:
                end = length
            output.append(" " * (end - index))
            index = end
            continue
        if text.startswith("/*", index):
            output.append("  ")
            index += 2
            in_block = True
            continue
        if char in "\"'":
            quote = char
        output.append(char)
        index += 1
    return "".join(output)


def line_number(text: str, index: int) -> int:
    """1-based line number of a character offset."""
    return text.count("\n", 0, index) + 1


def line_excerpt(text: str, index: int) -> str:
    """Trimmed, length-capped excerpt of the line containing an offset."""
    start = text.rfind("\n", 0, index) + 1
    end = text.find("\n", index)
    if end < 0:
        end = len(text)
    return text[start:end].strip()[:MAX_EXCERPT]


def make_finding(
    rule: str,
    severity: str,
    widget: str,
    path_label: str,
    text: str,
    index: int,
    message: str,
) -> UiFinding:
    return UiFinding(
        rule=rule,
        severity=severity,
        widget=widget,
        path=path_label,
        line=line_number(text, index),
        message=message,
        excerpt=line_excerpt(text, index),
    )


def file_level_finding(
    rule: str,
    widget: str,
    path_label: str,
    message: str,
    severity: str = SEVERITY_FAILURE,
) -> UiFinding:
    return UiFinding(
        rule=rule,
        severity=severity,
        widget=widget,
        path=path_label,
        line=FILE_LEVEL_LINE,
        message=message,
        excerpt="",
    )


def promote(finding: UiFinding) -> UiFinding:
    """Promote a warning to a failure under --strict."""
    if finding.severity != SEVERITY_WARNING:
        return finding
    return replace(finding, severity=SEVERITY_FAILURE)


# ---------------------------------------------------------------------------
# Individual rules
# ---------------------------------------------------------------------------


def kernel_coupling_findings(
    text: str, widget: str, path_label: str
) -> list[UiFinding]:
    """No widget may include the kernel IPC client."""
    masked = mask_cpp_comments(text)
    return [
        make_finding(
            RULE_KERNEL_CLIENT_COUPLED,
            SEVERITY_FAILURE,
            widget,
            path_label,
            text,
            match.start(),
            "kernel_client.hpp include couples the widget to the "
            "kernel IPC client",
        )
        for match in KERNEL_CLIENT_INCLUDE.finditer(masked)
    ]


def qtimer_findings(
    text: str, widget: str, path_label: str
) -> tuple[list[UiFinding], list[str]]:
    """Enforce the zero-polling UI invariant on one source file."""
    masked = mask_cpp_comments(text)
    include = QTIMER_INCLUDE.search(masked)
    include_spans = [
        match.span() for match in QTIMER_INCLUDE.finditer(masked)
    ]
    findings: list[UiFinding] = []
    polling_positions: list[int] = []
    one_shot_lines: list[int] = []
    for match in QTIMER_MENTION.finditer(masked):
        if any(start <= match.start() < end for start, end in include_spans):
            continue
        remainder = masked[match.end() :]
        if QTIMER_SINGLE_SHOT.match(remainder):
            one_shot_lines.append(line_number(text, match.start()))
        else:
            polling_positions.append(match.start())
    for position in polling_positions:
        findings.append(
            make_finding(
                RULE_QTIMER_POLLING_FORBIDDEN,
                SEVERITY_FAILURE,
                widget,
                path_label,
                text,
                position,
                "QTimer object or repeating timer violates the "
                "zero-polling UI invariant",
            )
        )
    if include is not None and not polling_positions and not one_shot_lines:
        findings.append(
            make_finding(
                RULE_QTIMER_POLLING_FORBIDDEN,
                SEVERITY_FAILURE,
                widget,
                path_label,
                text,
                include.start(),
                "QTimer include without a one-shot use violates the "
                "zero-polling UI invariant",
            )
        )
    notes: list[str] = []
    if one_shot_lines and not polling_positions:
        notes.append(
            f"{path_label}: QTimer::singleShot one-shot UI affordance at "
            f"line {one_shot_lines[0]} (no timer object, no polling loop)"
        )
    return findings, notes


def emoji_findings(
    text: str, widget: str, path_label: str
) -> list[UiFinding]:
    """Flag every line carrying an emoji presentation codepoint."""
    findings: list[UiFinding] = []
    for number, line in enumerate(text.splitlines(), 1):
        for char in line:
            if char in TEXT_SAFE_SYMBOLS:
                continue
            codepoint = ord(char)
            label = next(
                (
                    f"U+{codepoint:04X}"
                    for low, high in EMOJI_RANGES
                    if low <= codepoint <= high
                ),
                None,
            )
            if label is not None:
                findings.append(
                    UiFinding(
                        rule=RULE_EMOJI_FORBIDDEN,
                        severity=SEVERITY_FAILURE,
                        widget=widget,
                        path=path_label,
                        line=number,
                        message=f"emoji codepoint {label} is forbidden",
                        excerpt=line.strip()[:MAX_EXCERPT],
                    )
                )
                break
    return findings


def theme_aligned(text: str) -> bool:
    """True when the source uses theme tokens or dark Atelier styling."""
    if THEME_INCLUDE.search(text) or THEME_TOKEN.search(text):
        return True
    return (
        ATELIER_MARKER.search(text) is not None
        and DARK_HEX_COLOR.search(text) is not None
    )


def cmake_source_entries(cmake_text: str) -> frozenset[str]:
    """Basenames of every source file referenced by CMakeLists."""
    without_comments = "\n".join(
        line.split("#", 1)[0] for line in cmake_text.splitlines()
    )
    return frozenset(
        Path(token).name for token in CMAKE_SOURCE.findall(without_comments)
    )


# ---------------------------------------------------------------------------
# Widget and tree audit
# ---------------------------------------------------------------------------


def audit_widget(
    ui_dir: Path,
    cmake_entries: frozenset[str],
    widget: str,
    strict: bool,
) -> WidgetAudit:
    """Apply every invariant to one widget pair."""
    hpp_name = f"{widget}.hpp"
    cpp_name = f"{widget}.cpp"
    hpp_path = ui_dir / hpp_name
    cpp_path = ui_dir / cpp_name
    hpp_text = read_source(hpp_path) if hpp_path.is_file() else None
    cpp_text = read_source(cpp_path) if cpp_path.is_file() else None

    findings: list[UiFinding] = []
    notes: list[str] = []

    if hpp_text is None:
        findings.append(
            file_level_finding(
                RULE_MISSING_PAIR,
                widget,
                hpp_name,
                "header pair file is missing",
            )
        )
    if cpp_text is None:
        findings.append(
            file_level_finding(
                RULE_MISSING_PAIR,
                widget,
                cpp_name,
                "implementation pair file is missing",
            )
        )

    for name, text in ((hpp_name, hpp_text), (cpp_name, cpp_text)):
        if text is None:
            continue
        findings.extend(kernel_coupling_findings(text, widget, name))
        timer_findings, timer_notes = qtimer_findings(text, widget, name)
        findings.extend(timer_findings)
        notes.extend(timer_notes)

    if hpp_text is not None:
        masked_hpp = mask_cpp_comments(hpp_text)
        if not Q_OBJECT_MACRO.search(masked_hpp):
            findings.append(
                file_level_finding(
                    RULE_MISSING_Q_OBJECT,
                    widget,
                    hpp_name,
                    "Q_OBJECT macro is missing from the header",
                )
            )
        if not WRIGHT_UI_NAMESPACE.search(masked_hpp):
            findings.append(
                file_level_finding(
                    RULE_MISSING_NAMESPACE,
                    widget,
                    hpp_name,
                    "namespace wright::ui is missing from the header",
                )
            )

    for name, text in ((hpp_name, hpp_text), (cpp_name, cpp_text)):
        if text is None:
            continue
        findings.extend(emoji_findings(text, widget, name))

    theme_texts = [
        text for text in (hpp_text, cpp_text) if text is not None
    ]
    if theme_texts and not theme_aligned("\n".join(theme_texts)):
        findings.append(
            file_level_finding(
                RULE_THEME_MISALIGNED,
                widget,
                cpp_name if cpp_text is not None else hpp_name,
                "no wright_theme.hpp alignment and no dark Atelier styling",
                severity=SEVERITY_WARNING,
            )
        )

    if hpp_text is not None and cpp_text is not None:
        for name in (hpp_name, cpp_name):
            if name not in cmake_entries:
                findings.append(
                    file_level_finding(
                        RULE_MISSING_FROM_CMAKE,
                        widget,
                        name,
                        "source file is not listed in CMakeLists.txt",
                    )
                )

    if strict:
        findings = [promote(finding) for finding in findings]
    findings.sort(key=lambda finding: finding.sort_key)

    return WidgetAudit(
        widget=widget,
        hpp=hpp_name,
        cpp=cpp_name,
        hpp_sha256=sha256_text(hpp_text) if hpp_text is not None else None,
        cpp_sha256=sha256_text(cpp_text) if cpp_text is not None else None,
        in_cmake=hpp_name in cmake_entries and cpp_name in cmake_entries,
        findings=tuple(findings),
        notes=tuple(notes),
    )


def audit_ui(
    ui_dir: Path,
    cmake: Path,
    widget_names: Sequence[str] = CANONICAL_WIDGETS,
    strict: bool = False,
) -> UiAuditReport:
    """Audit every registered widget and seal the report."""
    ui_path = Path(ui_dir)
    cmake_path = Path(cmake)
    if not ui_path.is_dir():
        raise AuditError(f"UI directory not found: {ui_path}")
    if not cmake_path.is_file():
        raise AuditError(f"CMakeLists not found: {cmake_path}")
    cmake_text = read_source(cmake_path)
    cmake_entries = cmake_source_entries(cmake_text)
    widgets = tuple(
        audit_widget(ui_path, cmake_entries, name, strict)
        for name in widget_names
    )
    report = UiAuditReport(
        ui_dir=str(ui_path),
        cmake=str(cmake_path),
        cmake_sha256=sha256_text(cmake_text),
        strict=strict,
        widgets=widgets,
        ui_audit_sha256="",
    )
    return replace(report, ui_audit_sha256=compute_ui_audit_sha256(report))


# ---------------------------------------------------------------------------
# Deterministic receipt
# ---------------------------------------------------------------------------


def canonical_json(payload: object) -> str:
    """Stable JSON encoding used for hashing."""
    return json.dumps(
        payload, sort_keys=True, separators=(",", ":"), ensure_ascii=True
    )


def report_payload(report: UiAuditReport) -> dict[str, object]:
    """Canonical content of a report, excluding its own hash."""
    return {
        "schema_version": SCHEMA_VERSION,
        "generator": GENERATOR,
        "strict": report.strict,
        "ui_dir": report.ui_dir,
        "cmake": report.cmake,
        "cmake_sha256": report.cmake_sha256,
        "widgets": [widget.to_dict() for widget in report.widgets],
        "rule_summary": report.rule_summary,
    }


def compute_ui_audit_sha256(report: UiAuditReport) -> str:
    """SHA-256 over the canonical report payload."""
    return hashlib.sha256(
        canonical_json(report_payload(report)).encode("utf-8")
    ).hexdigest()


def report_to_dict(report: UiAuditReport) -> dict[str, object]:
    """Report payload plus derived summary and its receipt hash."""
    payload = report_payload(report)
    payload["summary"] = {
        "widgets_total": len(report.widgets),
        "widgets_passed": report.passed_widgets,
        "widgets_failed": report.failed_widgets,
        "findings_total": len(report.findings),
        "failures": len(report.failures),
        "warnings": len(report.warnings),
    }
    payload["ui_audit_sha256"] = report.ui_audit_sha256
    return payload


def render_json(report: UiAuditReport) -> str:
    """Deterministic, sorted JSON rendering with a trailing newline."""
    return json.dumps(report_to_dict(report), indent=2, sort_keys=True) + "\n"


def format_text_report(report: UiAuditReport) -> str:
    """Institutional plain-text report (no emojis, no color)."""
    lines = [
        "Wright OSS Frontier Qt6 UI Audit",
        f"schema: {SCHEMA_VERSION}",
        f"strict: {'on' if report.strict else 'off'}",
        f"ui_dir: {report.ui_dir}",
        f"cmake: {report.cmake}",
        (
            f"widgets: {len(report.widgets)} audited, "
            f"{report.passed_widgets} passed, "
            f"{report.failed_widgets} failed"
        ),
    ]
    for widget in report.widgets:
        lines.append(f"{'PASS' if widget.passed else 'FAIL'} {widget.widget}")
        for finding in widget.findings:
            lines.append(
                f"  {finding.severity.upper():7} {finding.rule} "
                f"{finding.path}:{finding.line}"
            )
            lines.append(f"          {finding.message}")
            if finding.excerpt:
                lines.append(f"          > {finding.excerpt}")
        for note in widget.notes:
            lines.append(f"  note    {note}")
    lines.append("")
    lines.append(
        f"summary: findings={len(report.findings)} "
        f"failures={len(report.failures)} "
        f"warnings={len(report.warnings)}"
    )
    for rule in RULE_ORDER:
        lines.append(f"  {rule:<28} {report.rule_summary.get(rule, 0)}")
    lines.append(f"ui_audit_sha256: {report.ui_audit_sha256}")
    verdict = "FAIL" if report.exit_code else "PASS"
    lines.append(f"result: {verdict} (exit {report.exit_code})")
    return "\n".join(lines) + "\n"


# ---------------------------------------------------------------------------
# CLI
# ---------------------------------------------------------------------------


def build_parser() -> argparse.ArgumentParser:
    """Command line interface for the UI audit."""
    parser = argparse.ArgumentParser(
        prog=GENERATOR,
        description=(
            "Audit decoupled Frontier OSS Qt6 widgets for pairing, CMake "
            "registration, kernel decoupling, zero-polling timers, Q_OBJECT, "
            "wright::ui namespacing, emoji pollution and theme alignment."
        ),
    )
    parser.add_argument(
        "--ui-dir",
        default=str(DEFAULT_UI_DIR),
        help=f"widget source directory (default: {DEFAULT_UI_DIR})",
    )
    parser.add_argument(
        "--cmake",
        default=str(DEFAULT_CMAKE),
        help=f"CMakeLists.txt to verify (default: {DEFAULT_CMAKE})",
    )
    parser.add_argument(
        "--json",
        action="store_true",
        help="emit the machine-readable receipt",
    )
    parser.add_argument(
        "--strict",
        action="store_true",
        help="promote warnings to failures",
    )
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    """CLI entry point; returns the process exit code."""
    args = build_parser().parse_args(argv)
    try:
        report = audit_ui(
            Path(args.ui_dir),
            Path(args.cmake),
            strict=args.strict,
        )
    except AuditError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return EXIT_ERROR
    output = render_json(report) if args.json else format_text_report(report)
    sys.stdout.write(output)
    return report.exit_code


if __name__ == "__main__":
    raise SystemExit(main())
