"""Unit tests for the Wright OSS Frontier Qt6 UI auditor.

Run from the repository root:

    pytest -v oss-session/tests/test_wright_oss_ui_audit.py

Synthetic trees are built under ``tmp_path`` with a passing widget fixture
and one violating mutation per rule. The final live case audits all ten real
decoupled widgets in ``/home/kira0/wright-sde/ui/src`` against the real
``CMakeLists.txt`` and requires 10/10 passing widgets with zero failures.
"""

from __future__ import annotations

import json
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

import wright_oss_ui_audit as audit  # noqa: E402

WIDGET = "wright_fixture_widget"
EMOJI_FACE = "\U0001F600"
LIVE_UI_DIR = Path(__file__).resolve().parents[2] / "ui/src"
LIVE_CMAKE = Path(__file__).resolve().parents[2] / "CMakeLists.txt"


# ---------------------------------------------------------------------------
# Fixture builders
# ---------------------------------------------------------------------------


def class_name(widget: str) -> str:
    return "".join(part.capitalize() for part in widget.split("_"))


def passing_hpp(widget: str = WIDGET) -> str:
    cls = class_name(widget)
    return f"""#pragma once

#include <QWidget>

namespace wright::ui {{

class {cls} : public QWidget {{
    Q_OBJECT
public:
    explicit {cls}(QWidget* parent = nullptr);
}};

}}  // namespace wright::ui
"""


def passing_cpp(widget: str = WIDGET) -> str:
    cls = class_name(widget)
    return f"""#include "{widget}.hpp"

#include <QLabel>

#include "wright_theme.hpp"

namespace wright::ui {{

{cls}::{cls}(QWidget* parent) : QWidget(parent) {{
    auto* label = new QLabel(QStringLiteral("Frontier Atelier"), this);
    label->setStyleSheet(
        QStringLiteral("color: %1;")
            .arg(wright::theme::tokens::kTextPrimary));
}}

}}  // namespace wright::ui
"""


def render_cmake(entries: tuple[str, ...] | list[str]) -> str:
    lines = [
        "cmake_minimum_required(VERSION 3.24)",
        "project(fixture LANGUAGES CXX)",
        "add_executable(wright-ui",
    ]
    lines.extend(
        f'    "${{CMAKE_CURRENT_SOURCE_DIR}}/ui/src/{entry}"'
        for entry in entries
    )
    lines.append(")")
    return "\n".join(lines) + "\n"


def build_tree(
    root: Path,
    *,
    widget: str = WIDGET,
    hpp: str | None = None,
    cpp: str | None = None,
    cmake_entries: tuple[str, ...] | None = None,
    write_hpp: bool = True,
    write_cpp: bool = True,
) -> tuple[Path, Path]:
    """Create a synthetic UI tree and return (ui_dir, cmake_path)."""
    ui_dir = root / "ui" / "src"
    ui_dir.mkdir(parents=True, exist_ok=True)
    if write_hpp:
        (ui_dir / f"{widget}.hpp").write_text(
            hpp if hpp is not None else passing_hpp(widget),
            encoding="utf-8",
        )
    if write_cpp:
        (ui_dir / f"{widget}.cpp").write_text(
            cpp if cpp is not None else passing_cpp(widget),
            encoding="utf-8",
        )
    cmake = root / "CMakeLists.txt"
    entries = (
        (f"{widget}.hpp", f"{widget}.cpp")
        if cmake_entries is None
        else cmake_entries
    )
    cmake.write_text(render_cmake(entries), encoding="utf-8")
    return ui_dir, cmake


def build_canonical_tree(root: Path) -> tuple[Path, Path]:
    """Create a passing tree for all ten canonical widgets."""
    ui_dir = root / "ui" / "src"
    ui_dir.mkdir(parents=True, exist_ok=True)
    entries: list[str] = []
    for widget in audit.CANONICAL_WIDGETS:
        (ui_dir / f"{widget}.hpp").write_text(
            passing_hpp(widget), encoding="utf-8"
        )
        (ui_dir / f"{widget}.cpp").write_text(
            passing_cpp(widget), encoding="utf-8"
        )
        entries.extend((f"{widget}.hpp", f"{widget}.cpp"))
    cmake = root / "CMakeLists.txt"
    cmake.write_text(render_cmake(entries), encoding="utf-8")
    return ui_dir, cmake


def run(
    root: Path, *, strict: bool = False, widget: str = WIDGET
) -> audit.UiAuditReport:
    return audit.audit_ui(
        root / "ui" / "src",
        root / "CMakeLists.txt",
        widget_names=(widget,),
        strict=strict,
    )


def rules(report: audit.UiAuditReport) -> set[str]:
    return {finding.rule for finding in report.findings}


# ---------------------------------------------------------------------------
# Synthetic fixtures
# ---------------------------------------------------------------------------


def test_synthetic_passing_widget_passes(tmp_path):
    build_tree(tmp_path)
    report = run(tmp_path)
    assert report.failures == ()
    assert report.passed_widgets == 1
    assert report.exit_code == audit.EXIT_OK
    assert report.ui_audit_sha256


def test_kernel_client_include_is_flagged(tmp_path):
    cpp = passing_cpp().replace(
        "#include <QLabel>",
        '#include <QLabel>\n#include "kernel_client.hpp"',
    )
    build_tree(tmp_path, cpp=cpp)
    assert audit.RULE_KERNEL_CLIENT_COUPLED in rules(run(tmp_path))


def test_kernel_client_mention_in_comment_is_not_flagged(tmp_path):
    cpp = passing_cpp().replace(
        "#include <QLabel>",
        '#include <QLabel>\n// Decoupled: never include "kernel_client.hpp".',
    )
    build_tree(tmp_path, cpp=cpp)
    assert audit.RULE_KERNEL_CLIENT_COUPLED not in rules(run(tmp_path))


def test_qtimer_polling_is_flagged(tmp_path):
    cpp = passing_cpp().replace(
        "#include <QLabel>",
        "#include <QLabel>\n#include <QTimer>",
    ).replace(
        "    auto* label",
        "    auto* poller = new QTimer(this);\n"
        "    poller->start(250);\n"
        "    auto* label",
    )
    build_tree(tmp_path, cpp=cpp)
    assert audit.RULE_QTIMER_POLLING_FORBIDDEN in rules(run(tmp_path))


def test_qtimer_single_shot_is_noted_not_failed(tmp_path):
    cpp = passing_cpp().replace(
        "#include <QLabel>",
        "#include <QLabel>\n#include <QTimer>",
    ).replace(
        "    auto* label",
        "    QTimer::singleShot(1200, this, [] {});\n    auto* label",
    )
    build_tree(tmp_path, cpp=cpp)
    report = run(tmp_path)
    assert audit.RULE_QTIMER_POLLING_FORBIDDEN not in rules(report)
    assert any("singleShot" in note for note in report.widgets[0].notes)


def test_missing_q_object_is_flagged(tmp_path):
    build_tree(tmp_path, hpp=passing_hpp().replace("    Q_OBJECT\n", ""))
    assert audit.RULE_MISSING_Q_OBJECT in rules(run(tmp_path))


def test_missing_namespace_is_flagged(tmp_path):
    hpp = passing_hpp().replace(
        "namespace wright::ui {", "namespace wright {"
    ).replace(
        "}  // namespace wright::ui", "}  // namespace wright"
    )
    build_tree(tmp_path, hpp=hpp)
    assert audit.RULE_MISSING_NAMESPACE in rules(run(tmp_path))


def test_widget_missing_from_cmake_is_flagged(tmp_path):
    build_tree(tmp_path, cmake_entries=("wright_unrelated.cpp",))
    report = run(tmp_path)
    missing = [
        finding
        for finding in report.findings
        if finding.rule == audit.RULE_MISSING_FROM_CMAKE
    ]
    assert len(missing) == 2


def test_missing_cpp_pair_is_flagged(tmp_path):
    build_tree(tmp_path, write_cpp=False, cmake_entries=(f"{WIDGET}.hpp",))
    assert audit.RULE_MISSING_PAIR in rules(run(tmp_path))


def test_emoji_is_flagged(tmp_path):
    cpp = passing_cpp().replace(
        '"Frontier Atelier"', f'"Frontier Atelier {EMOJI_FACE}"'
    )
    build_tree(tmp_path, cpp=cpp)
    assert audit.RULE_EMOJI_FORBIDDEN in rules(run(tmp_path))


def test_theme_misaligned_warns_then_strict_promotes(tmp_path):
    cpp = passing_cpp().replace(
        '#include "wright_theme.hpp"\n', ""
    ).replace(
        "wright::theme::tokens::kTextPrimary", 'QStringLiteral("#E2E8F0")'
    )
    build_tree(tmp_path, cpp=cpp)
    report = run(tmp_path)
    theme = [
        finding
        for finding in report.findings
        if finding.rule == audit.RULE_THEME_MISALIGNED
    ]
    assert theme and theme[0].severity == audit.SEVERITY_WARNING
    assert report.exit_code == audit.EXIT_OK

    strict = run(tmp_path, strict=True)
    assert strict.exit_code == audit.EXIT_FINDINGS


# ---------------------------------------------------------------------------
# Determinism and CLI
# ---------------------------------------------------------------------------


def test_receipt_is_deterministic(tmp_path):
    build_tree(tmp_path)
    first = run(tmp_path)
    second = run(tmp_path)
    assert first.ui_audit_sha256 == second.ui_audit_sha256


def test_receipt_changes_when_source_changes(tmp_path):
    build_tree(tmp_path)
    before = run(tmp_path).ui_audit_sha256
    (tmp_path / "ui" / "src" / f"{WIDGET}.cpp").write_text(
        passing_cpp() + "\n// drift\n", encoding="utf-8"
    )
    assert run(tmp_path).ui_audit_sha256 != before


def test_cli_json_output(tmp_path, capsys):
    build_canonical_tree(tmp_path)
    code = audit.main(
        [
            "--ui-dir",
            str(tmp_path / "ui" / "src"),
            "--cmake",
            str(tmp_path / "CMakeLists.txt"),
            "--json",
        ]
    )
    assert code == audit.EXIT_OK
    payload = json.loads(capsys.readouterr().out)
    assert payload["summary"]["widgets_total"] == 10
    assert payload["summary"]["widgets_passed"] == 10
    assert payload["summary"]["failures"] == 0
    assert payload["ui_audit_sha256"]


def test_cli_missing_ui_dir_is_operational_error(tmp_path, capsys):
    code = audit.main(
        [
            "--ui-dir",
            str(tmp_path / "absent"),
            "--cmake",
            str(tmp_path / "absent.txt"),
        ]
    )
    assert code == audit.EXIT_ERROR
    assert "error:" in capsys.readouterr().err


def test_cli_findings_exit_code(tmp_path, capsys):
    ui_dir, cmake = build_canonical_tree(tmp_path)
    target = ui_dir / "wright_audit_sentinel_widget.cpp"
    target.write_text(
        passing_cpp("wright_audit_sentinel_widget").replace(
            '"Frontier Atelier"', f'"Frontier Atelier {EMOJI_FACE}"'
        ),
        encoding="utf-8",
    )
    code = audit.main(["--ui-dir", str(ui_dir), "--cmake", str(cmake)])
    assert code == audit.EXIT_FINDINGS
    capsys.readouterr()


# ---------------------------------------------------------------------------
# Live tree
# ---------------------------------------------------------------------------


@pytest.mark.skipif(
    not LIVE_UI_DIR.is_dir(), reason="live Wright UI tree is not present"
)
def test_live_registry_files_exist():
    for widget in audit.CANONICAL_WIDGETS:
        assert (LIVE_UI_DIR / f"{widget}.hpp").is_file()
        assert (LIVE_UI_DIR / f"{widget}.cpp").is_file()


@pytest.mark.skipif(
    not LIVE_UI_DIR.is_dir(), reason="live Wright UI tree is not present"
)
def test_live_ten_widgets_pass_10_of_10():
    report = audit.audit_ui(LIVE_UI_DIR, LIVE_CMAKE, strict=True)
    assert len(report.widgets) == 10
    assert report.passed_widgets == 10
    assert report.failed_widgets == 0
    assert report.failures == ()
