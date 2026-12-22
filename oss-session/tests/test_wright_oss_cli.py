"""Tests for the Wright OSS v5.0 unified operator CLI.

Covers the tool allowlist (unknown tools, ``../`` traversal, shell
metacharacters, symlink escapes), the deterministic Sovereignty & Safety
Contract digest, read-only inventory in a temp workspace and the live
``/home/kira0/wright-sde`` tree, exact workspace-summary line counts with
secret files never opened, and ``run-tool --dry-run`` printing the exact argv
without spawning a subprocess.
"""

from __future__ import annotations

import hashlib
import json
import socket
import subprocess
import sys
from pathlib import Path

import pytest

CLI_DIR = Path(__file__).resolve().parent.parent
CLI_PATH = CLI_DIR / "wright_oss_cli.py"
LIVE_ROOT = Path(__file__).resolve().parents[2]

sys.path.insert(0, str(CLI_DIR))

import wright_oss_cli as cli  # noqa: E402


def _make_workspace(tmp_path: Path) -> Path:
    root = tmp_path / "wright-sde"
    (root / "oss-session").mkdir(parents=True)
    (root / "crates" / "wright-kerneld" / "src").mkdir(parents=True)
    (root / "ui" / "src").mkdir(parents=True)
    return root


def _run_cli(*argv, root=None, research=None):
    command = [sys.executable, str(CLI_PATH)]
    if root is not None:
        command.extend(["--root", str(root)])
    if research is not None:
        command.extend(["--research-dir", str(research)])
    command.extend(argv)
    return subprocess.run(command, capture_output=True, text=True, check=False)


# ---------------------------------------------------------------------------
# Allowlist enforcement
# ---------------------------------------------------------------------------


def test_tool_allowlist_is_exact():
    assert set(cli.TOOL_ALLOWLIST) == {
        "doctor",
        "manifest",
        "bench",
        "konektika-harness",
        "verify-session",
        "smoke-wayland",
    }


@pytest.mark.parametrize(
    "name", ["doctor", "konektika-harness", "verify-session", "smoke-wayland"]
)
def test_safe_tool_token_accepts_lowercase_hyphenated(name):
    assert cli._is_safe_tool_token(name)


@pytest.mark.parametrize(
    "name",
    [
        "",
        "../doctor",
        "../../etc/passwd",
        "/bin/bash",
        "..",
        ".",
        "doctor;id",
        "doctor|cat",
        "doctor&&id",
        "doctor$(id)",
        "doctor`id`",
        "doctor\nid",
        "Doctor",
        "doctor ",
    ],
)
def test_safe_tool_token_rejects_paths_and_metacharacters(name):
    assert not cli._is_safe_tool_token(name)


@pytest.mark.parametrize(
    "tool",
    ["../wright_oss_cli.py", "../../etc/passwd", "/bin/sh", "..", "."],
)
def test_resolve_tool_rejects_traversal(tmp_path, tool):
    root = _make_workspace(tmp_path)
    with pytest.raises(cli.ToolRejectedError):
        cli.resolve_tool(tool, root / "oss-session")


@pytest.mark.parametrize(
    "tool",
    [
        "verify-session;rm -rf /",
        "bench|cat",
        "doctor$(id)",
        "doctor`id`",
        "doctor && id",
        "doctor\nid",
    ],
)
def test_resolve_tool_rejects_shell_metacharacters(tmp_path, tool):
    root = _make_workspace(tmp_path)
    with pytest.raises(cli.ToolRejectedError):
        cli.resolve_tool(tool, root / "oss-session")


def test_resolve_tool_rejects_unknown_tool(tmp_path):
    root = _make_workspace(tmp_path)
    with pytest.raises(cli.ToolRejectedError):
        cli.resolve_tool("arbitrary-command", root / "oss-session")


def test_resolve_tool_rejects_symlink_escape(tmp_path):
    root = _make_workspace(tmp_path)
    outside = tmp_path / "outside.sh"
    outside.write_text("#!/usr/bin/env bash\nexit 0\n")
    link = root / "oss-session" / "wright_oss_doctor.py"
    link.symlink_to(outside)
    with pytest.raises(cli.ToolRejectedError):
        cli.resolve_tool("doctor", root / "oss-session")


def test_run_tool_rejects_unknown_tool_via_cli(tmp_path):
    root = _make_workspace(tmp_path)
    result = _run_cli("run-tool", "arbitrary-command", "--dry-run", root=root)
    assert result.returncode == cli.EXIT_TOOL_REJECTED
    assert "rejected" in result.stderr


# ---------------------------------------------------------------------------
# policies
# ---------------------------------------------------------------------------


def test_policies_json_is_deterministic():
    first = _run_cli("policies", "--json")
    second = _run_cli("policies", "--json")
    assert first.returncode == 0, first.stderr
    assert second.returncode == 0, second.stderr
    assert first.stdout == second.stdout
    document = json.loads(first.stdout)
    body = dict(document)
    digest = body.pop("policy_sha256")
    expected = hashlib.sha256(
        cli.canonical_json(body).encode("utf-8")
    ).hexdigest()
    assert digest == expected
    assert len(digest) == 64


def test_policies_lists_all_five_forbidden_ports():
    document = json.loads(_run_cli("policies", "--json").stdout)
    assert document["forbidden_ports"] == [2222, 3307, 5433, 6380, 8030]
    assert document["forbidden_honeypot_ports"] == [2222, 3307, 5433, 6380]
    assert document["forbidden_nim_port"] == 8030


def test_policies_contract_flags():
    document = json.loads(_run_cli("policies", "--json").stdout)
    assert document["air_gap_default"] is True
    assert document["approve_cloud"] is False
    assert document["konektika_db_boundary"]["access"] == "read-only"
    assert document["konektika_db_boundary"]["writes_forbidden"] is True
    envelope = document["lane_a_cgroup_envelope"]
    assert envelope["cpu_quota_percent"] == 80
    assert envelope["memory_high"] == "4G"
    assert envelope["tasks_max"] == 256
    saasdex = document["saasdex_policy"]
    assert saasdex["white_glove_customization"] == "forbidden"
    assert saasdex["arithmetic"] == "exact fixed-point Decimal"
    assert saasdex["rounding_drift_tolerance_centavos"] == 0


def test_policies_text_mode_shows_digest_and_ports():
    result = _run_cli("policies")
    assert result.returncode == 0, result.stderr
    assert "policy_sha256:" in result.stdout
    for port in ("2222", "3307", "5433", "6380", "8030"):
        assert port in result.stdout


# ---------------------------------------------------------------------------
# inventory
# ---------------------------------------------------------------------------


def test_inventory_json_temp_workspace(tmp_path):
    root = _make_workspace(tmp_path)
    src = root / "crates" / "wright-kerneld" / "src"
    (src / "oss_alpha.rs").write_text("fn a() {}\n")
    (src / "oss_beta.rs").write_text("fn b() {}\n")
    (src / "not_oss.rs").write_text("fn c() {}\n")
    ui = root / "ui" / "src"
    (ui / "wright_widget.hpp").write_text("#pragma once\n")
    (ui / "wright_widget.cpp").write_text("int x;\n")
    (ui / "other.cpp").write_text("int y;\n")
    (root / "oss-session" / "tool.sh").write_text("#!/usr/bin/env bash\nexit 0\n")
    result = _run_cli("inventory", "--json", root=root)
    assert result.returncode == 0, result.stderr
    document = json.loads(result.stdout)
    assert document["rust_oss_modules"]["count"] == 2
    assert document["qt6_wright_widgets"]["count"] == 2
    assert document["oss_session_tools"]["exists"] is True
    names = {entry["name"] for entry in document["oss_session_tools"]["entries"]}
    assert "tool.sh" in names
    assert document["network_sockets_opened"] == 0


@pytest.mark.skipif(not LIVE_ROOT.is_dir(), reason="live Wright SDE tree absent")
def test_inventory_json_live_root():
    result = _run_cli("inventory", "--json")
    assert result.returncode == 0, result.stderr
    document = json.loads(result.stdout)
    assert document["root"] == str(LIVE_ROOT)
    assert document["rust_oss_modules"]["count"] >= 1
    assert document["qt6_wright_widgets"]["count"] >= 1
    assert document["oss_session_tools"]["exists"] is True


def test_inventory_opens_no_network_sockets(tmp_path, monkeypatch):
    root = _make_workspace(tmp_path)

    def _forbidden(*_args, **_kwargs):
        raise AssertionError("inventory must not open network sockets")

    monkeypatch.setattr(socket, "socket", _forbidden)
    document = cli.build_inventory(root, tmp_path / "research")
    assert document["network_sockets_opened"] == 0


# ---------------------------------------------------------------------------
# workspace-summary
# ---------------------------------------------------------------------------


def test_workspace_summary_counts_files_and_lines(tmp_path):
    root = _make_workspace(tmp_path)
    src = root / "crates" / "wright-kerneld" / "src"
    (src / "oss_one.rs").write_text("a\nb\nc\n")
    (src / "oss_two.rs").write_text("x\ny")  # no trailing newline -> 2 lines
    (src / "other.rs").write_text("ignored\n")
    ui = root / "ui" / "src"
    (ui / "wright_widget.hpp").write_text("h1\nh2\n")
    (ui / "wright_widget.cpp").write_text("c1\n")
    (ui / "not_wright.cpp").write_text("ignored\n")
    research = tmp_path / "research"
    research.mkdir()
    (research / "notes.md").write_text("n1\nn2\nn3\n")
    (root / "oss-session" / "README.md").write_text("r1\n")

    document = cli.build_workspace_summary(root, research)
    groups = document["groups"]
    assert groups["rust_oss_modules"]["file_count"] == 2
    assert groups["rust_oss_modules"]["total_lines"] == 5
    assert groups["qt6_wright_widgets"]["file_count"] == 2
    assert groups["qt6_wright_widgets"]["total_lines"] == 3
    assert groups["oss_session"]["file_count"] == 1
    assert groups["oss_session"]["total_lines"] == 1
    assert groups["oss_integration_research"]["file_count"] == 1
    assert groups["oss_integration_research"]["total_lines"] == 3
    assert document["totals"] == {"files": 6, "lines": 12}


def test_workspace_summary_never_opens_secrets(tmp_path, monkeypatch):
    root = _make_workspace(tmp_path)
    (root / "oss-session" / ".env").write_text("TOKEN=super-secret\n" * 50)
    (root / "oss-session" / "server.key").write_text("private\n")
    opened = []
    real_read_bytes = Path.read_bytes

    def _tracking_read_bytes(self):
        opened.append(self.name)
        return real_read_bytes(self)

    monkeypatch.setattr(Path, "read_bytes", _tracking_read_bytes)
    document = cli.build_workspace_summary(root, tmp_path / "research")
    assert ".env" not in opened
    assert "server.key" not in opened
    assert document["secrets_read"] == 0
    assert document["groups"]["oss_session"]["file_count"] == 0


def test_workspace_summary_cli_json(tmp_path):
    root = _make_workspace(tmp_path)
    research = tmp_path / "research"
    research.mkdir()
    (research / "note.md").write_text("a\nb\n")
    (root / "oss-session" / "tool.sh").write_text("echo hi\n")
    result = _run_cli(
        "workspace-summary", "--json", root=root, research=research
    )
    assert result.returncode == 0, result.stderr
    document = json.loads(result.stdout)
    assert set(document["groups"]) == {
        "rust_oss_modules",
        "qt6_wright_widgets",
        "oss_session",
        "oss_integration_research",
    }
    assert document["groups"]["oss_integration_research"]["total_lines"] == 2
    assert document["totals"]["lines"] == 3


# ---------------------------------------------------------------------------
# run-tool
# ---------------------------------------------------------------------------


def test_run_tool_dry_run_prints_exact_argv_without_spawning(
    tmp_path, monkeypatch, capsys
):
    root = _make_workspace(tmp_path)
    script = root / "oss-session" / "wright_oss_doctor.py"
    script.write_text("#!/usr/bin/env python3\nraise SystemExit(0)\n")

    def _no_spawn(*_args, **_kwargs):
        raise AssertionError("dry-run must not spawn subprocesses")

    monkeypatch.setattr(cli.subprocess, "run", _no_spawn)
    exit_code = cli.main(
        [
            "--root",
            str(root),
            "run-tool",
            "doctor",
            "--dry-run",
            "--args",
            "--width",
            "10",
        ]
    )
    captured = capsys.readouterr()
    assert exit_code == cli.EXIT_OK
    argv_lines = [
        line for line in captured.out.splitlines() if line.startswith("argv: ")
    ]
    assert len(argv_lines) == 1
    assert json.loads(argv_lines[0][len("argv: "):]) == [
        sys.executable,
        str(script.resolve()),
        "--width",
        "10",
    ]


def test_run_tool_executes_with_literal_list_argv(tmp_path):
    root = _make_workspace(tmp_path)
    script = root / "oss-session" / "wright_oss_doctor.py"
    script.write_text(
        "import sys\n"
        "from pathlib import Path\n"
        'out = Path(__file__).with_name("received.txt")\n'
        'out.write_text("".join(arg + "\\n" for arg in sys.argv[1:]))\n'
    )
    hostile = ["; echo pwned", "$(id)", "| cat /etc/passwd"]
    exit_code = cli.main(
        ["--root", str(root), "run-tool", "doctor", "--args", *hostile]
    )
    assert exit_code == 0
    received = (root / "oss-session" / "received.txt").read_text().splitlines()
    assert received == hostile


def test_run_tool_missing_script_exit_code(tmp_path, capsys):
    root = _make_workspace(tmp_path)
    exit_code = cli.main(["--root", str(root), "run-tool", "bench", "--dry-run"])
    captured = capsys.readouterr()
    assert exit_code == cli.EXIT_TOOL_MISSING
    assert "missing" in captured.err
