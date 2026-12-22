#!/usr/bin/env python3
"""Wright OSS v5.0 unified sovereign operator CLI.

One entrypoint for the Wright OSS operational surface:

* ``inventory``          read-only discovery of components, binaries, Rust
                         ``oss_*.rs`` modules, Qt6 ``wright_*`` widgets,
                         ``oss-session`` tools and ecosystem roots. Opens
                         zero network sockets (existence / stat probes only).
* ``policies``           the hard-enforced Wright OSS v5.0 Sovereignty &
                         Safety Contract plus a deterministic
                         ``policy_sha256`` digest.
* ``run-tool``           allowlisted execution of ``oss-session`` tools via
                         ``subprocess.run(..., shell=False)`` with list argv.
* ``workspace-summary``  read-only LOC / file counts across the Wright OSS
                         workspace and the OSS integration research notes.

Stdlib only. Every filesystem probe is an existence/stat check or a bounded
read of non-secret text files; the CLI never connects to a socket, never
writes to the Konektika database and never touches SaaS.Dex.

Tool allowlist (resolved strictly inside ``<root>/oss-session/``):

=================  ============================
tool name          oss-session script
=================  ============================
doctor             wright_oss_doctor.py
manifest           wright_oss_manifest.py
bench              wright_oss_bench.py
konektika-harness  wright_konektika_harness.py
verify-session     verify_oss_session.sh
smoke-wayland      smoke_nested_wayland.sh
=================  ============================
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import subprocess
import sys
from dataclasses import dataclass
from pathlib import Path

CLI_NAME = "wright_oss_cli"
CLI_VERSION = "5.0.0"
CONTRACT_NAME = "Wright OSS v5.0 Sovereignty & Safety Contract"

SCHEMA_INVENTORY = "wright-oss-inventory/v5"
SCHEMA_SUMMARY = "wright-oss-workspace-summary/v5"

EXIT_OK = 0
EXIT_TOOL_REJECTED = 3
EXIT_TOOL_MISSING = 4

DEFAULT_RESEARCH_DIR = Path(
    "/home/kira0/Konektika-Journal/00-Agent-System/research/"
    "oss-integration-2026-12-15"
)

#: Fixed tool -> script mapping. Names are matched exactly; nothing outside
#: this table can ever be executed by ``run-tool``.
TOOL_ALLOWLIST = {
    "doctor": "wright_oss_doctor.py",
    "manifest": "wright_oss_manifest.py",
    "bench": "wright_oss_bench.py",
    "konektika-harness": "wright_konektika_harness.py",
    "verify-session": "verify_oss_session.sh",
    "smoke-wayland": "smoke_nested_wayland.sh",
}

#: Binary candidates probed read-only for the inventory (first match wins in
#: display order; every existing candidate is reported).
BINARY_CANDIDATES = (
    ("wright-kerneld", "/opt/wright-oss/wright-kerneld"),
    ("wright-kerneld", "/mnt/kira1/build/cargo/release/wright-kerneld"),
    ("wright-ui", "/opt/wright-oss/wright-ui"),
    ("wright-ui", "/mnt/kira1/build/wright-sde/cmake/wright-ui"),
    ("wright-oss.elf", "/home/kira0/wright-oss/build/wright-oss.elf"),
)

#: Directory names never descended into by workspace-summary.
SKIP_DIR_NAMES = frozenset(
    {
        ".git",
        "__pycache__",
        ".mypy_cache",
        ".pytest_cache",
        ".ruff_cache",
        ".venv",
        "venv",
        "node_modules",
        "target",
    }
)

#: Conservative filename markers: any file whose lowercased name contains one
#: of these is never opened by the CLI.
SECRET_MARKERS = (
    ".env",
    ".secrets",
    ".secret",
    ".key",
    ".pem",
    ".gpg",
    ".token",
    ".npmrc",
    ".netrc",
    ".p12",
    ".pfx",
    "secret",
    "password",
    "credential",
    "id_rsa",
    "id_ed25519",
)


@dataclass(frozen=True)
class PathProbe:
    """Result of a single read-only path probe (stat/existence only)."""

    path: str
    exists: bool
    kind: str
    size: int
    executable: bool

    def as_dict(self) -> dict:
        return {
            "path": self.path,
            "exists": self.exists,
            "kind": self.kind,
            "size": self.size,
            "executable": self.executable,
        }


class ToolError(Exception):
    """Base class for run-tool resolution failures."""


class ToolRejectedError(ToolError):
    """Tool name/argument failed the allowlist or path-containment check."""


class ToolMissingError(ToolError):
    """Allowlisted script is not installed in the oss-session directory."""


def probe_path(path: Path) -> PathProbe:
    """Stat a path without opening it. Never follows into file contents."""
    try:
        stat_result = path.stat()
    except OSError:
        return PathProbe(str(path), False, "missing", 0, False)
    if path.is_dir():
        kind = "dir"
    elif path.is_file():
        kind = "file"
    else:
        kind = "other"
    return PathProbe(
        path=str(path),
        exists=True,
        kind=kind,
        size=stat_result.st_size,
        executable=os.access(path, os.X_OK),
    )


def _default_root() -> Path:
    override = os.environ.get("WRIGHT_SDE_ROOT")
    if override:
        return Path(override).expanduser()
    # <root>/oss-session/wright_oss_cli.py -> <root>
    return Path(__file__).resolve().parent.parent


def _is_safe_tool_token(name: str) -> bool:
    """True for lowercase alphanumeric/hyphen tokens that cannot be paths."""
    if not name or len(name) > 64:
        return False
    if not name[0].isalpha() or not name[0].islower():
        return False
    return all(char.islower() or char.isdigit() or char == "-" for char in name)


def _is_secret_name(name: str) -> bool:
    lowered = name.lower()
    return any(marker in lowered for marker in SECRET_MARKERS)


def _count_text_lines(path: Path) -> int | None:
    """Count text lines; ``None`` for unreadable or binary files."""
    try:
        data = path.read_bytes()
    except OSError:
        return None
    if b"\x00" in data[:8192]:
        return None
    if not data:
        return 0
    return data.count(b"\n") + (0 if data.endswith(b"\n") else 1)


# ---------------------------------------------------------------------------
# inventory
# ---------------------------------------------------------------------------


def _source_files(base: Path, patterns: tuple) -> list:
    if not base.is_dir():
        return []
    found = set()
    for pattern in patterns:
        for path in base.glob(pattern):
            if path.is_file():
                found.add(path)
    return sorted(found, key=lambda item: item.name)


def _file_group(paths: list, base: Path) -> dict:
    files = []
    for path in paths:
        probe = probe_path(path)
        if not probe.exists:
            continue
        files.append(
            {"name": path.name, "path": probe.path, "size": probe.size}
        )
    return {
        "base": str(base),
        "exists": base.is_dir(),
        "count": len(files),
        "files": files,
    }


def _session_entries(base: Path) -> dict:
    entries = []
    if base.is_dir():
        for entry in sorted(base.iterdir(), key=lambda item: item.name):
            probe = probe_path(entry)
            entries.append(
                {
                    "name": entry.name,
                    "kind": probe.kind,
                    "size": probe.size,
                    "executable": probe.executable,
                }
            )
    return {
        "base": str(base),
        "exists": base.is_dir(),
        "count": len(entries),
        "entries": entries,
    }


def build_inventory(root: Path, research_dir: Path) -> dict:
    """Discover installed Wright OSS v5.0 components. Zero network I/O."""
    binaries = []
    seen = set()
    candidates = list(BINARY_CANDIDATES)
    for name, env_var in (
        ("wright-kerneld", "WRIGHT_KERNELD"),
        ("wright-ui", "WRIGHT_UI"),
    ):
        override = os.environ.get(env_var)
        if override:
            candidates.append((f"{name} (env {env_var})", override))
    for name, raw_path in candidates:
        if raw_path in seen:
            continue
        seen.add(raw_path)
        binaries.append({"name": name, **probe_path(Path(raw_path)).as_dict()})

    session_dir = root / "oss-session"
    return {
        "schema": SCHEMA_INVENTORY,
        "cli": {"name": CLI_NAME, "version": CLI_VERSION},
        "root": str(root),
        "read_only": True,
        "network_sockets_opened": 0,
        "binaries": binaries,
        "rust_oss_modules": _file_group(
            _source_files(root / "crates/wright-kerneld/src", ("oss_*.rs",)),
            root / "crates/wright-kerneld/src",
        ),
        "qt6_wright_widgets": _file_group(
            _source_files(root / "ui/src", ("wright_*.hpp", "wright_*.cpp")),
            root / "ui/src",
        ),
        "oss_session_tools": _session_entries(session_dir),
        "ecosystem_roots": [
            probe_path(root).as_dict(),
            probe_path(root.parent / "wright-oss").as_dict(),
            probe_path(research_dir).as_dict(),
            probe_path(Path("/opt/wright-oss")).as_dict(),
        ],
    }


def render_inventory_text(document: dict) -> None:
    print(f"Wright OSS inventory (root: {document['root']})")
    print("  binaries:")
    for binary in document["binaries"]:
        state = "present" if binary["exists"] else "missing"
        print(f"    [{state}] {binary['name']} -> {binary['path']}")
    for key, label in (
        ("rust_oss_modules", "Rust oss_*.rs modules"),
        ("qt6_wright_widgets", "Qt6 wright_* widgets"),
        ("oss_session_tools", "oss-session entries"),
    ):
        group = document[key]
        print(f"  {label}: {group['count']} (base: {group['base']})")
        for entry in group.get("files", group.get("entries", [])):
            name = entry.get("name", "?")
            print(f"    {name}")
    print("  ecosystem roots:")
    for root in document["ecosystem_roots"]:
        state = root["kind"] if root["exists"] else "missing"
        print(f"    [{state}] {root['path']}")
    print("  network sockets opened: 0")


# ---------------------------------------------------------------------------
# policies
# ---------------------------------------------------------------------------


def canonical_json(data: object) -> str:
    """Deterministic JSON encoding used for the policy digest."""
    return json.dumps(data, sort_keys=True, separators=(",", ":"), ensure_ascii=True)


def policy_document() -> dict:
    """The Sovereignty & Safety Contract with a deterministic digest."""
    body = {
        "contract": CONTRACT_NAME,
        "version": CLI_VERSION,
        "host": "PolyARCH",
        "air_gap_default": True,
        "approve_cloud": False,
        "forbidden_nim_port": 8030,
        "forbidden_honeypot_ports": [2222, 3307, 5433, 6380],
        "forbidden_ports": [2222, 3307, 5433, 6380, 8030],
        "konektika_db_boundary": {
            "path": "~/.qwen/konektika.db",
            "access": "read-only",
            "writes_forbidden": True,
        },
        "lane_a_cgroup_envelope": {
            "unit": "wright-oss-session.scope",
            "controllers": ["cpu", "memory", "pids"],
            "cpu_quota_percent": 80,
            "memory_high": "4G",
            "tasks_max": 256,
        },
        "saasdex_policy": {
            "white_glove_customization": "forbidden",
            "arithmetic": "exact fixed-point Decimal",
            "rounding_drift_tolerance_centavos": 0,
            "hash_chain_immutable": True,
        },
        "network": {
            "loopback_only": True,
            "telemetry": "forbidden",
            "sockets_opened_by_cli": 0,
        },
    }
    digest = hashlib.sha256(canonical_json(body).encode("utf-8")).hexdigest()
    return {**body, "policy_sha256": digest}


def render_policies_text(document: dict) -> None:
    ports = ", ".join(str(port) for port in document["forbidden_ports"])
    honeypots = ", ".join(
        str(port) for port in document["forbidden_honeypot_ports"]
    )
    envelope = document["lane_a_cgroup_envelope"]
    print(document["contract"])
    print(f"  air_gap_default: {document['air_gap_default']}")
    print(f"  approve_cloud: {document['approve_cloud']}")
    print(f"  forbidden_ports: {ports}")
    print(f"  forbidden_nim_port: {document['forbidden_nim_port']}")
    print(f"  forbidden_honeypot_ports: {honeypots}")
    boundary = document["konektika_db_boundary"]
    print(
        "  konektika_db_boundary: "
        f"{boundary['access']} ({boundary['path']}), writes forbidden"
    )
    print(
        "  lane_a_cgroup_envelope: "
        f"CPUQuota={envelope['cpu_quota_percent']}% "
        f"MemoryHigh={envelope['memory_high']} "
        f"TasksMax={envelope['tasks_max']}"
    )
    saasdex = document["saasdex_policy"]
    print(
        "  saasdex_policy: "
        f"white-glove {saasdex['white_glove_customization']}, "
        f"{saasdex['arithmetic']}, "
        f"{saasdex['rounding_drift_tolerance_centavos']} centavo tolerance"
    )
    print(f"  policy_sha256: {document['policy_sha256']}")


# ---------------------------------------------------------------------------
# run-tool
# ---------------------------------------------------------------------------


def resolve_tool(tool: str, session_dir: Path) -> Path:
    """Resolve an allowlisted tool script strictly inside ``session_dir``."""
    if not _is_safe_tool_token(tool) or tool not in TOOL_ALLOWLIST:
        raise ToolRejectedError(
            f"tool {tool!r} is not allowlisted "
            f"(allowed: {', '.join(sorted(TOOL_ALLOWLIST))})"
        )
    base = session_dir.resolve()
    candidate = (base / TOOL_ALLOWLIST[tool]).resolve()
    if candidate.parent != base:
        raise ToolRejectedError(
            f"tool {tool!r} resolves outside {base}: {candidate}"
        )
    if not candidate.is_file():
        raise ToolMissingError(f"tool {tool!r} script not installed: {candidate}")
    return candidate


def build_tool_argv(script: Path, extra_args: list) -> list:
    """Build a literal list argv for the resolved script. Never a shell."""
    if script.suffix == ".py":
        argv = [sys.executable, str(script)]
    elif script.suffix == ".sh":
        argv = ["bash", str(script)]
    else:
        argv = [str(script)]
    for arg in extra_args:
        if "\x00" in arg:
            raise ToolRejectedError("argument contains a NUL byte")
    argv.extend(extra_args)
    return argv


def _command_run_tool(args: argparse.Namespace, session_dir: Path) -> int:
    extra_args = list(args.args or [])
    if extra_args and extra_args[0] == "--":
        extra_args = extra_args[1:]
    try:
        script = resolve_tool(args.tool, session_dir)
        argv = build_tool_argv(script, extra_args)
    except ToolRejectedError as exc:
        print(f"{CLI_NAME}: rejected: {exc}", file=sys.stderr)
        return EXIT_TOOL_REJECTED
    except ToolMissingError as exc:
        print(f"{CLI_NAME}: missing: {exc}", file=sys.stderr)
        return EXIT_TOOL_MISSING

    if args.dry_run:
        print("dry-run: no subprocess spawned")
        print("argv: " + json.dumps(argv))
        return EXIT_OK

    completed = subprocess.run(
        argv,
        cwd=str(session_dir),
        shell=False,
        check=False,
    )
    return completed.returncode


# ---------------------------------------------------------------------------
# workspace-summary
# ---------------------------------------------------------------------------


def summarize_paths(paths: list, base: Path) -> dict:
    """Count files/lines for text files, never opening secret-marked names."""
    records = []
    total = 0
    for path in sorted(paths):
        if _is_secret_name(path.name):
            continue
        lines = _count_text_lines(path)
        if lines is None:
            continue
        try:
            relative = str(path.relative_to(base))
        except ValueError:
            relative = str(path)
        records.append({"path": relative, "lines": lines})
        total += lines
    return {
        "base": str(base),
        "exists": base.exists(),
        "file_count": len(records),
        "total_lines": total,
        "files": records,
    }


def summarize_tree(base: Path) -> dict:
    if not base.is_dir():
        return summarize_paths([], base)
    paths = []
    for current, dirnames, filenames in os.walk(base):
        dirnames[:] = sorted(
            name for name in dirnames if name not in SKIP_DIR_NAMES
        )
        for filename in sorted(filenames):
            paths.append(Path(current) / filename)
    return summarize_paths(paths, base)


def build_workspace_summary(root: Path, research_dir: Path) -> dict:
    """Read-only LOC/file counts across the four Wright OSS surfaces."""
    groups = {
        "rust_oss_modules": summarize_paths(
            _source_files(root / "crates/wright-kerneld/src", ("oss_*.rs",)),
            root / "crates/wright-kerneld/src",
        ),
        "qt6_wright_widgets": summarize_paths(
            _source_files(root / "ui/src", ("wright_*.hpp", "wright_*.cpp")),
            root / "ui/src",
        ),
        "oss_session": summarize_tree(root / "oss-session"),
        "oss_integration_research": summarize_tree(research_dir),
    }
    totals = {
        "files": sum(group["file_count"] for group in groups.values()),
        "lines": sum(group["total_lines"] for group in groups.values()),
    }
    return {
        "schema": SCHEMA_SUMMARY,
        "root": str(root),
        "research_dir": str(research_dir),
        "read_only": True,
        "secrets_read": 0,
        "groups": groups,
        "totals": totals,
    }


def render_workspace_summary_text(document: dict) -> None:
    print(f"Wright OSS workspace summary (root: {document['root']})")
    for name, group in document["groups"].items():
        state = "" if group["exists"] else " [missing]"
        print(
            f"  {name:<26} files={group['file_count']:<5} "
            f"lines={group['total_lines']:<8} ({group['base']}){state}"
        )
    totals = document["totals"]
    print(f"  {'TOTAL':<26} files={totals['files']:<5} lines={totals['lines']}")


# ---------------------------------------------------------------------------
# argument parsing
# ---------------------------------------------------------------------------


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="wright_oss_cli.py",
        description=(
            "Wright OSS v5.0 unified sovereign operator CLI: read-only "
            "inventory, Sovereignty & Safety Contract, allowlisted tool "
            "dispatch and workspace LOC summary."
        ),
    )
    parser.add_argument(
        "--root",
        default=None,
        help="Wright SDE root (default: $WRIGHT_SDE_ROOT or the "
        "parent of this script).",
    )
    parser.add_argument(
        "--research-dir",
        default=None,
        help="OSS integration research directory "
        "(default: Konektika-Journal oss-integration-2026-12-15).",
    )
    subparsers = parser.add_subparsers(dest="command", required=True)

    inventory = subparsers.add_parser(
        "inventory", help="discover installed Wright OSS components (read-only)"
    )
    inventory.add_argument("--json", action="store_true", help="emit JSON")

    policies = subparsers.add_parser(
        "policies", help="print the Sovereignty & Safety Contract"
    )
    policies.add_argument("--json", action="store_true", help="emit JSON")

    run_tool = subparsers.add_parser(
        "run-tool",
        help="run an allowlisted oss-session tool (shell=False, list argv)",
    )
    run_tool.add_argument("tool", help=f"one of: {', '.join(sorted(TOOL_ALLOWLIST))}")
    run_tool.add_argument(
        "--dry-run",
        action="store_true",
        help="print the exact argv without spawning a subprocess",
    )
    run_tool.add_argument(
        "--args",
        nargs=argparse.REMAINDER,
        default=[],
        help="remaining argv elements passed literally to the tool (must be last)",
    )

    summary = subparsers.add_parser(
        "workspace-summary",
        help="read-only LOC/file counts across the Wright OSS surfaces",
    )
    summary.add_argument("--json", action="store_true", help="emit JSON")
    return parser


def _emit_json(document: dict) -> None:
    print(json.dumps(document, indent=2, sort_keys=True))


def main(argv: list | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    root = (
        Path(args.root).expanduser()
        if args.root
        else _default_root()
    )
    research_dir = (
        Path(args.research_dir).expanduser()
        if args.research_dir
        else DEFAULT_RESEARCH_DIR
    )

    if args.command == "inventory":
        document = build_inventory(root, research_dir)
        if args.json:
            _emit_json(document)
        else:
            render_inventory_text(document)
        return EXIT_OK
    if args.command == "policies":
        document = policy_document()
        if args.json:
            _emit_json(document)
        else:
            render_policies_text(document)
        return EXIT_OK
    if args.command == "run-tool":
        return _command_run_tool(args, root / "oss-session")
    if args.command == "workspace-summary":
        document = build_workspace_summary(root, research_dir)
        if args.json:
            _emit_json(document)
        else:
            render_workspace_summary_text(document)
        return EXIT_OK
    raise AssertionError(f"unhandled command: {args.command!r}")


if __name__ == "__main__":
    sys.exit(main())
