#!/usr/bin/env python3
"""Opt-in registration of the Wright MDE Super-Agent MCP server with local agents.

Detects installed MCP-capable agent CLIs (OpenCode, Claude Code, Codex, Gemini
CLI) and, **only with explicit operator consent**, registers the local Wright
stdio MCP server in each agent's user configuration through that agent's own
CLI. This script never reads, prints, or logs agent configuration files,
credentials, or tokens; it only invokes the agent's `mcp` subcommand and logs
the resulting status.

Consent model (fail-closed):
  * Without `--yes` (or an interactive `y` answer at a TTY prompt), nothing is
    modified. The script emits the exact commands it would run, the pinned
    server SHA-256, and exits 0 with `consent_required: true`.
  * `--dry-run` always prints the plan and never modifies anything.
  * `--check` verifies that the pinned server hash still matches the manifest
    written at registration time and reports which agents currently list the
    server. Exit code is non-zero on hash drift.
  * On registration, `~/.local/share/wright-sde/mcp-autoconfig.json` records
    the server script path, its SHA-256, the command line, and the requested
    least-privilege profile (`WRIGHT_MCP_PROFILE=readonly` is the bridge
    default; agents should be opted up to `worker`/`elevated` explicitly).

Supported detectors (only actions agents that are actually installed):
  * OpenCode    (`opencode mcp add --global ...`)
  * Claude Code (`claude mcp add --scope user ...`)
  * Codex       (`codex mcp add ...`)
  * Gemini CLI  (`gemini mcp add ...`)

Typical explicit invocation:

    python3 scripts/wright_mcp_autoconfig.py --yes

The Wright UI no longer registers servers silently on launch: it invokes this
script in plan-only mode, so the operator sees the pending plan in
`~/.local/share/wright-sde/mcp-autoconfig.log` and can opt in from a shell when
ready.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import shlex
import shutil
import subprocess
import sys
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

SERVER_NAME = "wright-super-agent"
REPO_ROOT = Path(__file__).resolve().parent.parent
SERVER_SCRIPT = REPO_ROOT / "scripts" / "wright_mcp_server.py"
PYTHON = "/usr/bin/python3" if Path("/usr/bin/python3").exists() else sys.executable
STATE_DIR = Path.home() / ".local" / "share" / "wright-sde"
LOG_PATH = STATE_DIR / "mcp-autoconfig.log"
MANIFEST_PATH = STATE_DIR / "mcp-autoconfig.json"
DEFAULT_PROFILE = "readonly"


def _utc_now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def log(message: str) -> None:
    try:
        LOG_PATH.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
        with LOG_PATH.open("a", encoding="utf-8") as f:
            f.write(f"{_utc_now()} {message}\n")
    except OSError:
        pass


def server_sha256() -> str:
    digest = hashlib.sha256()
    with SERVER_SCRIPT.open("rb") as f:
        for chunk in iter(lambda: f.read(65536), b""):
            digest.update(chunk)
    return digest.hexdigest()


def _find_cli(name: str) -> str | None:
    found = shutil.which(name)
    if found:
        return found
    for candidate in (
        Path.home() / ".opencode" / "bin" / name,
        Path.home() / ".local" / "bin" / name,
        Path("/usr/local/bin") / name,
    ):
        if candidate.is_file() and os.access(candidate, os.X_OK):
            return str(candidate)
    return None


def _run(cmd: list[str], timeout: int = 20) -> tuple[bool, str]:
    try:
        proc = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout, check=False)
        # Never log full command output blindly; agent CLIs may echo config paths.
        return proc.returncode == 0, f"rc={proc.returncode}"
    except (OSError, subprocess.TimeoutExpired) as exc:
        return False, type(exc).__name__


def _server_command() -> list[str]:
    return [PYTHON, str(SERVER_SCRIPT)]


def _has_server(cli: str) -> bool:
    try:
        proc = subprocess.run([cli, "mcp", "list"], capture_output=True, text=True, timeout=15, check=False)
    except (OSError, subprocess.TimeoutExpired):
        return False
    if proc.returncode != 0:
        return False
    for line in proc.stdout.splitlines():
        # Match only the server name; never print the list (may contain config details).
        tokens = line.replace("\u2713", " ").replace("\u2717", " ").replace("\u2022", " ").split()
        if tokens and tokens[0] == SERVER_NAME:
            return True
    return False


def _installed_agents() -> list[str]:
    return [name for name in ("opencode", "claude", "codex", "gemini") if _find_cli(name)]


def _configured_agents() -> dict[str, bool]:
    return {name: bool(_find_cli(name) and _has_server(_find_cli(name) or "")) for name in _installed_agents()}


def _build_plan() -> dict[str, Any]:
    commands: dict[str, Any] = {}
    for name, builder in (
        ("opencode", lambda cli: [cli, "mcp", "add", "--global", SERVER_NAME, "--", *_server_command()]),
        ("claude", lambda cli: [cli, "mcp", "add", "--scope", "user", SERVER_NAME, "--", *_server_command()]),
        ("codex", lambda cli: [cli, "mcp", "add", SERVER_NAME, "--", *_server_command()]),
        ("gemini", lambda cli: [cli, "mcp", "add", SERVER_NAME, "--", *_server_command()]),
    ):
        cli = _find_cli(name)
        if not cli:
            commands[name] = {"status": "not-present"}
        elif _has_server(cli):
            commands[name] = {"status": "already-configured"}
        else:
            commands[name] = {"status": "would-attach", "command": builder(cli)}
    return {
        "server": SERVER_NAME,
        "server_script": str(SERVER_SCRIPT),
        "server_sha256": server_sha256(),
        "default_profile": DEFAULT_PROFILE,
        "profile_note": (
            "The MCP bridge defaults to WRIGHT_MCP_PROFILE=readonly (ReadOnlyObserver, Tier 0). "
            "Opt up per agent with WRIGHT_MCP_PROFILE=worker or elevated only if required."
        ),
        "manifest_path": str(MANIFEST_PATH),
        "log_path": str(LOG_PATH),
        "agents": commands,
    }


def _apply_plan(plan: dict[str, Any]) -> dict[str, Any]:
    results: dict[str, Any] = {}
    for name, entry in plan["agents"].items():
        status = entry["status"]
        if status in ("not-present", "already-configured"):
            results[name] = {"status": status}
            continue
        cmd = entry["command"]
        ok, detail = _run(cmd)
        if not ok and name == "opencode" and "--" in cmd:
            # Alternate CLI parser form without the option terminator.
            alt = [c for c in cmd if c != "--"]
            ok, detail = _run(alt)
        results[name] = {"status": "attached" if ok else f"failed({detail})"}
        log(f"{name}: {results[name]['status']}")
    return results


def _write_manifest(plan: dict[str, Any], results: dict[str, Any]) -> None:
    try:
        STATE_DIR.mkdir(parents=True, exist_ok=True, mode=0o700)
        os.chmod(STATE_DIR, 0o700)
        manifest = {
            "server": SERVER_NAME,
            "server_script": plan["server_script"],
            "server_sha256": plan["server_sha256"],
            "default_profile": plan["default_profile"],
            "command": _server_command(),
            "registered_at": _utc_now(),
            "agents": results,
        }
        tmp = MANIFEST_PATH.with_suffix(".json.tmp")
        tmp.write_text(json.dumps(manifest, indent=2, sort_keys=True) + "\n", encoding="utf-8")
        os.chmod(tmp, 0o600)
        tmp.replace(MANIFEST_PATH)
    except OSError as exc:
        log(f"manifest-write-failed: {type(exc).__name__}")


def _check() -> dict[str, Any]:
    current = server_sha256()
    manifest: dict[str, Any] | None = None
    manifest_error: str | None = None
    try:
        manifest = json.loads(MANIFEST_PATH.read_text(encoding="utf-8"))
    except FileNotFoundError:
        manifest_error = "manifest missing; run with --yes to register"
    except (OSError, json.JSONDecodeError):
        manifest_error = "manifest unreadable"
    pinned = manifest.get("server_sha256") if isinstance(manifest, dict) else None
    hash_ok = bool(pinned) and pinned == current
    return {
        "server_sha256": current,
        "pinned_sha256": pinned,
        "hash_match": hash_ok,
        "manifest_error": manifest_error,
        "configured": _configured_agents(),
    }


def _prompt_consent(plan: dict[str, Any]) -> bool:
    if not sys.stdin.isatty():
        return False
    print("Wright MCP autoconfig will run these registrations:", file=sys.stderr)
    for name, entry in plan["agents"].items():
        if entry["status"] == "would-attach":
            print(f"  {name}: {shlex.join(entry['command'])}", file=sys.stderr)
    print(f"Server SHA-256: {plan['server_sha256']}", file=sys.stderr)
    print("Default bridge profile: readonly (ReadOnlyObserver, Tier 0).", file=sys.stderr)
    try:
        answer = input("Register the Wright MCP bridge in these agent CLIs? [y/N] ").strip().lower()
    except EOFError:
        return False
    return answer in ("y", "yes")


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--yes", action="store_true", help="Explicit consent to modify agent CLI configurations.")
    parser.add_argument("--dry-run", action="store_true", help="Print the registration plan; never modify anything.")
    parser.add_argument("--check", action="store_true", help="Verify pinned server hash and agent attachment status.")
    parser.add_argument("--non-interactive", action="store_true", help="Never prompt even if stdin is a TTY.")
    parser.add_argument("--quiet", action="store_true", help="Suppress JSON summary on stdout.")
    parser.add_argument("--json", action="store_true", help="Emit machine-readable summary (default).")
    args = parser.parse_args(argv)

    if not SERVER_SCRIPT.is_file():
        sys.stderr.write(f"wright-mcp-autoconfig: missing server script: {SERVER_SCRIPT}\n")
        return 1

    if args.check:
        result = _check()
        if not args.quiet:
            print(json.dumps(result, indent=2, sort_keys=True))
        return 0 if (result["hash_match"] and all(result["configured"].values())) else 3

    plan = _build_plan()
    if args.dry_run or (args.quiet and not args.yes):
        # UI launch uses --quiet: log a consent-required note and never mutate.
        if not args.dry_run and any(v["status"] == "would-attach" for v in plan["agents"].values()):
            log("consent-required: run scripts/wright_mcp_autoconfig.py --yes to register agents")
        if not args.quiet:
            print(json.dumps({**plan, "applied": False, "dry_run": True, "consent_required": True}, indent=2, sort_keys=True))
        return 0

    consented = args.yes
    if not consented and not args.non_interactive:
        consented = _prompt_consent(plan)
    if not consented:
        log("consent-required: no changes made")
        if not args.quiet:
            print(json.dumps({**plan, "applied": False, "consent_required": True}, indent=2, sort_keys=True))
        return 0

    results = _apply_plan(plan)
    _write_manifest(plan, results)
    failed = [name for name, r in results.items() if str(r["status"]).startswith("failed")]
    summary = {
        "server": SERVER_NAME,
        "command": _server_command(),
        "server_sha256": plan["server_sha256"],
        "default_profile": DEFAULT_PROFILE,
        "applied": True,
        "agents": results,
        "attached": [n for n, r in results.items() if r["status"] in ("attached", "already-configured")],
        "failed": failed,
        "manifest_path": str(MANIFEST_PATH),
    }
    if not args.quiet:
        print(json.dumps(summary, indent=2, sort_keys=True))
    return 0 if not failed else 1


if __name__ == "__main__":
    raise SystemExit(main())
