#!/usr/bin/env python3
"""Auto-attach the Wright MDE Super-Agent MCP server to agents in this environment.

Detects installed MCP-capable agent CLIs and registers the local Wright stdio
MCP server in each agent's user/global configuration. Uses each agent's own
CLI so existing agent configuration and credential/token fields are never read
or printed by this script. Safe and idempotent to run repeatedly.

Supported detectors (only actions agents that are actually installed):
  * OpenCode   (`opencode mcp add --global ...`)
  * Claude Code (`claude mcp add --scope user ...`)
  * Codex       (`codex mcp add ...`)
  * Gemini CLI  (`gemini mcp add ...`)

No tokens or secrets are read, logged, or emitted. Logs only tool names and
success/failure status to ~/.local/share/wright-sde/mcp-autoconfig.log.
"""

from __future__ import annotations

import argparse
import json
import os
import shutil
import subprocess
import sys
from datetime import datetime, timezone
from pathlib import Path

SERVER_NAME = "wright-super-agent"
REPO_ROOT = Path(__file__).resolve().parent.parent
SERVER_SCRIPT = REPO_ROOT / "scripts" / "wright_mcp_server.py"
PYTHON = "/usr/bin/python3" if Path("/usr/bin/python3").exists() else sys.executable
LOG_PATH = Path.home() / ".local" / "share" / "wright-sde" / "mcp-autoconfig.log"


def log(message: str) -> None:
    try:
        LOG_PATH.parent.mkdir(parents=True, mode=0o700, exist_ok=True)
        with LOG_PATH.open("a", encoding="utf-8") as f:
            stamp = datetime.now(timezone.utc).isoformat(timespec="seconds")
            f.write(f"{stamp} {message}\n")
    except OSError:
        pass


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


def _opencode_has_server(cli: str) -> bool:
    try:
        proc = subprocess.run([cli, "mcp", "list"], capture_output=True, text=True, timeout=15, check=False)
    except (OSError, subprocess.TimeoutExpired):
        return False
    if proc.returncode != 0:
        return False
    for line in proc.stdout.splitlines():
        # Match only the server name, never print the list (may contain config details).
        tokens = line.replace("✓", " ").replace("✗", " ").replace("•", " ").split()
        if tokens and tokens[0] == SERVER_NAME:
            return True
    return False


def ensure_opencode(cli: str) -> dict:
    if _opencode_has_server(cli):
        return {"agent": "opencode", "status": "already-configured"}
    cmd = [cli, "mcp", "add", "--global", SERVER_NAME, "--", PYTHON, str(SERVER_SCRIPT)]
    ok, detail = _run(cmd)
    if not ok:
        # Alternate CLI parser form without the option terminator.
        ok, detail = _run([cli, "mcp", "add", "--global", SERVER_NAME, PYTHON, str(SERVER_SCRIPT)])
    return {"agent": "opencode", "status": "attached" if ok else f"failed({detail})"}


def ensure_claude(cli: str) -> dict:
    cmd = [cli, "mcp", "add", "--scope", "user", SERVER_NAME, "--", PYTHON, str(SERVER_SCRIPT)]
    ok, detail = _run(cmd)
    return {"agent": "claude", "status": "attached" if ok else f"failed({detail})"}


def ensure_codex(cli: str) -> dict:
    cmd = [cli, "mcp", "add", SERVER_NAME, "--", PYTHON, str(SERVER_SCRIPT)]
    ok, detail = _run(cmd)
    return {"agent": "codex", "status": "attached" if ok else f"failed({detail})"}


def ensure_gemini(cli: str) -> dict:
    cmd = [cli, "mcp", "add", SERVER_NAME, PYTHON, str(SERVER_SCRIPT)]
    ok, detail = _run(cmd)
    return {"agent": "gemini", "status": "attached" if ok else f"failed({detail})"}


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--quiet", action="store_true", help="Suppress JSON summary on stdout.")
    parser.add_argument("--json", action="store_true", help="Emit machine-readable summary.")
    args = parser.parse_args(argv)

    if not SERVER_SCRIPT.is_file():
        sys.stderr.write(f"wright-mcp-autoconfig: missing server script: {SERVER_SCRIPT}\n")
        return 1

    actions = [
        ("opencode", ensure_opencode),
        ("claude", ensure_claude),
        ("codex", ensure_codex),
        ("gemini", ensure_gemini),
    ]
    results: list[dict] = []
    for name, handler in actions:
        cli = _find_cli(name)
        if not cli:
            results.append({"agent": name, "status": "not-present"})
            continue
        result = handler(cli)
        results.append(result)
        log(f"{name}: {result['status']}")

    summary = {
        "server": SERVER_NAME,
        "command": [PYTHON, str(SERVER_SCRIPT)],
        "results": results,
        "attached": [r["agent"] for r in results if r["status"] in ("attached", "already-configured")],
        "failed": [r["agent"] for r in results if r["status"].startswith("failed")],
    }
    if not args.quiet:
        print(json.dumps(summary, indent=2))
    return 0 if not summary["failed"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
