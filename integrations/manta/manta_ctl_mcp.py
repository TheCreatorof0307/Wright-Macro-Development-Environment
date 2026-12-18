#!/usr/bin/env python3
"""Manta-Ray Game Instance control plane (MCP, stdio).

Exposes the headless Manta-Ray simulation as manageable BOUND tools:
  manta_start   - launch the simulation detached (refuses if running)
  manta_stop    - SIGTERM, SIGKILL fallback, pidfile cleanup
  manta_status  - liveness, uptime, witnessed-evidence ledger counts

Governance: this server never opens the undisclosed proprietary model's SQLite database. The
simulation journals witnessed evidence to a local JSONL ledger, and
status may read the undisclosed proprietary model health through the governed HTTP gateway
(MANTA_GO_URL, default 127.0.0.1:8767). Direct writes to the undisclosed proprietary model's
developmental state are prohibited (RULES.md Mandate 5).
"""
import json
import os
import signal
import subprocess
import sys
import time
import urllib.request
from datetime import datetime

PIDFILE = "/tmp/manta-sim.pid"
LOGFILE = "/tmp/manta-sim.log"
SIM = os.path.join(os.path.dirname(os.path.abspath(__file__)), "headless_sim.py")
LEDGER = os.environ.get("MANTA_SIM_LEDGER") or os.path.join(
    os.path.expanduser("~"), ".local", "share", "manta", "evidence_ledger.jsonl")
MANTA_GO_URL = os.environ.get("MANTA_GO_URL", "http://127.0.0.1:8767")

TOOLS = [
    {"name": "manta_start",
     "description": "Launch the headless Manta-Ray simulation detached.",
     "inputSchema": {"type": "object", "properties": {
         "interval": {"type": "number", "description": "seconds per tick"},
         "batch_size": {"type": "integer", "description": "facts per tick"}}}},
    {"name": "manta_stop",
     "description": "Stop the headless Manta-Ray simulation.",
     "inputSchema": {"type": "object", "properties": {}}},
    {"name": "manta_status",
     "description": "Liveness, uptime, witnessed-evidence ledger counts and rate.",
     "inputSchema": {"type": "object", "properties": {}}},
]


def _alive():
    try:
        with open(PIDFILE) as f:
            pid = int(f.read().strip())
        os.kill(pid, 0)
        return pid
    except Exception:
        return 0


def _uptime(pid):
    """Seconds since the pidfile was written (best-effort start time)."""
    if not pid:
        return 0
    try:
        return max(0, int(time.time() - os.stat(PIDFILE).st_mtime))
    except OSError:
        return 0


def _ledger_rows():
    """Count local witnessed-evidence ledger rows (total, last hour, last entry)."""
    total, last_hour, last = 0, 0, None
    cutoff = time.time() - 3600
    try:
        with open(LEDGER, encoding="utf-8") as f:
            for line in f:
                line = line.strip()
                if not line:
                    continue
                try:
                    entry = json.loads(line)
                except json.JSONDecodeError:
                    continue
                total += 1
                try:
                    epoch = datetime.fromisoformat(entry.get("timestamp", "")).timestamp()
                except (TypeError, ValueError):
                    epoch = 0.0
                if epoch >= cutoff:
                    last_hour += 1
                last = entry
    except FileNotFoundError:
        return 0, 0, None
    except OSError as e:
        return -1, -1, {"error": str(e)}
    summary = None
    if last:
        summary = {
            "timestamp": last.get("timestamp"),
            "tick": last.get("tick"),
            "facts": last.get("facts"),
            "action": last.get("action"),
        }
    return total, last_hour, summary


def _model_health():
    """Read the undisclosed proprietary model health through the governed HTTP gateway (read-only)."""
    try:
        with urllib.request.urlopen(f"{MANTA_GO_URL}/api/health", timeout=2.0) as resp:
            payload = json.loads(resp.read().decode("utf-8"))
        growth = payload.get("growth") or {}
        return {"status": payload.get("status"), "stage": growth.get("stage"),
                "memories": payload.get("memories"),
                "connections": payload.get("connections")}
    except Exception as e:
        return {"error": str(e)}


def handle(req):
    rid, method, params = req.get("id"), req.get("method"), req.get("params", {})
    if method == "initialize":
        return {"jsonrpc": "2.0", "id": rid, "result": {
            "protocolVersion": "2024-11-05", "capabilities": {"tools": {}},
            "serverInfo": {"name": "manta-game-instance", "version": "1.0.0"}}}
    if method == "notifications/initialized":
        return None
    if method == "tools/list":
        return {"jsonrpc": "2.0", "id": rid, "result": {"tools": TOOLS}}
    if method == "tools/call":
        name, args = params.get("name"), params.get("arguments", {}) or {}

        def ok_text(payload):
            return {"jsonrpc": "2.0", "id": rid, "result": {
                "content": [{"type": "text",
                             "text": json.dumps(payload)}]}}

        try:
            if name == "manta_status":
                pid = _alive()
                total, hour, last = _ledger_rows()
                return ok_text({"running": pid != 0, "pid": pid or None,
                                "uptime_seconds": _uptime(pid),
                                "ledger_total": total,
                                "ledger_last_hour": hour,
                                "ledger_path": LEDGER,
                                "last_cycle": last,
                                "the model": _model_health()})
            if name == "manta_start":
                if _alive():
                    raise RuntimeError("already running (refusing duplicate)")
                if not os.path.exists(SIM):
                    raise RuntimeError(f"headless runner missing: {SIM}")
                interval = float(args.get("interval", 0.8))
                batch = int(args.get("batch_size", 3))
                logf = open(LOGFILE, "a")
                p = subprocess.Popen(
                    ["python3", SIM, "--interval", str(interval),
                     "--batch-size", str(batch)],
                    stdout=logf, stderr=subprocess.STDOUT,
                    stdin=subprocess.DEVNULL, start_new_session=True)
                with open(PIDFILE, "w") as f:
                    f.write(str(p.pid))
                return ok_text({"started": True, "pid": p.pid,
                                "interval": interval, "batch_size": batch})
            if name == "manta_stop":
                pid = _alive()
                if not pid:
                    return ok_text({"stopped": False,
                                    "reason": "not running"})
                try:
                    os.kill(pid, signal.SIGTERM)
                except OSError:
                    pass
                deadline = time.time() + 5.0
                while time.time() < deadline and _alive() == pid:
                    time.sleep(0.1)
                if _alive() == pid:
                    try:
                        os.kill(pid, signal.SIGKILL)
                    except OSError:
                        pass
                    time.sleep(0.2)
                try:
                    os.unlink(PIDFILE)
                except OSError:
                    pass
                return ok_text({"stopped": True, "pid": pid})
            raise ValueError(f"unknown tool: {name}")
        except Exception as e:
            return {"jsonrpc": "2.0", "id": rid, "error": {"code": -32000, "message": str(e)}}
    return {"jsonrpc": "2.0", "id": rid, "error": {"code": -32601, "message": f"unsupported: {method}"}}


def main():
    while True:
        line = sys.stdin.readline()
        if not line:
            break
        line = line.strip()
        if not line:
            continue
        try:
            resp = handle(json.loads(line))
            if resp is not None:
                sys.stdout.write(json.dumps(resp) + "\n")
                sys.stdout.flush()
        except Exception as e:
            sys.stdout.write(json.dumps(
                {"jsonrpc": "2.0", "id": None,
                 "error": {"code": -32700, "message": str(e)}}) + "\n")
            sys.stdout.flush()


if __name__ == "__main__":
    main()
