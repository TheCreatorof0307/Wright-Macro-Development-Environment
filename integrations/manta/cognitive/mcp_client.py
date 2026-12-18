"""
MANTA Phase 6.7 — the undisclosed proprietary model MCP Client.
Lightweight JSON-RPC client that spawns model_mcp.py as a subprocess
and communicates over stdio. Replaces direct SQLite writes with proper
MCP tool calls (ncc_ingest, save_memory, add_connection).
"""

import os
import sys
import json
import time
import subprocess
import threading
from typing import Optional


class MCPClient:
    """
    Minimal MCP JSON-RPC client over stdio subprocess.

    Spawns model_mcp.py, sends initialize handshake, then
    calls tools via the tools/call method.
    """

    def __init__(self, server_path: str = ""):
        if not server_path:
            server_path = os.environ.get("MANTA_MCP_SERVER", "").strip()
        self.server_path = server_path
        self.process: Optional[subprocess.Popen[str]] = None  # type: ignore[type-arg]
        self._lock = threading.Lock()
        self._request_id = 0
        self._connected = False
        self._server_info: dict = {}
        self.published_count = 0
        self.error_count = 0

    def __enter__(self):
        self.connect()
        return self

    def __exit__(self, *args):
        self.close()

    def connect(self, timeout: float = 15.0) -> bool:
        """Spawn MCP server subprocess and perform JSON-RPC initialize."""
        if self._connected:
            return True

        if not os.path.exists(self.server_path):
            print(f"[MCP] Server not found: {self.server_path}", file=sys.stderr)
            return False

        try:
            self.process = subprocess.Popen(
                ["python3", self.server_path],
                stdin=subprocess.PIPE,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
            )
        except Exception as e:
            print(f"[MCP] Failed to start server: {e}", file=sys.stderr)
            return False

        self._start_stderr_reader()

        init = self._call("initialize", {
            "protocolVersion": "2024-11-05",
            "capabilities": {},
            "clientInfo": {"name": "manta-cognitive", "version": "0.6.7"},
        }, timeout=timeout)

        if init is None or "error" in init:
            print(f"[MCP] Initialize failed: {init}", file=sys.stderr)
            self.close()
            return False

        self._server_info = init.get("result", {})
        self._connected = True
        server_name = self._server_info.get("serverInfo", {}).get("name", "unknown")
        print(f"[MCP] Connected to {server_name}", file=sys.stderr)
        return True

    def call_tool(self, name: str, arguments: dict, timeout: float = 5.0) -> dict:
        """Call an MCP tool via tools/call."""
        result = self._call("tools/call", {
            "name": name,
            "arguments": arguments,
        }, timeout=timeout)

        if result is None:
            self.error_count += 1
            return {"error": "connection lost"}

        if "error" in result:
            self.error_count += 1
            return {"error": result["error"]}

        content = (
            result.get("result", {})
            .get("content", [{"text": json.dumps({"ok": True})}])
        )
        if content and isinstance(content, list):
            text = content[0].get("text", "")
            try:
                parsed = json.loads(text)
                if isinstance(parsed, dict) and "id" in parsed:
                    self.published_count += 1
                return parsed
            except (json.JSONDecodeError, TypeError):
                return {"ok": True, "_raw": text}
        return {"ok": True}

    def ncc_ingest(self, fact: str, category: str = "perception",
                   confidence: float = 0.8, timeout: float = 5.0) -> dict:
        """Ingest a fact into the undisclosed proprietary model's NCC."""
        return self.call_tool("ncc_ingest", {
            "fact": fact,
            "category": category,
            "confidence": confidence,
        }, timeout=timeout)

    def save_memory(self, fact: str, category: str = "perception",
                    confidence: float = 0.8, timeout: float = 5.0) -> dict:
        """Save a memory via MCP."""
        return self.call_tool("save_memory", {
            "fact": fact,
            "category": category,
            "confidence": confidence,
        }, timeout=timeout)

    def add_connection(self, from_concept: str, to_concept: str,
                       relation: str, timeout: float = 5.0) -> dict:
        """Add knowledge graph connection via MCP."""
        return self.call_tool("add_connection", {
            "from_concept": from_concept,
            "to_concept": to_concept,
            "relation": relation,
        }, timeout=timeout)

    def get_stats(self, timeout: float = 5.0) -> dict:
        """Get the undisclosed proprietary model stats via MCP."""
        return self.call_tool("get_stats", {}, timeout=timeout)

    def health(self, timeout: float = 5.0) -> dict:
        """Check MCP server health."""
        return self.call_tool("get_health_status", {}, timeout=timeout)

    @property
    def connected(self) -> bool:
        return self._connected and self.process is not None and self.process.poll() is None

    def get_status(self) -> dict:
        return {
            "connected": self.connected,
            "published": self.published_count,
            "errors": self.error_count,
            "server_info": self._server_info,
        }

    def close(self):
        self._connected = False
        proc = self.process
        if proc:
            try:
                if proc.stdin:
                    proc.stdin.close()
            except Exception:
                pass
            try:
                proc.terminate()
                proc.wait(timeout=3)
            except Exception:
                try:
                    proc.kill()
                    proc.wait(timeout=1)
                except Exception:
                    pass
            self.process = None

    def _call(self, method: str, params: dict, timeout: float = 5.0) -> Optional[dict]:
        with self._lock:
            self._request_id += 1
            rid = self._request_id
            request = json.dumps({
                "jsonrpc": "2.0",
                "method": method,
                "params": params,
                "id": rid,
            }) + "\n"

            proc = self.process
            if not proc or proc.poll() is not None:
                return None

            try:
                proc.stdin.write(request)  # type: ignore[union-attr]
                proc.stdin.flush()         # type: ignore[union-attr]
            except (BrokenPipeError, OSError) as e:
                print(f"[MCP] Write error: {e}", file=sys.stderr)
                self._connected = False
                return None

            deadline = time.monotonic() + timeout
            response = ""
            while time.monotonic() < deadline:
                if proc.stdout and proc.stdout.readable():  # type: ignore[union-attr]
                    try:
                        line = proc.stdout.readline()  # type: ignore[union-attr]
                        if not line:
                            if proc.poll() is not None:
                                return None
                            time.sleep(0.01)
                            continue
                        response = line
                        break
                    except Exception:
                        time.sleep(0.01)
                        continue
                time.sleep(0.01)

            if not response:
                print(f"[MCP] Timeout waiting for response to {method}", file=sys.stderr)
                return {"error": "timeout"}

            try:
                return json.loads(response)
            except (json.JSONDecodeError, UnicodeDecodeError) as e:
                print(f"[MCP] Parse error: {e} | raw={response[:200]}", file=sys.stderr)
                return {"error": str(e)}

    def _start_stderr_reader(self):
        if not self.process or not self.process.stderr:
            return
        def _read_stderr():
            while self.process and self.process.stderr:
                try:
                    line = self.process.stderr.readline()
                    if not line:
                        break
                except Exception:
                    break
        t = threading.Thread(target=_read_stderr, daemon=True)
        t.start()


def create_mcp_client(server_path: str = "") -> MCPClient:
    """Factory: create and connect an MCP client."""
    client = MCPClient(server_path)
    client.connect()
    return client