"""End-to-end verification suite for the hardened Manta-Ray gateway and the
governance-clean MCP control plane.

Covered contracts (all verified against the live sources/binaries on PolyARCH):

1. Governance cleanliness of ``manta_ctl_mcp.py`` and ``headless_sim.py``:
   no ``sqlite3`` import, no ``model.db`` write path, no ``stage_level``
   reference. the undisclosed proprietary model is an SEI whose developmental state is never written
   directly (RULES.md Mandate 5).
2. Live stdio JSON-RPC exercise of ``manta_ctl_mcp.py`` with an isolated
   ``MANTA_SIM_LEDGER`` under ``tmp_path``: ``initialize``, ``tools/list``,
   ``tools/call manta_status``, plus a check that the server process holds no
   ``~/.manta/model.db`` file handle.
3. Isolated exercise of ``headless_sim.py``'s witnessed-evidence JSONL ledger
   writer/tick helpers against ``tmp_path`` with zero SQLite creation.
4. Native shared-library linkage (``ldd``) for all 6 built Manta-Ray ``.so``
   libraries and the Go gateway's loopback default (``127.0.0.1:8794``) plus a
   live ephemeral-port ``GET /api/health`` test that always reaps its process.

Every test is hermetic: no writes to the undisclosed proprietary model's SQLite database, no orphan
background processes.
"""

from __future__ import annotations

import ast
import contextlib
import importlib.util
import json
import os
import select
import socket
import subprocess
import sys
import time
import urllib.error
import urllib.request
from datetime import datetime
from pathlib import Path

import pytest

MANTA_DIR = Path(__file__).resolve().parents[1]
MCP_SERVER = MANTA_DIR / "manta_ctl_mcp.py"
HEADLESS_SIM = MANTA_DIR / "headless_sim.py"
GATEWAY_BIN = MANTA_DIR / "go" / "manta-gateway"
GATEWAY_SRC = MANTA_DIR / "go" / "cmd" / "gateway.go"
MODEL_DB = Path.home() / ".manta" / "model.db"

SHARED_LIBS = [
    MANTA_DIR / "fortran" / "build" / "libmanifold_geometry.so",
    MANTA_DIR / "fortran" / "build" / "libmanta_numerics.so",
    MANTA_DIR / "c" / "build" / "libmanta_renderer.so",
    MANTA_DIR / "c" / "build" / "libmanta_audio.so",
    MANTA_DIR / "c" / "build" / "libmanta_compositor.so",
    MANTA_DIR / "c" / "build" / "libmanta_sdl2.so",
]

GOVERNED_SOURCES = [MCP_SERVER, HEADLESS_SIM]


# ──────────────────────────────────────────────────────────────
# Static helpers
# ──────────────────────────────────────────────────────────────


def _parse(source: Path) -> ast.Module:
    return ast.parse(source.read_text(encoding="utf-8"), filename=str(source))


def _imported_roots(tree: ast.Module) -> set[str]:
    roots: set[str] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            roots.update(alias.name.split(".")[0] for alias in node.names)
        elif isinstance(node, ast.ImportFrom) and node.module:
            roots.add(node.module.split(".")[0])
    return roots


def _referenced_tokens(tree: ast.Module) -> set[str]:
    """Every identifier, attribute, keyword and string constant in the tree."""
    tokens: set[str] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Name):
            tokens.add(node.id)
        elif isinstance(node, ast.Attribute):
            tokens.add(node.attr)
        elif isinstance(node, ast.keyword) and node.arg:
            tokens.add(node.arg)
        elif isinstance(node, ast.Constant) and isinstance(node.value, str):
            tokens.add(node.value)
    return tokens


def _string_constants(tree: ast.Module) -> list[str]:
    return [
        node.value
        for node in ast.walk(tree)
        if isinstance(node, ast.Constant) and isinstance(node.value, str)
    ]


# ──────────────────────────────────────────────────────────────
# 1. Governance-clean contract
# ──────────────────────────────────────────────────────────────


@pytest.mark.parametrize("source", GOVERNED_SOURCES, ids=lambda p: p.name)
def test_governed_source_never_imports_sqlite3(source: Path):
    tree = _parse(source)
    assert "sqlite3" not in _imported_roots(tree), f"{source.name} imports sqlite3"
    lowered = [text.lower() for text in _string_constants(tree)]
    assert not any("sqlite3" in text for text in lowered), (
        f"{source.name} references sqlite3 dynamically"
    )


@pytest.mark.parametrize("source", GOVERNED_SOURCES, ids=lambda p: p.name)
def test_governed_source_has_no_model_db_or_stage_level_reference(source: Path):
    tree = _parse(source)
    joined = "\n".join(_string_constants(tree)).lower()
    assert "model.db" not in joined, f"{source.name} references the undisclosed proprietary model's SQLite database"
    tokens = _referenced_tokens(tree)
    assert "stage_level" not in tokens, f"{source.name} reads the developmental stage level"
    assert not any("stage_level" in token for token in tokens)


def test_headless_sim_disables_sqlite_fallback_publisher():
    """The MCP bridge's direct-SQLite fallback must stay disabled in _init_bridge."""
    tree = _parse(HEADLESS_SIM)
    init_bridge = next(
        node
        for node in ast.walk(tree)
        if isinstance(node, ast.FunctionDef) and node.name == "_init_bridge"
    )
    disables_fallback = False
    refuses_ungoverned = False
    for node in ast.walk(init_bridge):
        if isinstance(node, ast.Assign):
            for target in node.targets:
                if (
                    isinstance(target, ast.Attribute)
                    and target.attr == "_fallback_publisher"
                    and isinstance(node.value, ast.Constant)
                    and node.value.value is None
                ):
                    disables_fallback = True
        if (
            isinstance(node, ast.Raise)
            and isinstance(node.exc, ast.Call)
            and getattr(node.exc.func, "id", None) == "RuntimeError"
        ):
            refuses_ungoverned = True
    assert disables_fallback, "SQLite fallback publisher is not disabled"
    assert refuses_ungoverned, "runner no longer refuses to run ungoverned"


# ──────────────────────────────────────────────────────────────
# 2. Live stdio JSON-RPC MCP session
# ──────────────────────────────────────────────────────────────


def _free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.bind(("127.0.0.1", 0))
        return int(sock.getsockname()[1])


class MCPStdioClient:
    """Minimal JSON-RPC-over-stdio client for manta_ctl_mcp.py."""

    def __init__(self, ledger: Path):
        env = dict(os.environ)
        env["MANTA_SIM_LEDGER"] = str(ledger)
        # Point the governed health probe at a closed loopback port so the test
        # never touches live the undisclosed proprietary model services and fails fast.
        env["MANTA_GO_URL"] = f"http://127.0.0.1:{_free_port()}"
        self.proc = subprocess.Popen(
            [sys.executable, str(MCP_SERVER)],
            cwd=str(MANTA_DIR),
            env=env,
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL,
        )
        self._buffer = b""
        self._next_id = 0

    def _send(self, message: dict) -> None:
        assert self.proc.stdin is not None
        self.proc.stdin.write((json.dumps(message) + "\n").encode("utf-8"))
        self.proc.stdin.flush()

    def notify(self, method: str) -> None:
        self._send({"jsonrpc": "2.0", "method": method})

    def _read_line(self, timeout: float) -> str | None:
        assert self.proc.stdout is not None
        deadline = time.monotonic() + timeout
        while b"\n" not in self._buffer:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                return None
            ready, _, _ = select.select([self.proc.stdout], [], [], remaining)
            if not ready:
                return None
            chunk = os.read(self.proc.stdout.fileno(), 65536)
            if not chunk:
                raise RuntimeError("MCP server closed stdout unexpectedly")
            self._buffer += chunk
        line, _, self._buffer = self._buffer.partition(b"\n")
        return line.decode("utf-8")

    def request(self, method: str, params: dict | None = None, timeout: float = 10.0) -> dict:
        self._next_id += 1
        request_id = self._next_id
        message: dict = {"jsonrpc": "2.0", "id": request_id, "method": method}
        if params is not None:
            message["params"] = params
        self._send(message)
        deadline = time.monotonic() + timeout
        while True:
            remaining = max(0.0, deadline - time.monotonic())
            line = self._read_line(remaining)
            if line is None:
                raise TimeoutError(f"no response to {method!r} within {timeout}s")
            payload = json.loads(line)
            if payload.get("id") == request_id:
                return payload

    def model_references(self) -> list[str]:
        """Filesystem/mapping references to the undisclosed proprietary model's DB held by the process."""
        pid = self.proc.pid
        hits: list[str] = []
        fd_dir = Path(f"/proc/{pid}/fd")
        for fd in fd_dir.iterdir():
            try:
                target = os.readlink(fd)
            except OSError:
                continue
            if "model.db" in target:
                hits.append(f"fd {fd.name} -> {target}")
        try:
            maps = Path(f"/proc/{pid}/maps").read_text(encoding="utf-8")
        except OSError:
            maps = ""
        hits.extend(line for line in maps.splitlines() if "model.db" in line)
        return hits

    def close(self) -> None:
        proc = self.proc
        try:
            if proc.stdin and not proc.stdin.closed:
                proc.stdin.close()  # EOF makes the stdio loop exit cleanly
        finally:
            try:
                proc.wait(timeout=10)
            except subprocess.TimeoutExpired:
                proc.kill()
                proc.wait(timeout=10)
            if proc.stdout:
                proc.stdout.close()


@contextlib.contextmanager
def _mcp_client(tmp_path: Path):
    client = MCPStdioClient(tmp_path / "evidence_ledger.jsonl")
    try:
        yield client
    finally:
        client.close()


def test_mcp_initialize_handshake(tmp_path: Path):
    with _mcp_client(tmp_path) as client:
        response = client.request("initialize", {})
        assert "error" not in response
        result = response["result"]
        assert result["protocolVersion"] == "2024-11-05"
        assert result["serverInfo"] == {"name": "manta-game-instance", "version": "1.0.0"}
        assert isinstance(result["capabilities"]["tools"], dict)


def test_mcp_initialized_notification_emits_no_response(tmp_path: Path):
    with _mcp_client(tmp_path) as client:
        client.request("initialize", {})
        client.notify("notifications/initialized")
        assert client._read_line(0.5) is None


def test_mcp_tools_list_exposes_control_plane(tmp_path: Path):
    with _mcp_client(tmp_path) as client:
        response = client.request("tools/list")
        tools = {tool["name"]: tool for tool in response["result"]["tools"]}
        assert {"manta_start", "manta_status", "manta_stop"} <= set(tools)
        for tool in tools.values():
            assert tool["inputSchema"]["type"] == "object"


def test_mcp_tools_call_status_isolated_ledger_and_no_model_db_handle(tmp_path: Path):
    ledger = tmp_path / "evidence_ledger.jsonl"
    old = {
        "timestamp": "2000-01-01T00:00:00",
        "tick": 3,
        "facts": 1,
        "action": "old",
    }
    fresh = {
        "timestamp": datetime.now().isoformat(timespec="seconds"),
        "tick": 7,
        "facts": 2,
        "action": "fresh",
    }
    ledger.write_text(
        json.dumps(old) + "\n" + "not-json\n" + json.dumps(fresh) + "\n",
        encoding="utf-8",
    )
    with _mcp_client(tmp_path) as client:
        response = client.request(
            "tools/call", {"name": "manta_status", "arguments": {}}
        )
        assert "error" not in response
        content = response["result"]["content"]
        assert content[0]["type"] == "text"
        payload = json.loads(content[0]["text"])
        assert payload["ledger_path"] == str(ledger)
        assert payload["ledger_total"] == 2  # invalid line ignored
        assert payload["ledger_last_hour"] == 1  # only the fresh entry
        assert payload["last_cycle"]["tick"] == 7
        assert isinstance(payload["running"], bool)
        assert isinstance(payload["the model"], dict)
        assert client.proc.poll() is None, "MCP server died mid-session"
        references = client.model_references()
        assert references == [], f"MCP server touched {MODEL_DB}: {references}"

    database_files = [
        path for path in tmp_path.rglob("*") if path.suffix in {".db", ".sqlite", ".sqlite3"}
    ]
    assert database_files == []
    assert [path.name for path in tmp_path.iterdir()] == ["evidence_ledger.jsonl"]


def test_mcp_unknown_method_returns_jsonrpc_error(tmp_path: Path):
    with _mcp_client(tmp_path) as client:
        response = client.request("resources/list")
        assert response["error"]["code"] == -32601


# ──────────────────────────────────────────────────────────────
# 3. Headless simulation JSONL ledger (isolated, bridge-free)
# ──────────────────────────────────────────────────────────────


def _load_headless_sim():
    spec = importlib.util.spec_from_file_location("manta_headless_sim_under_test", HEADLESS_SIM)
    module = importlib.util.module_from_spec(spec)
    assert spec.loader is not None
    spec.loader.exec_module(module)
    return module


def _bridge_free_sim(module, ledger: Path):
    """A HeadlessMantaSimulator shell without constructing the MCP bridge."""
    sim = object.__new__(module.HeadlessMantaSimulator)
    sim.ledger_path = str(ledger)
    sim.tick_count = 0
    sim.batch_size = 3
    sim.witnessed_evidence_total = 0
    return sim


def test_headless_sim_default_ledger_is_local_jsonl():
    module = _load_headless_sim()
    default = Path(module.DEFAULT_LEDGER)
    assert default.name == "evidence_ledger.jsonl"
    assert default.suffix == ".jsonl"
    assert default.parent == Path.home() / ".local" / "share" / "manta"
    assert "the model" not in str(default).lower()


def test_headless_sim_ledger_writer_emits_valid_jsonl(tmp_path: Path):
    module = _load_headless_sim()
    ledger = tmp_path / "evidence_ledger.jsonl"
    sim = _bridge_free_sim(module, ledger)
    sim.tick_count = 1
    sim._record_witnessed_evidence(
        3, {"npc_id": "2", "action": "explore at (1.0,2.0) [t=1]", "reward": 0.5}
    )
    lines = ledger.read_text(encoding="utf-8").splitlines()
    assert len(lines) == 1
    entry = json.loads(lines[0])
    assert entry["source"] == "witnessed"
    assert entry["domain"] == "manta_simulation"
    assert entry["capability"] == "sensory_grounding"
    assert entry["tick"] == 1
    assert entry["facts"] == 3
    assert entry["agent"] == "2"
    assert entry["weight"] == 1.0
    datetime.fromisoformat(entry["timestamp"])
    assert sim.witnessed_evidence_total == 1
    assert [path.name for path in tmp_path.iterdir()] == ["evidence_ledger.jsonl"]


def test_headless_sim_ledger_status_counts_rows_and_weight(tmp_path: Path):
    module = _load_headless_sim()
    ledger = tmp_path / "evidence_ledger.jsonl"
    sim = _bridge_free_sim(module, ledger)
    for _ in range(3):
        sim._record_witnessed_evidence(1, {"npc_id": "1", "action": "forage", "reward": 0.2})
    with open(ledger, "a", encoding="utf-8") as handle:
        handle.write("truncated non-json line\n")
    status = sim._get_ledger_status()
    assert status["ledger_rows"] == 3
    assert status["ledger_weighted"] == 3.0
    assert status["ledger_path"] == str(ledger)


def test_headless_sim_single_tick_ecs_step_without_sqlite(tmp_path: Path):
    module = _load_headless_sim()
    ledger = tmp_path / "evidence_ledger.jsonl"
    sim = _bridge_free_sim(module, ledger)
    sim.world = module.World(cell_size=20)
    sim._spawn_initial_entities()
    before = {
        entity_id: (entity.get("transform").x, entity.get("transform").y)
        for entity_id, entity in sim.world.entities.items()
    }
    sim.tick_count = 1
    sim._step_ecs(0.5)
    actions = sim._generate_npc_actions()
    assert len(actions) == 3
    for action in actions:
        assert {"npc_id", "action", "success", "reward"} <= set(action)
    after = {
        entity_id: (entity.get("transform").x, entity.get("transform").y)
        for entity_id, entity in sim.world.entities.items()
    }
    assert before.keys() == after.keys()
    assert any(before[key] != after[key] for key in before)
    assert not [path for path in tmp_path.rglob("*") if path.suffix in {".db", ".sqlite", ".sqlite3"}]


# ──────────────────────────────────────────────────────────────
# 4. Native shared libraries & Go gateway
# ──────────────────────────────────────────────────────────────


@pytest.mark.parametrize("library", SHARED_LIBS, ids=[path.name for path in SHARED_LIBS])
def test_shared_library_has_no_missing_dependencies(library: Path):
    assert library.is_file(), f"built shared library missing: {library}"
    result = subprocess.run(
        ["ldd", str(library)], capture_output=True, text=True, timeout=60, check=False
    )
    combined = result.stdout + result.stderr
    missing = [line.strip() for line in combined.splitlines() if "not found" in line]
    assert missing == [], f"{library.name} has unresolved dependencies: {missing}"
    assert result.returncode == 0, combined


def test_gateway_binary_is_executable_elf():
    assert GATEWAY_BIN.is_file()
    assert os.access(GATEWAY_BIN, os.X_OK)
    with open(GATEWAY_BIN, "rb") as handle:
        assert handle.read(4) == b"\x7fELF"


def test_gateway_defaults_to_loopback_8794_not_wildcard():
    source = GATEWAY_SRC.read_text(encoding="utf-8")
    code = "\n".join(line.split("//", 1)[0] for line in source.splitlines())
    assert "MANTA_GATEWAY_ADDR" in code
    assert '"127.0.0.1:8794"' in code
    assert '":8090"' not in code, "8090 must not be a bind default"
    assert "0.0.0.0" not in code, "gateway must not bind a wildcard address"
    assert "ListenAndServe(addr" in code


def _wait_http_json(url: str, timeout: float = 15.0) -> tuple[int, dict]:
    deadline = time.monotonic() + timeout
    last_error: Exception | None = None
    while time.monotonic() < deadline:
        try:
            with urllib.request.urlopen(url, timeout=1.0) as response:
                return response.status, json.loads(response.read().decode("utf-8"))
        except (urllib.error.URLError, ConnectionError, OSError, ValueError) as error:
            last_error = error
            time.sleep(0.05)
    raise AssertionError(f"gateway never answered {url}: {last_error!r}")


def test_gateway_health_on_ephemeral_loopback_port():
    assert GATEWAY_BIN.is_file() and os.access(GATEWAY_BIN, os.X_OK)
    port = _free_port()
    env = dict(os.environ)
    env["MANTA_GATEWAY_ADDR"] = f"127.0.0.1:{port}"
    process = subprocess.Popen(
        [str(GATEWAY_BIN)],
        env=env,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )
    try:
        status, payload = _wait_http_json(f"http://127.0.0.1:{port}/api/health")
        assert status == 200
        assert payload["status"] == "ok"
        assert payload["service"] == "manta-gateway"
        assert payload["version"] == "0.1.0"
        assert isinstance(payload["uptime"], float)

        alias_status, alias_payload = _wait_http_json(f"http://127.0.0.1:{port}/health")
        assert alias_status == 200
        assert alias_payload["service"] == "manta-gateway"

        sim_status, sim_state = _wait_http_json(f"http://127.0.0.1:{port}/sim/status")
        assert sim_status == 200
        assert {"running", "paused", "ticks", "entities", "fps"} <= set(sim_state)
        assert process.poll() is None, "gateway exited while serving"
    finally:
        process.terminate()
        try:
            process.wait(timeout=10)
        except subprocess.TimeoutExpired:
            process.kill()
            process.wait(timeout=10)
