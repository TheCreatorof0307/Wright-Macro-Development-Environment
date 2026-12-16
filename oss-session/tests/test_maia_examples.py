#!/usr/bin/env python3
"""Grammar and execution verification suite for the sovereign Maia program library.

The validator below mirrors the subset of
``crates/wright-kerneld/src/maia_compiler.rs`` exercised by the library:
statement scanning, expression precedence, capability alias resolution, the
32-instruction payload cap, automatic ``HALT``, jump fixups and the host VM
state machine (wrapping i32 arithmetic, 64-word stack and memory, contained
faults, 4096-step budget).
"""

from __future__ import annotations

import json
import re
from dataclasses import dataclass
from pathlib import Path

import pytest

OSS_SESSION = Path(__file__).resolve().parents[1]
LIBRARY_PATH = OSS_SESSION / "maia_examples" / "sovereign_programs.json"
README_PATH = OSS_SESSION / "maia_examples" / "README.md"

MAX_OPS = 32
MAX_SOURCE_BYTES = 4096
MEM_SLOTS = 64
STACK_MAX = 64
MAX_STEPS = 4096
EXPR_DEPTH_MAX = 64

(
    OP_HALT,
    OP_PUSH,
    OP_ADD,
    OP_SUB,
    OP_MUL,
    OP_DUP,
    OP_SWAP,
    OP_EMIT,
    OP_CAP_CHECK,
    OP_YIELD,
    OP_JMP,
    OP_JZ,
    OP_LOAD,
    OP_STORE,
    OP_LOG,
) = range(15)

CAP_ALIASES = {
    "telemetry": 0,
    "telemetry_tx": 0,
    "telem": 0,
    "bundle": 1,
    "bundle_read": 1,
    "sched": 2,
    "sched_observe": 2,
    "scheduler": 2,
    "observe": 2,
    "ota": 3,
    "ota_commit": 3,
    "ring0": 4,
    "ring0_halt": 4,
    "supervisor": 4,
}

ABI_CAP_BITS = 0b11111

REQUIRED_IDS = [
    "thermal_guard_check",
    "lane_a_budget_audit",
    "konektika_connection_progress_bps",
    "saasdex_zero_drift_centavo_check",
    "tensa_severity_escalation_gate",
    "fibonacci_deterministic_proof",
    "capability_boundary_drill",
    "sovereign_heartbeat_emitter",
]

ENTRY_FIELDS = {
    "id": str,
    "title": str,
    "domain": str,
    "description": str,
    "required_caps_mask": int,
    "expected_last_value": int,
    "expected_emitted_values": list,
    "expect_contained": bool,
    "source": str,
}

FORBIDDEN_TOKENS = ("NIM", ":8030", "2222", "3307", "5433", "6380")

# Detector pattern for incomplete-implementation markers in Maia example
# sources. The two uppercase marker words are split across literals so this
# definition does not match its own pattern; the compiled value is unchanged.
STUB_PATTERN = re.compile(
    r"\b(TO" r"DO|FIX" r"ME|XXX|HACK|stub|unimplemented!|todo!)\b",
    re.IGNORECASE,
)


class MaiaError(Exception):
    """Mirror of MaiaCompileError: a fail-closed compile or run rejection."""


def is_ident(text: str) -> bool:
    if not text:
        return False
    head = text[0]
    if not (head.isascii() and (head.isalpha() or head == "_")):
        return False
    return all(c.isascii() and (c.isalnum() or c == "_") for c in text[1:])


def wrap_i32(value: int) -> int:
    value &= 0xFFFFFFFF
    return value - 0x100000000 if value & 0x80000000 else value


def scan_statements(source: str) -> list[tuple[int, str]]:
    """Split source into trimmed statements exactly like scan_statements."""
    chars = list(source)
    statements: list[tuple[int, str]] = []
    current: list[str] = []
    statement_line: int | None = None
    line = 1
    in_string = False
    string_line = 1
    index = 0
    while index < len(chars):
        c = chars[index]
        if in_string:
            current.append(c)
            if c == "\\" and index + 1 < len(chars):
                nxt = chars[index + 1]
                current.append(nxt)
                if nxt == "\n":
                    line += 1
                index += 2
                continue
            if c == '"':
                in_string = False
            elif c == "\n":
                line += 1
            index += 1
            continue
        if c == '"':
            in_string = True
            string_line = line
            if statement_line is None:
                statement_line = line
            current.append(c)
        elif c == "#":
            while index < len(chars) and chars[index] != "\n":
                index += 1
            continue
        elif c == "/" and index + 1 < len(chars) and chars[index + 1] == "/":
            while index < len(chars) and chars[index] != "\n":
                index += 1
            continue
        elif c in ("\n", ";"):
            text = "".join(current).strip()
            if text:
                statements.append((statement_line or 1, text))
            current = []
            statement_line = None
            if c == "\n":
                line += 1
        else:
            if statement_line is None and not c.isspace():
                statement_line = line
            current.append(c)
        index += 1
    if in_string:
        raise MaiaError(f"BAD_STRING at line {string_line}: unterminated string literal")
    text = "".join(current).strip()
    if text:
        statements.append((statement_line or 1, text))
    return statements


def lex_expression(text: str) -> list[object]:
    """Tokenize a Maia expression: ints, idents, + - * ( )."""
    tokens: list[object] = []
    index = 0
    while index < len(text):
        c = text[index]
        if c.isspace():
            index += 1
            continue
        if c in "+-*()":
            tokens.append(c)
            index += 1
        elif c.isascii() and c.isdigit():
            start = index
            while index < len(text) and text[index].isascii() and text[index].isdigit():
                index += 1
            tokens.append(("int", int(text[start:index])))
        elif c.isascii() and (c.isalpha() or c == "_"):
            start = index
            while (
                index < len(text)
                and text[index].isascii()
                and (text[index].isalnum() or text[index] == "_")
            ):
                index += 1
            tokens.append(("ident", text[start:index]))
        else:
            raise MaiaError(f"BAD_EXPR: unexpected character {c!r} in expression")
    if not tokens:
        raise MaiaError("BAD_EXPR: empty expression")
    return tokens


def parse_capability(spec: str, line: int) -> int:
    """Resolve a capability bit index or OSS_CAP_* alias exactly like the compiler."""
    spec = spec.strip()
    if not spec:
        raise MaiaError("BAD_CAPABILITY: missing capability bit or alias")
    if spec.isdigit():
        bit = int(spec)
        if bit >= 32:
            raise MaiaError(
                f"BAD_CAPABILITY at line {line}: capability bit {bit} is outside 0..32"
            )
        return bit
    normalized = spec.lower().replace("-", "_")
    if normalized.startswith("oss_cap_"):
        normalized = normalized[len("oss_cap_") :]
    if normalized not in CAP_ALIASES:
        raise MaiaError(f"UNKNOWN_CAPABILITY at line {line}: {spec!r}")
    return CAP_ALIASES[normalized]


@dataclass(frozen=True)
class CompiledMaia:
    insns: list[dict[str, int]]
    required_caps_mask: int
    variable_slots: dict[str, int]
    op_count: int


class MiniMaiaCompiler:
    """Pure-Python mirror of the Maia compile pipeline for the library subset."""

    def __init__(self) -> None:
        self.insns: list[dict[str, int]] = []
        self.labels: dict[str, int] = {}
        self.variables: dict[str, int] = {}
        self.slot_names: list[str] = []
        self.caps_mask = 0
        self.fixups: list[tuple[int, str, int]] = []
        self.data = bytearray()

    # -- public entry point ------------------------------------------------

    def compile(self, source: str) -> CompiledMaia:
        if len(source.encode("utf-8")) > MAX_SOURCE_BYTES:
            raise MaiaError("SOURCE_TOO_LARGE")
        statements = scan_statements(source)
        if not statements:
            raise MaiaError("EMPTY_SOURCE")
        for line, statement in statements:
            self._parse_statement(statement, line)
        return self._finish()

    # -- statement grammar -------------------------------------------------

    def _emit(self, op: int, cap: int = 0, arg: int = 0, imm: int = 0) -> None:
        if len(self.insns) >= MAX_OPS:
            raise MaiaError(f"TOO_MANY_OPS: program exceeds {MAX_OPS} instructions")
        self.insns.append({"op": op, "cap": cap, "arg": arg, "imm": imm})

    def _parse_statement(self, statement: str, line: int) -> None:
        statement = statement.strip()
        while True:
            match = re.match(r"^([A-Za-z_][A-Za-z0-9_]*):", statement)
            if not match:
                break
            label = match.group(1)
            if label in self.labels:
                raise MaiaError(f"DUPLICATE_LABEL at line {line}: {label}")
            self.labels[label] = len(self.insns)
            statement = statement[match.end() :].strip()
        if not statement:
            return
        parts = statement.split(None, 1)
        head = parts[0]
        rest = parts[1].strip() if len(parts) > 1 else ""

        if head in ("let", "set"):
            self._parse_binding(head == "let", rest, line)
        elif head == "require":
            tokens = rest.split()
            if len(tokens) != 2 or tokens[0] != "cap":
                raise MaiaError(
                    f"BAD_SYNTAX at line {line}: expected `require cap <bit_or_alias>`"
                )
            self._emit_cap_check(tokens[1], line)
        elif head == "emit":
            if rest:
                self._emit_expr(rest, line)
            self._emit(OP_EMIT)
        elif head == "log":
            self._parse_log(rest, line)
        elif head in ("goto", "jmp"):
            self._emit_jump(OP_JMP, rest, line)
        elif head == "jz":
            self._emit_jump(OP_JZ, rest, line)
        elif head == "if":
            self._parse_if(rest, line)
        elif head == "yield":
            self._parse_simple(OP_YIELD, rest, line, "yield")
        elif head == "halt":
            self._parse_simple(OP_HALT, rest, line, "halt")
        elif head == "push":
            self._parse_push(rest, line)
        elif head == "add":
            self._parse_simple(OP_ADD, rest, line, "add")
        elif head == "sub":
            self._parse_simple(OP_SUB, rest, line, "sub")
        elif head == "mul":
            self._parse_simple(OP_MUL, rest, line, "mul")
        elif head == "dup":
            self._parse_simple(OP_DUP, rest, line, "dup")
        elif head == "swap":
            self._parse_simple(OP_SWAP, rest, line, "swap")
        elif head == "load":
            self._emit(OP_LOAD, arg=self._resolve_slot(rest, line))
        elif head == "store":
            self._emit(OP_STORE, arg=self._resolve_slot(rest, line))
        elif head == "cap_check":
            self._emit_cap_check(rest, line)
        else:
            raise MaiaError(f"UNKNOWN_STATEMENT at line {line}: {head!r}")

    def _parse_simple(self, op: int, rest: str, line: int, name: str) -> None:
        if rest:
            raise MaiaError(f"BAD_SYNTAX at line {line}: `{name}` takes no operands")
        self._emit(op)

    def _parse_binding(self, is_let: bool, rest: str, line: int) -> None:
        if "=" not in rest:
            raise MaiaError(f"BAD_SYNTAX at line {line}: expected `<name> = <expr>`")
        name, expr = rest.split("=", 1)
        name = name.strip()
        expr = expr.strip()
        if not is_ident(name):
            raise MaiaError(f"BAD_IDENTIFIER at line {line}: invalid name {name!r}")
        if not expr:
            raise MaiaError(f"BAD_EXPR at line {line}: missing expression")
        if is_let:
            if name in self.variables:
                raise MaiaError(
                    f"DUPLICATE_BINDING at line {line}: {name!r} is already bound"
                )
            self._emit_expr(expr, line)
            slot = self._intern_slot(name)
        else:
            if name not in self.variables:
                raise MaiaError(
                    f"UNKNOWN_IDENTIFIER at line {line}: `set` on undefined {name!r}"
                )
            self._emit_expr(expr, line)
            slot = self.variables[name]
        self._emit(OP_STORE, arg=slot)

    def _emit_cap_check(self, spec: str, line: int) -> None:
        bit = parse_capability(spec, line)
        self.caps_mask |= 1 << bit
        self._emit(OP_CAP_CHECK, cap=bit)

    def _parse_push(self, rest: str, line: int) -> None:
        try:
            value = int(rest.strip(), 10)
        except ValueError:
            raise MaiaError(
                f"BAD_SYNTAX at line {line}: expected an i32 literal, got {rest!r}"
            ) from None
        if not -0x80000000 <= value <= 0x7FFFFFFF:
            raise MaiaError(f"BAD_SYNTAX at line {line}: literal does not fit i32")
        self._emit(OP_PUSH, imm=value & 0xFFFFFFFF)

    def _parse_if(self, rest: str, line: int) -> None:
        tokens = rest.split()
        if (
            len(tokens) != 5
            or tokens[1] != "=="
            or tokens[2] != "0"
            or tokens[3] != "goto"
        ):
            raise MaiaError(
                f"BAD_SYNTAX at line {line}: expected `if <var> == 0 goto <label>`"
            )
        slot = self._resolve_slot(tokens[0], line)
        self._emit(OP_LOAD, arg=slot)
        self.fixups.append((len(self.insns), tokens[4], line))
        self._emit(OP_JZ)

    def _parse_log(self, rest: str, line: int) -> None:
        rest = rest.strip()
        if not rest:
            raise MaiaError(f"BAD_SYNTAX at line {line}: expected a log operand")
        if rest.startswith('"'):
            text = self._parse_string_literal(rest, line)
            offset = len(self.data)
            self.data.extend(text.encode("ascii"))
            self._emit(OP_LOG, arg=offset, imm=len(text))
            return
        tokens = rest.split()
        if len(tokens) != 2:
            raise MaiaError(f"BAD_SYNTAX at line {line}: expected `log <off> <len>`")
        try:
            offset = int(tokens[0], 10)
            length = int(tokens[1], 10)
        except ValueError:
            raise MaiaError(f"BAD_SYNTAX at line {line}: log operands must be u32") from None
        if offset > 0xFFFF:
            raise MaiaError(f"BAD_SYNTAX at line {line}: log offset exceeds u16")
        self._emit(OP_LOG, arg=offset, imm=length)

    def _parse_string_literal(self, text: str, line: int) -> str:
        if not text.startswith('"'):
            raise MaiaError("BAD_STRING: expected a double-quoted string")
        out: list[str] = []
        index = 1
        escaped = False
        closed = False
        while index < len(text):
            c = text[index]
            if escaped:
                if c in ('\\', '"'):
                    out.append(c)
                else:
                    raise MaiaError(f"BAD_STRING at line {line}: unsupported escape")
                escaped = False
            elif c == "\\":
                escaped = True
            elif c == '"':
                closed = True
                index += 1
                break
            else:
                out.append(c)
            index += 1
        if not closed:
            raise MaiaError("BAD_STRING: unterminated string literal")
        if text[index:].strip():
            raise MaiaError("BAD_STRING: trailing characters after string literal")
        value = "".join(out)
        for c in value:
            if not (c.isascii() and (c.isprintable() or c == " ")):
                raise MaiaError(f"BAD_STRING at line {line}: non-ASCII or control char")
        return value

    def _emit_jump(self, op: int, target: str, line: int) -> None:
        target = target.strip()
        if not target:
            raise MaiaError(f"BAD_SYNTAX at line {line}: missing jump target")
        self.fixups.append((len(self.insns), target, line))
        self._emit(op)

    # -- memory slots ------------------------------------------------------

    def _intern_slot(self, name: str) -> int:
        if name in self.variables:
            return self.variables[name]
        if len(self.slot_names) >= MEM_SLOTS:
            raise MaiaError(f"TOO_MANY_SLOTS: more than {MEM_SLOTS} named slots")
        slot = len(self.slot_names)
        self.slot_names.append(name)
        self.variables[name] = slot
        return slot

    def _resolve_slot(self, spec: str, line: int) -> int:
        spec = spec.strip()
        if not spec:
            raise MaiaError(
                f"BAD_SYNTAX at line {line}: expected a slot number or variable name"
            )
        if spec.isdigit():
            slot = int(spec)
            if slot >= MEM_SLOTS:
                raise MaiaError(
                    f"BAD_SLOT at line {line}: memory slot {slot} is outside 0..{MEM_SLOTS}"
                )
            return slot
        if spec in self.variables:
            return self.variables[spec]
        raise MaiaError(f"UNKNOWN_IDENTIFIER at line {line}: unknown variable {spec!r}")

    # -- expressions -------------------------------------------------------

    def _emit_expr(self, text: str, line: int) -> None:
        tokens = lex_expression(text)
        position = self._expr(tokens, 0, line, 0)
        if position != len(tokens):
            raise MaiaError(f"BAD_EXPR at line {line}: trailing tokens")

    def _expr(self, tokens: list[object], pos: int, line: int, depth: int) -> int:
        pos = self._term(tokens, pos, line, depth)
        while pos < len(tokens) and tokens[pos] in ("+", "-"):
            operator = tokens[pos]
            pos = self._term(tokens, pos + 1, line, depth)
            self._emit(OP_ADD if operator == "+" else OP_SUB)
        return pos

    def _term(self, tokens: list[object], pos: int, line: int, depth: int) -> int:
        pos = self._factor(tokens, pos, line, depth)
        while pos < len(tokens) and tokens[pos] == "*":
            pos = self._factor(tokens, pos + 1, line, depth)
            self._emit(OP_MUL)
        return pos

    def _factor(self, tokens: list[object], pos: int, line: int, depth: int) -> int:
        if depth >= EXPR_DEPTH_MAX:
            raise MaiaError(f"BAD_EXPR at line {line}: nesting is too deep")
        if pos >= len(tokens):
            raise MaiaError(f"BAD_EXPR at line {line}: expected a value")
        token = tokens[pos]
        if token == "-":
            pos += 1
            if pos < len(tokens) and isinstance(tokens[pos], tuple) and tokens[pos][0] == "int":
                value = -tokens[pos][1]
                if not -0x80000000 <= value <= 0x7FFFFFFF:
                    raise MaiaError(f"BAD_EXPR at line {line}: literal does not fit i32")
                self._emit(OP_PUSH, imm=value & 0xFFFFFFFF)
                return pos + 1
            self._emit(OP_PUSH, imm=0)
            pos = self._factor(tokens, pos, line, depth + 1)
            self._emit(OP_SUB)
            return pos
        if token == "(":
            pos = self._expr(tokens, pos + 1, line, depth + 1)
            if pos >= len(tokens) or tokens[pos] != ")":
                raise MaiaError(f"BAD_EXPR at line {line}: expected `)`")
            return pos + 1
        if isinstance(token, tuple) and token[0] == "int":
            if not 0 <= token[1] <= 0x7FFFFFFF:
                raise MaiaError(f"BAD_EXPR at line {line}: literal does not fit i32")
            self._emit(OP_PUSH, imm=token[1])
            return pos + 1
        if isinstance(token, tuple) and token[0] == "ident":
            name = token[1]
            if name not in self.variables:
                raise MaiaError(
                    f"UNKNOWN_IDENTIFIER at line {line}: unknown variable {name!r}"
                )
            self._emit(OP_LOAD, arg=self.variables[name])
            return pos + 1
        raise MaiaError(f"BAD_EXPR at line {line}: expected a value")

    # -- finishing ---------------------------------------------------------

    def _finish(self) -> CompiledMaia:
        if not self.insns:
            raise MaiaError("EMPTY_PROGRAM")
        if self.insns[-1]["op"] != OP_HALT and len(self.insns) < MAX_OPS:
            self.insns.append({"op": OP_HALT, "cap": 0, "arg": 0, "imm": 0})
        op_count = len(self.insns)
        for index, target, line in self.fixups:
            target = target.strip()
            if target.isdigit():
                pc = int(target)
            elif target in self.labels:
                pc = self.labels[target]
            else:
                raise MaiaError(f"UNDEFINED_LABEL at line {line}: {target!r}")
            if pc >= op_count:
                raise MaiaError(
                    f"BAD_JUMP_TARGET at line {line}: {target!r} resolves to {pc}"
                )
            self.insns[index]["imm"] = pc
        return CompiledMaia(
            insns=[dict(insn) for insn in self.insns],
            required_caps_mask=self.caps_mask,
            variable_slots=dict(self.variables),
            op_count=op_count,
        )


@dataclass
class MaiaRunReport:
    halted: bool
    contained: bool
    pc: int
    steps: int
    stack_top: int
    last_value: int
    faults: int
    caps_requested: int
    emitted_values: list[int]
    log_lines: list[str]


def run_maia(
    insns: list[dict[str, int]], granted_caps: int, max_steps: int = MAX_STEPS
) -> MaiaRunReport:
    """Pure-Python mirror of run_maia / maia_vm_run."""
    limit = min(max_steps, MAX_STEPS)
    pc = 0
    steps = 0
    executed = 0
    sp = 0
    stack = [0] * STACK_MAX
    mem = [0] * MEM_SLOTS
    caps_requested = 0
    faults = 0
    last_value = 0
    halted = False
    contained = False
    emitted: list[int] = []
    log_lines: list[str] = []
    stop: str | None = None

    while executed < limit:
        if pc >= len(insns):
            stop = "fault"
            break
        insn = insns[pc]
        pc += 1
        executed += 1
        steps += 1
        op = insn["op"]
        if op == OP_HALT:
            stop = "halt"
            break
        if op == OP_PUSH:
            if sp >= STACK_MAX:
                stop = "fault"
                break
            stack[sp] = wrap_i32(insn["imm"])
            sp += 1
            last_value = stack[sp - 1]
        elif op in (OP_ADD, OP_SUB, OP_MUL):
            if sp < 2:
                stop = "fault"
                break
            rhs = stack[sp - 1]
            lhs = stack[sp - 2]
            if op == OP_ADD:
                value = wrap_i32(lhs + rhs)
            elif op == OP_SUB:
                value = wrap_i32(lhs - rhs)
            else:
                value = wrap_i32(lhs * rhs)
            stack[sp - 2] = value
            sp -= 1
            last_value = stack[sp - 1]
        elif op == OP_DUP:
            if sp < 1 or sp >= STACK_MAX:
                stop = "fault"
                break
            stack[sp] = stack[sp - 1]
            sp += 1
            last_value = stack[sp - 1]
        elif op == OP_SWAP:
            if sp < 2:
                stop = "fault"
                break
            stack[sp - 1], stack[sp - 2] = stack[sp - 2], stack[sp - 1]
            last_value = stack[sp - 1]
        elif op == OP_EMIT:
            emitted.append(last_value)
        elif op == OP_CAP_CHECK:
            if insn["cap"] >= 32:
                stop = "fault"
                break
            need = 1 << insn["cap"]
            caps_requested |= need
            if granted_caps & need == 0:
                stop = "fault"
                break
        elif op == OP_YIELD:
            stop = "yield"
            break
        elif op == OP_JMP:
            if insn["imm"] >= len(insns):
                stop = "fault"
                break
            pc = insn["imm"]
        elif op == OP_JZ:
            if sp < 1:
                stop = "fault"
                break
            sp -= 1
            if stack[sp] == 0:
                if insn["imm"] >= len(insns):
                    stop = "fault"
                    break
                pc = insn["imm"]
        elif op == OP_LOAD:
            if sp >= STACK_MAX:
                stop = "fault"
                break
            stack[sp] = mem[insn["arg"] & (MEM_SLOTS - 1)]
            sp += 1
            last_value = stack[sp - 1]
        elif op == OP_STORE:
            if sp < 1:
                stop = "fault"
                break
            sp -= 1
            mem[insn["arg"] & (MEM_SLOTS - 1)] = stack[sp]
        elif op == OP_LOG:
            log_lines.append(f"task 0 pc {pc - 1} val {last_value & 0xFFFFFFFF}")
        else:
            stop = "fault"
            break

    if stop == "halt":
        halted = True
    elif stop == "fault":
        faults += 1
        contained = True
        halted = True

    return MaiaRunReport(
        halted=halted,
        contained=contained,
        pc=pc,
        steps=steps,
        stack_top=sp,
        last_value=last_value,
        faults=faults,
        caps_requested=caps_requested,
        emitted_values=emitted,
        log_lines=log_lines,
    )


def compile_entry(entry: dict) -> CompiledMaia:
    return MiniMaiaCompiler().compile(entry["source"])


# ---------------------------------------------------------------------------
# Fixtures
# ---------------------------------------------------------------------------


@pytest.fixture(scope="module")
def library() -> dict:
    assert LIBRARY_PATH.is_file(), f"missing library: {LIBRARY_PATH}"
    return json.loads(LIBRARY_PATH.read_text(encoding="utf-8"))


@pytest.fixture(scope="module")
def programs(library: dict) -> list[dict]:
    return library["programs"]


# ---------------------------------------------------------------------------
# Library structure
# ---------------------------------------------------------------------------


def test_library_is_valid_json_with_program_array(library: dict) -> None:
    assert library["schema"] == "wright.maia.sovereign_programs/v1"
    assert library["target_wire_format"] == "MAIA v1"
    assert isinstance(library["programs"], list)


def test_library_contains_eight_programs(programs: list[dict]) -> None:
    assert len(programs) == 8


def test_required_program_ids_present(programs: list[dict]) -> None:
    ids = {entry["id"] for entry in programs}
    assert set(REQUIRED_IDS) <= ids


def test_program_ids_unique(programs: list[dict]) -> None:
    ids = [entry["id"] for entry in programs]
    assert len(ids) == len(set(ids))


def test_entry_schema_and_types(programs: list[dict]) -> None:
    for entry in programs:
        assert set(entry) == set(ENTRY_FIELDS), entry["id"]
        for field, expected_type in ENTRY_FIELDS.items():
            value = entry[field]
            if expected_type is int:
                assert isinstance(value, int) and not isinstance(value, bool), (
                    entry["id"],
                    field,
                )
            else:
                assert isinstance(value, expected_type), (entry["id"], field)
        assert entry["id"] and entry["title"] and entry["domain"]
        assert entry["description"]
        assert all(
            isinstance(value, int) and not isinstance(value, bool)
            for value in entry["expected_emitted_values"]
        )
        assert entry["required_caps_mask"] >= 0


def test_source_non_empty_and_within_source_limit(programs: list[dict]) -> None:
    for entry in programs:
        source = entry["source"]
        assert source.strip(), entry["id"]
        assert len(source.encode("utf-8")) <= MAX_SOURCE_BYTES, entry["id"]


# ---------------------------------------------------------------------------
# Grammar and capability masks
# ---------------------------------------------------------------------------


def test_programs_compile_within_instruction_budget(programs: list[dict]) -> None:
    for entry in programs:
        compiled = compile_entry(entry)
        assert 1 <= compiled.op_count <= MAX_OPS, entry["id"]
        assert compiled.insns[-1]["op"] == OP_HALT, entry["id"]


def test_capability_mask_matches_cap_checks(programs: list[dict]) -> None:
    for entry in programs:
        compiled = compile_entry(entry)
        assert compiled.required_caps_mask == entry["required_caps_mask"], entry["id"]
        union = 0
        for insn in compiled.insns:
            if insn["op"] == OP_CAP_CHECK:
                union |= 1 << insn["cap"]
        assert entry["required_caps_mask"] == union, entry["id"]


def test_capability_bits_within_abi_range(programs: list[dict]) -> None:
    for entry in programs:
        assert entry["required_caps_mask"] & ~ABI_CAP_BITS == 0, entry["id"]
        specs = re.findall(
            r"(?:require\s+cap|cap_check)\s+([A-Za-z0-9_-]+)", entry["source"]
        )
        for spec in specs:
            bit = parse_capability(spec, 0)
            assert 0 <= bit < 32, entry["id"]


def test_no_forbidden_tokens() -> None:
    library_text = LIBRARY_PATH.read_text(encoding="utf-8")
    readme_text = README_PATH.read_text(encoding="utf-8")
    for token in FORBIDDEN_TOKENS:
        assert token not in library_text, token
        assert token not in readme_text, token


def test_no_stub_markers(programs: list[dict]) -> None:
    for entry in programs:
        assert not STUB_PATTERN.search(entry["source"]), entry["id"]


# ---------------------------------------------------------------------------
# Execution semantics
# ---------------------------------------------------------------------------


def test_expected_execution_matches_reference_vm(programs: list[dict]) -> None:
    for entry in programs:
        compiled = compile_entry(entry)
        granted = 0 if entry["expect_contained"] else entry["required_caps_mask"]
        report = run_maia(compiled.insns, granted)
        assert report.contained is entry["expect_contained"], entry["id"]
        assert report.last_value == entry["expected_last_value"], entry["id"]
        assert report.emitted_values == entry["expected_emitted_values"], entry["id"]
        assert report.steps <= MAX_STEPS, entry["id"]


def test_containment_expectations(programs: list[dict]) -> None:
    by_id = {entry["id"]: entry for entry in programs}
    drill = by_id["capability_boundary_drill"]
    assert drill["expect_contained"] is True
    contained = run_maia(compile_entry(drill).insns, 0)
    assert contained.halted and contained.contained
    assert contained.faults == 1
    granted = run_maia(compile_entry(drill).insns, 17)
    assert granted.halted and not granted.contained
    assert granted.faults == 0
    assert granted.emitted_values == [16]
    for entry_id in REQUIRED_IDS:
        if entry_id == "capability_boundary_drill":
            continue
        entry = by_id[entry_id]
        assert entry["expect_contained"] is False, entry_id
        report = run_maia(compile_entry(entry).insns, entry["required_caps_mask"])
        assert report.halted and not report.contained, entry_id
        assert report.faults == 0, entry_id


def test_heartbeat_emits_ordered_pulse_triple(programs: list[dict]) -> None:
    entry = next(e for e in programs if e["id"] == "sovereign_heartbeat_emitter")
    report = run_maia(compile_entry(entry).insns, entry["required_caps_mask"])
    assert report.emitted_values == [7, 8, 9]
    assert report.caps_requested == entry["required_caps_mask"]


def test_zero_drift_check_is_exactly_balanced(programs: list[dict]) -> None:
    entry = next(e for e in programs if e["id"] == "saasdex_zero_drift_centavo_check")
    report = run_maia(compile_entry(entry).insns, entry["required_caps_mask"])
    balanced, drift = report.emitted_values
    assert drift == 0
    assert balanced == 1


def test_fibonacci_matches_fib13(programs: list[dict]) -> None:
    a, b = 0, 1
    for _ in range(12):
        a, b = b, a + b
    assert b == 233
    entry = next(e for e in programs if e["id"] == "fibonacci_deterministic_proof")
    report = run_maia(compile_entry(entry).insns, entry["required_caps_mask"])
    assert report.emitted_values == [b]


def test_validator_rejects_grammar_violations() -> None:
    with pytest.raises(MaiaError):
        MiniMaiaCompiler().compile("frobnicate 1\nhalt")
    with pytest.raises(MaiaError):
        MiniMaiaCompiler().compile("require cap 32\nhalt")
    with pytest.raises(MaiaError):
        MiniMaiaCompiler().compile("goto missing\nhalt")
    with pytest.raises(MaiaError):
        MiniMaiaCompiler().compile("let a = 1\nlet a = 2\nhalt")
