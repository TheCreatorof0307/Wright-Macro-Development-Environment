//! Maia programming language compiler, disassembler and host verification VM.
//!
//! This module is the Rust-side authoring and verification counterpart of the
//! freestanding `kernel/maia_vm.c` Maia payload engine. It turns human-readable
//! Maia source into the exact deterministic wire image the kernel loads, walks
//! that image back into a stable disassembly, and executes it on the host with
//! instruction-for-instruction parity against the C interpreter so a payload
//! can be proven before it is ever handed to ring 2.
//!
//! # Wire format (little-endian, matching `maia_vm.h`)
//!
//! ```text
//! u32 magic ("MAIA") | u16 version (= 1) | u16 op_count |
//! op_count * { u8 op, u8 cap, u16 arg, u32 imm, u32 imm2 } |
//! optional data section
//! ```
//!
//! The magic field is accepted under both readings that `maia_vm.c` documents:
//! the frozen constant [`MAIA_MAGIC`] written little-endian, and the ASCII bytes
//! `M A I A` read little-endian. This compiler always writes [`MAIA_MAGIC`]
//! little-endian, exactly like the reference producer in `maia_vm_selftest()`.
//!
//! # Data section
//!
//! Every `log "<ascii>"` statement appends its bytes, in source order, to the
//! trailing data section that `maia_vm.c` tolerates and does not interpret. The
//! emitted `MAIA_OP_LOG` instruction records `arg = offset` into that section,
//! `imm = length` and `imm2 = 0`. The kernel formats its audit message from the
//! task id, program counter and last stack value, so these fields are pure
//! metadata: they let a host disassembler and verifier recover the original
//! logged text without changing a single kernel-observable bit.
//!
//! # Capability mapping (`oss_abi.h`)
//!
//! `require cap <bit_or_alias>` emits `MAIA_OP_CAP_CHECK` with the capability
//! bit index in `cap`. Aliases resolve to the exact `OSS_CAP_*` bit positions:
//!
//! | alias                                   | bit | `OSS_CAP_*`          |
//! |-----------------------------------------|-----|----------------------|
//! | `telemetry`, `telemetry_tx`             | 0   | `OSS_CAP_TELEMETRY_TX` |
//! | `bundle`, `bundle_read`                 | 1   | `OSS_CAP_BUNDLE_READ`  |
//! | `sched`, `sched_observe`, `observe`      | 2   | `OSS_CAP_SCHED_OBSERVE` |
//! | `ota`, `ota_commit`                     | 3   | `OSS_CAP_OTA_COMMIT`   |
//! | `ring0`, `ring0_halt`, `supervisor`      | 4   | `OSS_CAP_RING0_HALT`   |
//!
//! # Language summary
//!
//! Statements are separated by newlines or `;`; `#` and `//` start comments.
//! Labels are `ident:` and resolve to instruction indices. `let`/`set` bind
//! names to the 64 words of Maia data memory, `require cap` guards a
//! capability, `emit`, `log`, `goto`, `jz`, `if ... == 0 goto`, `yield` and
//! `halt` cover output and control flow, and every native mnemonic (`push`,
//! `add`, `sub`, `mul`, `dup`, `swap`, `load`, `store`, `cap_check`, `jmp`,
//! `jz`, `log <off> <len>`, `emit`, `yield`, `halt`) is also accepted directly.
//!
//! Compilation is fail-closed: empty or oversized source, more than
//! [`MAIA_MAX_OPS`] instructions, more than [`MAIA_MEM_SLOTS`] named slots,
//! undefined or duplicated labels, out-of-range jump targets, unknown
//! identifiers and capability bits of 32 or more are all rejected before a
//! single byte is emitted.

use crate::vcs::blake3_hex;
use std::collections::BTreeMap;
use std::fmt;

/// Wire magic of the frozen Maia payload image (`MAIA_MAGIC` in `maia_vm.h`).
pub const MAIA_MAGIC: u32 = 0x4D41_4941;
/// Wire format version understood by `maia_vm.c` (`MAIA_VERSION`).
pub const MAIA_VERSION: u16 = 1;
/// Maximum instructions in one payload (`MAIA_MAX_OPS`).
pub const MAIA_MAX_OPS: usize = 32;
/// Maximum operand stack depth in int32 words (`MAIA_STACK_MAX`).
pub const MAIA_STACK_MAX: usize = 64;
/// Maximum executed steps per run (`MAIA_MAX_STEPS`).
pub const MAIA_MAX_STEPS: u32 = 4096;
/// Maia data-memory words addressable through `arg & 63` (`maia_vm_t.mem`).
pub const MAIA_MEM_SLOTS: usize = 64;
/// Bytes of the wire header: magic, version, op count.
pub const MAIA_HEADER_BYTES: usize = 8;
/// Bytes per encoded instruction.
pub const MAIA_INSN_BYTES: usize = 12;

/// ASCII reading of the magic field, `M A I A` as a little-endian `u32`.
const MAIA_MAGIC_ASCII: u32 = 0x4149_414D;
/// Hard limit on Maia source bytes.
const MAIA_SOURCE_MAX: usize = 4096;
/// Width of the kernel capability mask.
const MAIA_CAP_BITS: u32 = 32;
/// Address mask for Maia data memory (`MAIA_MEM_MASK` in `maia_vm.c`).
const MAIA_MEM_MASK: u16 = 63;
/// Maximum expression nesting accepted by the parser.
const MAIA_EXPR_DEPTH_MAX: usize = 64;

const OP_HALT: u8 = 0;
const OP_PUSH: u8 = 1;
const OP_ADD: u8 = 2;
const OP_SUB: u8 = 3;
const OP_MUL: u8 = 4;
const OP_DUP: u8 = 5;
const OP_SWAP: u8 = 6;
const OP_EMIT: u8 = 7;
const OP_CAP_CHECK: u8 = 8;
const OP_YIELD: u8 = 9;
const OP_JMP: u8 = 10;
const OP_JZ: u8 = 11;
const OP_LOAD: u8 = 12;
const OP_STORE: u8 = 13;
const OP_LOG: u8 = 14;

/// A structured, fail-closed compile, disassembly or verification error.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MaiaCompileError {
    /// Stable machine-readable error code.
    pub code: String,
    /// 1-based source line, or 0 for bytecode-level errors.
    pub line: usize,
    /// Human-readable detail.
    pub message: String,
}

impl MaiaCompileError {
    fn new(code: &str, line: usize, message: impl Into<String>) -> Self {
        Self {
            code: code.to_string(),
            line,
            message: message.into(),
        }
    }
}

impl fmt::Display for MaiaCompileError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if self.line == 0 {
            write!(f, "{}: {}", self.code, self.message)
        } else {
            write!(f, "{} at line {}: {}", self.code, self.line, self.message)
        }
    }
}

impl std::error::Error for MaiaCompileError {}

/// A fully compiled Maia payload plus its host-side metadata.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MaiaCompiledProgram {
    /// Header, instruction section and data section, ready for `maia_vm_load`.
    pub bytecode: Vec<u8>,
    /// BLAKE3 hex digest of [`Self::bytecode`].
    pub bytecode_blake3: String,
    /// Instruction count written into the header.
    pub op_count: u16,
    /// Size in bytes of the trailing data section.
    pub data_bytes: usize,
    /// Union of every capability bit requested by `CAP_CHECK` instructions.
    pub required_caps_mask: u32,
    /// Named bindings in slot order: `(name, mem slot)`.
    pub variable_slots: Vec<(String, u16)>,
    /// One human-readable line per instruction.
    pub disassembly: Vec<String>,
}

/// Result of executing a Maia payload on the host verification VM.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MaiaHostRunReport {
    /// True when the run ended in `HALT` or in a contained fault.
    pub halted: bool,
    /// True when a fault was contained (the kernel itself is never harmed).
    pub contained: bool,
    /// Program counter after the run (points past the last fetched instruction).
    pub pc: u32,
    /// Total instructions executed.
    pub steps: u32,
    /// Operand stack depth after the run.
    pub stack_top: u32,
    /// Last value published to the stack by a value-producing instruction.
    pub last_value: i32,
    /// Number of contained faults (0 or 1 for a fresh run).
    pub faults: u32,
    /// Union of capability bits the payload actually asked for.
    pub caps_requested: u32,
    /// Values printed by `EMIT`, in order.
    pub emitted_values: Vec<i32>,
    /// Audit messages produced by `LOG`, formatted exactly like `maia_vm.c`
    /// (`task <id> pc <pc> val <value>`, with task id 0 because the host run
    /// entry point has no task identity).
    pub log_lines: Vec<String>,
}

/// One decoded instruction in the frozen wire shape.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct RawInsn {
    op: u8,
    cap: u8,
    arg: u16,
    imm: u32,
    imm2: u32,
}

impl RawInsn {
    const fn new(op: u8) -> Self {
        Self {
            op,
            cap: 0,
            arg: 0,
            imm: 0,
            imm2: 0,
        }
    }
}

/// A forward jump whose target is resolved once the program length is known.
#[derive(Clone, Debug)]
struct JumpFixup {
    insn_index: usize,
    target: String,
    line: usize,
}

/// Incremental compiler state for one source string.
#[derive(Clone, Debug, Default)]
struct Compiler {
    insns: Vec<RawInsn>,
    labels: BTreeMap<String, u32>,
    variables: BTreeMap<String, u16>,
    slot_names: Vec<String>,
    data: Vec<u8>,
    caps_mask: u32,
    fixups: Vec<JumpFixup>,
}

/// Compiles Maia source into the frozen `"MAIA"` v1 wire image.
pub fn compile_maia_source(source: &str) -> Result<MaiaCompiledProgram, MaiaCompileError> {
    if source.len() > MAIA_SOURCE_MAX {
        return Err(MaiaCompileError::new(
            "SOURCE_TOO_LARGE",
            0,
            format!(
                "source is {} bytes, the limit is {MAIA_SOURCE_MAX}",
                source.len()
            ),
        ));
    }
    let statements = scan_statements(source)?;
    if statements.is_empty() {
        return Err(MaiaCompileError::new(
            "EMPTY_SOURCE",
            0,
            "source contains no statements",
        ));
    }
    let mut compiler = Compiler::default();
    for (line, statement) in statements {
        compiler.parse_statement(&statement, line)?;
    }
    compiler.finish()
}

/// Decodes and disassembles a Maia wire image.
pub fn disassemble_maia_bytecode(bytecode: &[u8]) -> Result<Vec<String>, MaiaCompileError> {
    let (insns, data) = decode_bytecode(bytecode)?;
    let mut lines = Vec::with_capacity(insns.len());
    for (pc, insn) in insns.iter().enumerate() {
        if insn.op > OP_LOG {
            return Err(bytecode_err(format!(
                "instruction {pc} has unknown opcode {}",
                insn.op
            )));
        }
        lines.push(format_insn(pc, insn, Some(data)));
    }
    Ok(lines)
}

/// Executes a Maia wire image with the exact semantics of `maia_vm_run`.
///
/// The run is bounded by `max_steps` (clamped to [`MAIA_MAX_STEPS`]) and by the
/// [`MAIA_STACK_MAX`] operand stack. A denied capability check, an invalid
/// opcode, a stack fault, a bad jump target or an out-of-range program counter
/// is contained exactly like the kernel does: one fault, `contained` and
/// `halted` set. `YIELD` stops the run with the remaining budget untouched.
pub fn simulate_maia_bytecode(
    bytecode: &[u8],
    granted_caps: u32,
    max_steps: u32,
) -> Result<MaiaHostRunReport, MaiaCompileError> {
    let (insns, _data) = decode_bytecode(bytecode)?;
    Ok(run_maia(&insns, granted_caps, max_steps))
}

// ---- Source scanning ------------------------------------------------------

/// Splits source into trimmed statements, tracking line numbers, honouring
/// quoted strings, and dropping `#` / `//` comments.
fn scan_statements(source: &str) -> Result<Vec<(usize, String)>, MaiaCompileError> {
    let chars: Vec<char> = source.chars().collect();
    let mut out: Vec<(usize, String)> = Vec::new();
    let mut current = String::new();
    let mut statement_line: Option<usize> = None;
    let mut line = 1usize;
    let mut string_line = 1usize;
    let mut in_string = false;
    let mut index = 0usize;

    while index < chars.len() {
        let c = chars[index];
        if in_string {
            current.push(c);
            if c == '\\' {
                if let Some(next) = chars.get(index + 1) {
                    current.push(*next);
                    if *next == '\n' {
                        line += 1;
                    }
                    index += 2;
                    continue;
                }
            } else if c == '"' {
                in_string = false;
            } else if c == '\n' {
                line += 1;
            }
            index += 1;
            continue;
        }
        match c {
            '"' => {
                in_string = true;
                string_line = line;
                if statement_line.is_none() {
                    statement_line = Some(line);
                }
                current.push(c);
            }
            '#' => {
                while index < chars.len() && chars[index] != '\n' {
                    index += 1;
                }
                continue;
            }
            '/' if chars.get(index + 1) == Some(&'/') => {
                while index < chars.len() && chars[index] != '\n' {
                    index += 1;
                }
                continue;
            }
            '\n' | ';' => {
                flush_statement(&mut current, &mut statement_line, &mut out);
                if c == '\n' {
                    line += 1;
                }
            }
            _ => {
                if statement_line.is_none() && !c.is_whitespace() {
                    statement_line = Some(line);
                }
                current.push(c);
            }
        }
        index += 1;
    }

    if in_string {
        return Err(MaiaCompileError::new(
            "BAD_STRING",
            string_line,
            "unterminated string literal",
        ));
    }
    flush_statement(&mut current, &mut statement_line, &mut out);
    Ok(out)
}

fn flush_statement(
    current: &mut String,
    statement_line: &mut Option<usize>,
    out: &mut Vec<(usize, String)>,
) {
    let trimmed = current.trim();
    if !trimmed.is_empty() {
        out.push((statement_line.unwrap_or(1), trimmed.to_string()));
    }
    current.clear();
    *statement_line = None;
}

/// Recognises a leading `ident:` label and returns it with the remainder.
fn split_label(statement: &str) -> Option<(&str, &str)> {
    let bytes = statement.as_bytes();
    let mut end = 0usize;
    while end < bytes.len() {
        let b = bytes[end];
        let ok = if end == 0 {
            b.is_ascii_alphabetic() || b == b'_'
        } else {
            b.is_ascii_alphanumeric() || b == b'_'
        };
        if !ok {
            break;
        }
        end += 1;
    }
    if end == 0 {
        return None;
    }
    if bytes.get(end) == Some(&b':') {
        Some((&statement[..end], statement[end + 1..].trim()))
    } else {
        None
    }
}

fn is_ident(text: &str) -> bool {
    let mut chars = text.chars();
    match chars.next() {
        Some(c) if c.is_ascii_alphabetic() || c == '_' => {}
        _ => return false,
    }
    chars.all(|c| c.is_ascii_alphanumeric() || c == '_')
}

// ---- Statements -----------------------------------------------------------

impl Compiler {
    fn parse_statement(&mut self, statement: &str, line: usize) -> Result<(), MaiaCompileError> {
        let mut statement = statement.trim();
        while let Some((label, rest)) = split_label(statement) {
            let pc = self.insns.len() as u32;
            if self.labels.insert(label.to_string(), pc).is_some() {
                return Err(MaiaCompileError::new(
                    "DUPLICATE_LABEL",
                    line,
                    format!("label {label:?} is defined more than once"),
                ));
            }
            statement = rest;
        }
        if statement.is_empty() {
            return Ok(());
        }

        let mut parts = statement.splitn(2, char::is_whitespace);
        let head = parts.next().unwrap_or("");
        let rest = parts.next().unwrap_or("").trim();

        match head {
            "let" => self.parse_binding(true, rest, line),
            "set" => self.parse_binding(false, rest, line),
            "require" => self.parse_require(rest, line),
            "emit" => {
                if !rest.is_empty() {
                    self.emit_expr(rest, line)?;
                }
                self.emit(RawInsn::new(OP_EMIT), line)
            }
            "log" => self.parse_log(rest, line),
            "goto" | "jmp" => self.emit_jump(OP_JMP, rest, line),
            "jz" => self.emit_jump(OP_JZ, rest, line),
            "if" => self.parse_if(rest, line),
            "yield" => self.parse_simple(OP_YIELD, rest, line, "yield"),
            "halt" => self.parse_simple(OP_HALT, rest, line, "halt"),
            "push" => self.parse_push(rest, line),
            "add" => self.parse_simple(OP_ADD, rest, line, "add"),
            "sub" => self.parse_simple(OP_SUB, rest, line, "sub"),
            "mul" => self.parse_simple(OP_MUL, rest, line, "mul"),
            "dup" => self.parse_simple(OP_DUP, rest, line, "dup"),
            "swap" => self.parse_simple(OP_SWAP, rest, line, "swap"),
            "load" => {
                let slot = self.resolve_slot(rest, line)?;
                self.emit(
                    RawInsn {
                        arg: slot,
                        ..RawInsn::new(OP_LOAD)
                    },
                    line,
                )
            }
            "store" => {
                let slot = self.resolve_slot(rest, line)?;
                self.emit(
                    RawInsn {
                        arg: slot,
                        ..RawInsn::new(OP_STORE)
                    },
                    line,
                )
            }
            "cap_check" => self.emit_cap_check(rest, line),
            _ => Err(MaiaCompileError::new(
                "UNKNOWN_STATEMENT",
                line,
                format!("unknown statement {head:?}"),
            )),
        }
    }

    fn parse_simple(
        &mut self,
        op: u8,
        rest: &str,
        line: usize,
        name: &str,
    ) -> Result<(), MaiaCompileError> {
        if !rest.is_empty() {
            return Err(MaiaCompileError::new(
                "BAD_SYNTAX",
                line,
                format!("`{name}` takes no operands"),
            ));
        }
        self.emit(RawInsn::new(op), line)
    }

    fn parse_binding(
        &mut self,
        is_let: bool,
        rest: &str,
        line: usize,
    ) -> Result<(), MaiaCompileError> {
        let Some((name, expr)) = rest.split_once('=') else {
            return Err(MaiaCompileError::new(
                "BAD_SYNTAX",
                line,
                "expected `<name> = <expr>`",
            ));
        };
        let name = name.trim();
        if !is_ident(name) {
            return Err(MaiaCompileError::new(
                "BAD_IDENTIFIER",
                line,
                format!("invalid binding name {name:?}"),
            ));
        }
        let expr = expr.trim();
        if expr.is_empty() {
            return Err(MaiaCompileError::new(
                "BAD_EXPR",
                line,
                "missing expression",
            ));
        }
        let slot = if is_let {
            if self.lookup_slot(name).is_some() {
                return Err(MaiaCompileError::new(
                    "DUPLICATE_BINDING",
                    line,
                    format!("variable {name:?} is already bound; use `set`"),
                ));
            }
            self.emit_expr(expr, line)?;
            self.intern_slot(name, line)?
        } else {
            let slot = self.lookup_slot(name).ok_or_else(|| {
                MaiaCompileError::new(
                    "UNKNOWN_IDENTIFIER",
                    line,
                    format!("`set` on undefined variable {name:?}"),
                )
            })?;
            self.emit_expr(expr, line)?;
            slot
        };
        self.emit(
            RawInsn {
                arg: slot,
                ..RawInsn::new(OP_STORE)
            },
            line,
        )
    }

    fn parse_require(&mut self, rest: &str, line: usize) -> Result<(), MaiaCompileError> {
        let tokens: Vec<&str> = rest.split_whitespace().collect();
        if tokens.len() != 2 || tokens[0] != "cap" {
            return Err(MaiaCompileError::new(
                "BAD_SYNTAX",
                line,
                "expected `require cap <bit_or_alias>`",
            ));
        }
        self.emit_cap_check(tokens[1], line)
    }

    fn emit_cap_check(&mut self, spec: &str, line: usize) -> Result<(), MaiaCompileError> {
        let bit = parse_capability(spec, line)?;
        self.caps_mask |= 1u32.wrapping_shl(u32::from(bit));
        self.emit(
            RawInsn {
                cap: bit,
                ..RawInsn::new(OP_CAP_CHECK)
            },
            line,
        )
    }

    fn parse_push(&mut self, rest: &str, line: usize) -> Result<(), MaiaCompileError> {
        let value: i32 = rest.trim().parse().map_err(|_| {
            MaiaCompileError::new(
                "BAD_SYNTAX",
                line,
                format!("expected an i32 literal, got {rest:?}"),
            )
        })?;
        self.emit_push(value, line)
    }

    fn parse_if(&mut self, rest: &str, line: usize) -> Result<(), MaiaCompileError> {
        let tokens: Vec<&str> = rest.split_whitespace().collect();
        if tokens.len() != 5 || tokens[1] != "==" || tokens[2] != "0" || tokens[3] != "goto" {
            return Err(MaiaCompileError::new(
                "BAD_SYNTAX",
                line,
                "expected `if <var> == 0 goto <label>`",
            ));
        }
        let slot = self.resolve_slot(tokens[0], line)?;
        self.emit(
            RawInsn {
                arg: slot,
                ..RawInsn::new(OP_LOAD)
            },
            line,
        )?;
        self.emit_jump(OP_JZ, tokens[4], line)
    }

    fn parse_log(&mut self, rest: &str, line: usize) -> Result<(), MaiaCompileError> {
        let rest = rest.trim();
        if rest.is_empty() {
            return Err(MaiaCompileError::new(
                "BAD_SYNTAX",
                line,
                "expected `log \"<ascii>\"` or `log <off> <len>`",
            ));
        }
        if rest.starts_with('"') {
            let text = parse_string_literal(rest, line)?;
            let offset = self.data.len();
            if offset > usize::from(u16::MAX) {
                return Err(MaiaCompileError::new(
                    "DATA_TOO_LARGE",
                    line,
                    "log data section exceeds the u16 offset space",
                ));
            }
            self.data.extend_from_slice(text.as_bytes());
            let len = text.len() as u32;
            self.emit(
                RawInsn {
                    arg: offset as u16,
                    imm: len,
                    ..RawInsn::new(OP_LOG)
                },
                line,
            )
        } else {
            let tokens: Vec<&str> = rest.split_whitespace().collect();
            if tokens.len() != 2 {
                return Err(MaiaCompileError::new(
                    "BAD_SYNTAX",
                    line,
                    "expected `log <off> <len>`",
                ));
            }
            let offset: u32 = tokens[0].parse().map_err(|_| {
                MaiaCompileError::new("BAD_SYNTAX", line, "log offset must be a u32")
            })?;
            let len: u32 = tokens[1].parse().map_err(|_| {
                MaiaCompileError::new("BAD_SYNTAX", line, "log length must be a u32")
            })?;
            if offset > u32::from(u16::MAX) {
                return Err(MaiaCompileError::new(
                    "BAD_SYNTAX",
                    line,
                    "log offset exceeds the u16 instruction field",
                ));
            }
            self.emit(
                RawInsn {
                    arg: offset as u16,
                    imm: len,
                    ..RawInsn::new(OP_LOG)
                },
                line,
            )
        }
    }

    fn emit_jump(&mut self, op: u8, target: &str, line: usize) -> Result<(), MaiaCompileError> {
        let target = target.trim();
        if target.is_empty() {
            return Err(MaiaCompileError::new(
                "BAD_SYNTAX",
                line,
                "missing jump target",
            ));
        }
        let insn_index = self.insns.len();
        self.emit(RawInsn::new(op), line)?;
        self.fixups.push(JumpFixup {
            insn_index,
            target: target.to_string(),
            line,
        });
        Ok(())
    }

    fn emit(&mut self, insn: RawInsn, line: usize) -> Result<(), MaiaCompileError> {
        if self.insns.len() >= MAIA_MAX_OPS {
            return Err(MaiaCompileError::new(
                "TOO_MANY_OPS",
                line,
                format!("program exceeds {MAIA_MAX_OPS} instructions"),
            ));
        }
        self.insns.push(insn);
        Ok(())
    }

    fn emit_push(&mut self, value: i32, line: usize) -> Result<(), MaiaCompileError> {
        self.emit(
            RawInsn {
                imm: value as u32,
                ..RawInsn::new(OP_PUSH)
            },
            line,
        )
    }

    fn lookup_slot(&self, name: &str) -> Option<u16> {
        self.variables.get(name).copied()
    }

    fn intern_slot(&mut self, name: &str, line: usize) -> Result<u16, MaiaCompileError> {
        if let Some(slot) = self.lookup_slot(name) {
            return Ok(slot);
        }
        if self.slot_names.len() >= MAIA_MEM_SLOTS {
            return Err(MaiaCompileError::new(
                "TOO_MANY_SLOTS",
                line,
                format!("more than {MAIA_MEM_SLOTS} named data-memory slots"),
            ));
        }
        let slot = self.slot_names.len() as u16;
        self.slot_names.push(name.to_string());
        self.variables.insert(name.to_string(), slot);
        Ok(slot)
    }

    fn resolve_slot(&self, spec: &str, line: usize) -> Result<u16, MaiaCompileError> {
        let spec = spec.trim();
        if spec.is_empty() {
            return Err(MaiaCompileError::new(
                "BAD_SYNTAX",
                line,
                "expected a slot number or variable name",
            ));
        }
        if let Ok(slot) = spec.parse::<u32>() {
            if slot >= MAIA_MEM_SLOTS as u32 {
                return Err(MaiaCompileError::new(
                    "BAD_SLOT",
                    line,
                    format!("memory slot {slot} is outside 0..{MAIA_MEM_SLOTS}"),
                ));
            }
            return Ok(slot as u16);
        }
        self.lookup_slot(spec).ok_or_else(|| {
            MaiaCompileError::new(
                "UNKNOWN_IDENTIFIER",
                line,
                format!("unknown variable {spec:?}"),
            )
        })
    }

    fn emit_expr(&mut self, text: &str, line: usize) -> Result<(), MaiaCompileError> {
        let tokens = lex_expression(text, line)?;
        let mut cursor = ExprCursor {
            tokens: &tokens,
            pos: 0,
            depth: 0,
        };
        self.parse_expr(&mut cursor, line)?;
        if cursor.pos != tokens.len() {
            return Err(MaiaCompileError::new(
                "BAD_EXPR",
                line,
                "trailing tokens after expression",
            ));
        }
        Ok(())
    }

    fn parse_expr(
        &mut self,
        cursor: &mut ExprCursor<'_>,
        line: usize,
    ) -> Result<(), MaiaCompileError> {
        self.parse_term(cursor, line)?;
        loop {
            match cursor.peek().cloned() {
                Some(ExprTok::Plus) => {
                    cursor.advance();
                    self.parse_term(cursor, line)?;
                    self.emit(RawInsn::new(OP_ADD), line)?;
                }
                Some(ExprTok::Minus) => {
                    cursor.advance();
                    self.parse_term(cursor, line)?;
                    self.emit(RawInsn::new(OP_SUB), line)?;
                }
                _ => break,
            }
        }
        Ok(())
    }

    fn parse_term(
        &mut self,
        cursor: &mut ExprCursor<'_>,
        line: usize,
    ) -> Result<(), MaiaCompileError> {
        self.parse_factor(cursor, line)?;
        while matches!(cursor.peek(), Some(ExprTok::Star)) {
            cursor.advance();
            self.parse_factor(cursor, line)?;
            self.emit(RawInsn::new(OP_MUL), line)?;
        }
        Ok(())
    }

    fn parse_factor(
        &mut self,
        cursor: &mut ExprCursor<'_>,
        line: usize,
    ) -> Result<(), MaiaCompileError> {
        if cursor.depth >= MAIA_EXPR_DEPTH_MAX {
            return Err(MaiaCompileError::new(
                "BAD_EXPR",
                line,
                "expression nesting is too deep",
            ));
        }
        cursor.depth += 1;
        let result = self.parse_factor_inner(cursor, line);
        cursor.depth -= 1;
        result
    }

    fn parse_factor_inner(
        &mut self,
        cursor: &mut ExprCursor<'_>,
        line: usize,
    ) -> Result<(), MaiaCompileError> {
        match cursor.peek().cloned() {
            Some(ExprTok::Minus) => {
                cursor.advance();
                if let Some(ExprTok::Int(value)) = cursor.peek().cloned() {
                    cursor.advance();
                    let negated = i32::try_from(-value).map_err(|_| {
                        MaiaCompileError::new("BAD_EXPR", line, "integer literal does not fit i32")
                    })?;
                    self.emit_push(negated, line)
                } else {
                    self.emit_push(0, line)?;
                    self.parse_factor(cursor, line)?;
                    self.emit(RawInsn::new(OP_SUB), line)
                }
            }
            Some(ExprTok::LParen) => {
                cursor.advance();
                self.parse_expr(cursor, line)?;
                if !matches!(cursor.peek(), Some(ExprTok::RParen)) {
                    return Err(MaiaCompileError::new("BAD_EXPR", line, "expected `)`"));
                }
                cursor.advance();
                Ok(())
            }
            Some(ExprTok::Int(value)) => {
                cursor.advance();
                let value = i32::try_from(value).map_err(|_| {
                    MaiaCompileError::new("BAD_EXPR", line, "integer literal does not fit i32")
                })?;
                self.emit_push(value, line)
            }
            Some(ExprTok::Ident(name)) => {
                cursor.advance();
                let slot = self.lookup_slot(&name).ok_or_else(|| {
                    MaiaCompileError::new(
                        "UNKNOWN_IDENTIFIER",
                        line,
                        format!("unknown variable {name:?}"),
                    )
                })?;
                self.emit(
                    RawInsn {
                        arg: slot,
                        ..RawInsn::new(OP_LOAD)
                    },
                    line,
                )
            }
            _ => Err(MaiaCompileError::new("BAD_EXPR", line, "expected a value")),
        }
    }

    fn finish(mut self) -> Result<MaiaCompiledProgram, MaiaCompileError> {
        if self.insns.is_empty() {
            return Err(MaiaCompileError::new(
                "EMPTY_PROGRAM",
                0,
                "source produced no instructions",
            ));
        }
        let needs_halt = self.insns.last().map(|insn| insn.op) != Some(OP_HALT);
        if needs_halt && self.insns.len() < MAIA_MAX_OPS {
            self.insns.push(RawInsn::new(OP_HALT));
        }
        let op_count = self.insns.len() as u16;

        for fixup in std::mem::take(&mut self.fixups) {
            let target = fixup.target.trim();
            let pc = if let Ok(value) = target.parse::<u32>() {
                value
            } else if let Some(value) = self.labels.get(target).copied() {
                value
            } else {
                return Err(MaiaCompileError::new(
                    "UNDEFINED_LABEL",
                    fixup.line,
                    format!("jump target {target:?} is not a label or pc"),
                ));
            };
            if pc >= u32::from(op_count) {
                return Err(MaiaCompileError::new(
                    "BAD_JUMP_TARGET",
                    fixup.line,
                    format!("jump target {target:?} resolves to pc {pc}, outside 0..{op_count}"),
                ));
            }
            if let Some(insn) = self.insns.get_mut(fixup.insn_index) {
                insn.imm = pc;
            } else {
                return Err(MaiaCompileError::new(
                    "BAD_JUMP_TARGET",
                    fixup.line,
                    "internal jump fixup index is out of range",
                ));
            }
        }

        let bytecode = encode_bytecode(&self.insns, &self.data);
        let disassembly: Vec<String> = self
            .insns
            .iter()
            .enumerate()
            .map(|(pc, insn)| format_insn(pc, insn, Some(&self.data)))
            .collect();
        let variable_slots: Vec<(String, u16)> = self
            .slot_names
            .iter()
            .enumerate()
            .map(|(slot, name)| (name.clone(), slot as u16))
            .collect();

        Ok(MaiaCompiledProgram {
            bytecode_blake3: blake3_hex(&bytecode),
            bytecode,
            op_count,
            data_bytes: self.data.len(),
            required_caps_mask: self.caps_mask,
            variable_slots,
            disassembly,
        })
    }
}

// ---- Capabilities ---------------------------------------------------------

/// Resolves a capability bit index or an `OSS_CAP_*` alias.
fn parse_capability(spec: &str, line: usize) -> Result<u8, MaiaCompileError> {
    let spec = spec.trim();
    if spec.is_empty() {
        return Err(MaiaCompileError::new(
            "BAD_CAPABILITY",
            line,
            "missing capability bit or alias",
        ));
    }
    if let Ok(bit) = spec.parse::<u32>() {
        if bit >= MAIA_CAP_BITS {
            return Err(MaiaCompileError::new(
                "BAD_CAPABILITY",
                line,
                format!("capability bit {bit} is outside 0..{MAIA_CAP_BITS}"),
            ));
        }
        return Ok(bit as u8);
    }
    let normalized = spec.to_ascii_uppercase().replace('-', "_");
    let key = normalized.strip_prefix("OSS_CAP_").unwrap_or(&normalized);
    let bit = match key {
        "TELEMETRY" | "TELEMETRY_TX" | "TELEM" => 0u32,
        "BUNDLE" | "BUNDLE_READ" => 1,
        "SCHED" | "SCHED_OBSERVE" | "SCHEDULER" | "OBSERVE" => 2,
        "OTA" | "OTA_COMMIT" => 3,
        "RING0" | "RING0_HALT" | "SUPERVISOR" => 4,
        _ => {
            return Err(MaiaCompileError::new(
                "UNKNOWN_CAPABILITY",
                line,
                format!("unknown capability alias {spec:?}"),
            ));
        }
    };
    Ok(bit as u8)
}

// ---- Expressions ----------------------------------------------------------

#[derive(Clone, Debug, PartialEq, Eq)]
enum ExprTok {
    Int(i64),
    Ident(String),
    Plus,
    Minus,
    Star,
    LParen,
    RParen,
}

struct ExprCursor<'a> {
    tokens: &'a [ExprTok],
    pos: usize,
    depth: usize,
}

impl ExprCursor<'_> {
    fn peek(&self) -> Option<&ExprTok> {
        self.tokens.get(self.pos)
    }

    fn advance(&mut self) {
        self.pos += 1;
    }
}

fn lex_expression(text: &str, line: usize) -> Result<Vec<ExprTok>, MaiaCompileError> {
    let chars: Vec<char> = text.chars().collect();
    let mut tokens = Vec::new();
    let mut index = 0usize;
    while index < chars.len() {
        let c = chars[index];
        if c.is_whitespace() {
            index += 1;
            continue;
        }
        match c {
            '+' => {
                tokens.push(ExprTok::Plus);
                index += 1;
            }
            '-' => {
                tokens.push(ExprTok::Minus);
                index += 1;
            }
            '*' => {
                tokens.push(ExprTok::Star);
                index += 1;
            }
            '(' => {
                tokens.push(ExprTok::LParen);
                index += 1;
            }
            ')' => {
                tokens.push(ExprTok::RParen);
                index += 1;
            }
            '0'..='9' => {
                let mut value: i64 = 0;
                while index < chars.len() && chars[index].is_ascii_digit() {
                    let digit = i64::from(chars[index] as u8 - b'0');
                    value = value
                        .checked_mul(10)
                        .and_then(|v| v.checked_add(digit))
                        .ok_or_else(|| {
                            MaiaCompileError::new("BAD_EXPR", line, "integer literal overflows i64")
                        })?;
                    index += 1;
                }
                tokens.push(ExprTok::Int(value));
            }
            c if c.is_ascii_alphabetic() || c == '_' => {
                let start = index;
                while index < chars.len()
                    && (chars[index].is_ascii_alphanumeric() || chars[index] == '_')
                {
                    index += 1;
                }
                tokens.push(ExprTok::Ident(chars[start..index].iter().collect()));
            }
            other => {
                return Err(MaiaCompileError::new(
                    "BAD_EXPR",
                    line,
                    format!("unexpected character {other:?} in expression"),
                ));
            }
        }
    }
    if tokens.is_empty() {
        return Err(MaiaCompileError::new("BAD_EXPR", line, "empty expression"));
    }
    Ok(tokens)
}

/// Parses a double-quoted ASCII string literal with `\\` and `\"` escapes.
fn parse_string_literal(text: &str, line: usize) -> Result<String, MaiaCompileError> {
    let chars: Vec<char> = text.chars().collect();
    if chars.first() != Some(&'"') {
        return Err(MaiaCompileError::new(
            "BAD_STRING",
            line,
            "expected a double-quoted string",
        ));
    }
    let mut out = String::new();
    let mut index = 1usize;
    let mut escaped = false;
    let mut closed = false;
    while index < chars.len() {
        let c = chars[index];
        if escaped {
            match c {
                '\\' => out.push('\\'),
                '"' => out.push('"'),
                other => {
                    return Err(MaiaCompileError::new(
                        "BAD_STRING",
                        line,
                        format!("unsupported escape \\{other}"),
                    ));
                }
            }
            escaped = false;
        } else if c == '\\' {
            escaped = true;
        } else if c == '"' {
            closed = true;
            index += 1;
            break;
        } else {
            out.push(c);
        }
        index += 1;
    }
    if !closed {
        return Err(MaiaCompileError::new(
            "BAD_STRING",
            line,
            "unterminated string literal",
        ));
    }
    if chars[index..].iter().any(|c| !c.is_whitespace()) {
        return Err(MaiaCompileError::new(
            "BAD_STRING",
            line,
            "trailing characters after string literal",
        ));
    }
    for c in out.chars() {
        if !(c.is_ascii_graphic() || c == ' ') {
            return Err(MaiaCompileError::new(
                "BAD_STRING",
                line,
                format!("string contains a control or non-ASCII character {c:?}"),
            ));
        }
    }
    Ok(out)
}

// ---- Wire encoding and decoding -------------------------------------------

fn encode_bytecode(insns: &[RawInsn], data: &[u8]) -> Vec<u8> {
    let mut out =
        Vec::with_capacity(MAIA_HEADER_BYTES + insns.len() * MAIA_INSN_BYTES + data.len());
    out.extend_from_slice(&MAIA_MAGIC.to_le_bytes());
    out.extend_from_slice(&MAIA_VERSION.to_le_bytes());
    out.extend_from_slice(&(insns.len() as u16).to_le_bytes());
    for insn in insns {
        out.push(insn.op);
        out.push(insn.cap);
        out.extend_from_slice(&insn.arg.to_le_bytes());
        out.extend_from_slice(&insn.imm.to_le_bytes());
        out.extend_from_slice(&insn.imm2.to_le_bytes());
    }
    out.extend_from_slice(data);
    out
}

fn bytecode_err(message: impl Into<String>) -> MaiaCompileError {
    MaiaCompileError::new("BAD_BYTECODE", 0, message)
}

fn read_u16(buf: &[u8], offset: usize) -> Option<u16> {
    let end = offset.checked_add(2)?;
    let bytes = buf.get(offset..end)?;
    Some(u16::from_le_bytes([bytes[0], bytes[1]]))
}

fn read_u32(buf: &[u8], offset: usize) -> Option<u32> {
    let end = offset.checked_add(4)?;
    let bytes = buf.get(offset..end)?;
    Some(u32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]))
}

fn decode_bytecode(bytecode: &[u8]) -> Result<(Vec<RawInsn>, &[u8]), MaiaCompileError> {
    let magic = read_u32(bytecode, 0)
        .ok_or_else(|| bytecode_err("bytecode is shorter than the 8-byte header"))?;
    if magic != MAIA_MAGIC && magic != MAIA_MAGIC_ASCII {
        return Err(bytecode_err(format!(
            "bad magic 0x{magic:08x}, expected MAIA"
        )));
    }
    let version = read_u16(bytecode, 4)
        .ok_or_else(|| bytecode_err("bytecode is shorter than the 8-byte header"))?;
    if version != MAIA_VERSION {
        return Err(bytecode_err(format!(
            "unsupported version {version}, expected {MAIA_VERSION}"
        )));
    }
    let op_count = usize::from(
        read_u16(bytecode, 6)
            .ok_or_else(|| bytecode_err("bytecode is shorter than the 8-byte header"))?,
    );
    if op_count > MAIA_MAX_OPS {
        return Err(bytecode_err(format!(
            "op_count {op_count} exceeds {MAIA_MAX_OPS}"
        )));
    }
    let need = MAIA_HEADER_BYTES + op_count * MAIA_INSN_BYTES;
    if bytecode.len() < need {
        return Err(bytecode_err(format!(
            "truncated instruction section: {} < {need}",
            bytecode.len()
        )));
    }
    let mut insns = Vec::with_capacity(op_count);
    for pc in 0..op_count {
        let base = MAIA_HEADER_BYTES + pc * MAIA_INSN_BYTES;
        let chunk = bytecode
            .get(base..base + MAIA_INSN_BYTES)
            .ok_or_else(|| bytecode_err("truncated instruction section"))?;
        insns.push(RawInsn {
            op: chunk[0],
            cap: chunk[1],
            arg: u16::from_le_bytes([chunk[2], chunk[3]]),
            imm: u32::from_le_bytes([chunk[4], chunk[5], chunk[6], chunk[7]]),
            imm2: u32::from_le_bytes([chunk[8], chunk[9], chunk[10], chunk[11]]),
        });
    }
    let data = bytecode.get(need..).unwrap_or(&[]);
    Ok((insns, data))
}

/// Renders one instruction. `data`, when present, is the trailing data section
/// used to annotate `LOG` instructions with their original text.
fn format_insn(pc: usize, insn: &RawInsn, data: Option<&[u8]>) -> String {
    let body = match insn.op {
        OP_HALT => "HALT".to_string(),
        OP_PUSH => format!("PUSH {}", insn.imm as i32),
        OP_ADD => "ADD".to_string(),
        OP_SUB => "SUB".to_string(),
        OP_MUL => "MUL".to_string(),
        OP_DUP => "DUP".to_string(),
        OP_SWAP => "SWAP".to_string(),
        OP_EMIT => "EMIT".to_string(),
        OP_CAP_CHECK => format!("CAP_CHECK cap={}", insn.cap),
        OP_YIELD => "YIELD".to_string(),
        OP_JMP => format!("JMP {}", insn.imm),
        OP_JZ => format!("JZ {}", insn.imm),
        OP_LOAD => format!("LOAD slot={}", insn.arg),
        OP_STORE => format!("STORE slot={}", insn.arg),
        OP_LOG => {
            let mut text = format!("LOG off={} len={}", insn.arg, insn.imm);
            if let Some(data) = data {
                let start = usize::from(insn.arg);
                let end = start.saturating_add(insn.imm as usize);
                if let Some(bytes) = data.get(start..end) {
                    text.push_str(&format!(" \"{}\"", escape_ascii(bytes)));
                }
            }
            text
        }
        other => format!("UNKNOWN({other})"),
    };
    format!("{pc:04}: {body}")
}

fn escape_ascii(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len());
    for &b in bytes {
        match b {
            b'"' => out.push_str("\\\""),
            b'\\' => out.push_str("\\\\"),
            0x20..=0x7E => out.push(b as char),
            other => out.push_str(&format!("\\x{other:02x}")),
        }
    }
    out
}

// ---- Host verification VM -------------------------------------------------

enum Stop {
    Halt,
    Yield,
    Fault,
}

/// Executes decoded instructions with the exact state machine of `maia_vm_run`.
fn run_maia(insns: &[RawInsn], granted_caps: u32, max_steps: u32) -> MaiaHostRunReport {
    let count = insns.len() as u32;
    let limit = max_steps.min(MAIA_MAX_STEPS);
    let mut pc: u32 = 0;
    let mut steps: u32 = 0;
    let mut executed: u32 = 0;
    let mut sp: usize = 0;
    let mut stack = [0i32; MAIA_STACK_MAX];
    let mut mem = [0u32; MAIA_MEM_SLOTS];
    let mut caps_requested: u32 = 0;
    let mut faults: u32 = 0;
    let mut last_value: i32 = 0;
    let mut halted = false;
    let mut contained = false;
    let mut emitted_values: Vec<i32> = Vec::new();
    let mut log_lines: Vec<String> = Vec::new();
    let mut stop: Option<Stop> = None;

    while executed < limit {
        let Some(insn) = insns.get(pc as usize) else {
            stop = Some(Stop::Fault);
            break;
        };
        pc += 1;
        executed += 1;
        steps += 1;

        match insn.op {
            OP_HALT => {
                stop = Some(Stop::Halt);
                break;
            }
            OP_PUSH => {
                if sp >= MAIA_STACK_MAX {
                    stop = Some(Stop::Fault);
                    break;
                }
                stack[sp] = insn.imm as i32;
                sp += 1;
                last_value = insn.imm as i32;
            }
            OP_ADD | OP_SUB | OP_MUL => {
                if sp < 2 {
                    stop = Some(Stop::Fault);
                    break;
                }
                let rhs = stack[sp - 1];
                let lhs = stack[sp - 2];
                let value = match insn.op {
                    OP_ADD => lhs.wrapping_add(rhs),
                    OP_SUB => lhs.wrapping_sub(rhs),
                    _ => lhs.wrapping_mul(rhs),
                };
                stack[sp - 2] = value;
                sp -= 1;
                last_value = stack[sp - 1];
            }
            OP_DUP => {
                if sp < 1 || sp >= MAIA_STACK_MAX {
                    stop = Some(Stop::Fault);
                    break;
                }
                stack[sp] = stack[sp - 1];
                sp += 1;
                last_value = stack[sp - 1];
            }
            OP_SWAP => {
                if sp < 2 {
                    stop = Some(Stop::Fault);
                    break;
                }
                stack.swap(sp - 1, sp - 2);
                last_value = stack[sp - 1];
            }
            OP_EMIT => {
                emitted_values.push(last_value);
            }
            OP_CAP_CHECK => {
                if u32::from(insn.cap) >= MAIA_CAP_BITS {
                    stop = Some(Stop::Fault);
                    break;
                }
                let need = 1u32.wrapping_shl(u32::from(insn.cap));
                caps_requested |= need;
                if granted_caps & need == 0 {
                    stop = Some(Stop::Fault);
                    break;
                }
            }
            OP_YIELD => {
                stop = Some(Stop::Yield);
                break;
            }
            OP_JMP => {
                if insn.imm >= count {
                    stop = Some(Stop::Fault);
                    break;
                }
                pc = insn.imm;
            }
            OP_JZ => {
                if sp < 1 {
                    stop = Some(Stop::Fault);
                    break;
                }
                sp -= 1;
                if stack[sp] == 0 {
                    if insn.imm >= count {
                        stop = Some(Stop::Fault);
                        break;
                    }
                    pc = insn.imm;
                }
            }
            OP_LOAD => {
                if sp >= MAIA_STACK_MAX {
                    stop = Some(Stop::Fault);
                    break;
                }
                stack[sp] = mem[usize::from(insn.arg & MAIA_MEM_MASK)] as i32;
                sp += 1;
                last_value = stack[sp - 1];
            }
            OP_STORE => {
                if sp < 1 {
                    stop = Some(Stop::Fault);
                    break;
                }
                sp -= 1;
                mem[usize::from(insn.arg & MAIA_MEM_MASK)] = stack[sp] as u32;
            }
            OP_LOG => {
                let pc_of_insn = pc - 1;
                log_lines.push(format!("task 0 pc {pc_of_insn} val {}", last_value as u32));
            }
            _ => {
                stop = Some(Stop::Fault);
                break;
            }
        }
    }

    match stop {
        Some(Stop::Halt) => halted = true,
        Some(Stop::Fault) => {
            faults += 1;
            contained = true;
            halted = true;
        }
        Some(Stop::Yield) | None => {}
    }

    MaiaHostRunReport {
        halted,
        contained,
        pc,
        steps,
        stack_top: sp as u32,
        last_value,
        faults,
        caps_requested,
        emitted_values,
        log_lines,
    }
}

// ---- Tests ----------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;

    fn compile_ok(source: &str) -> MaiaCompiledProgram {
        match compile_maia_source(source) {
            Ok(program) => program,
            Err(error) => panic!("compile failed: {error}"),
        }
    }

    fn compile_err(source: &str) -> MaiaCompileError {
        match compile_maia_source(source) {
            Ok(_) => panic!("expected compile failure for {source:?}"),
            Err(error) => error,
        }
    }

    fn simulate_ok(bytecode: &[u8], grants: u32, steps: u32) -> MaiaHostRunReport {
        match simulate_maia_bytecode(bytecode, grants, steps) {
            Ok(report) => report,
            Err(error) => panic!("simulation failed: {error}"),
        }
    }

    #[test]
    fn test_wire_header_and_hash() {
        let program = compile_ok("push 7\npush 5\nadd\nemit\nhalt");
        assert_eq!(program.op_count, 5);
        assert_eq!(
            program.bytecode.len(),
            MAIA_HEADER_BYTES + 5 * MAIA_INSN_BYTES
        );
        assert!(program.bytecode.starts_with(&MAIA_MAGIC.to_le_bytes()));
        assert_eq!(
            u16::from_le_bytes([program.bytecode[4], program.bytecode[5]]),
            MAIA_VERSION
        );
        assert_eq!(
            u16::from_le_bytes([program.bytecode[6], program.bytecode[7]]),
            5
        );
        assert_eq!(program.bytecode_blake3, blake3_hex(&program.bytecode));
        assert_eq!(program.data_bytes, 0);
        assert_eq!(program.required_caps_mask, 0);
    }

    #[test]
    fn test_auto_halt_appended() {
        let program = compile_ok("push 1");
        assert_eq!(program.op_count, 2);
        assert!(program.disassembly[1].contains("HALT"));
    }

    #[test]
    fn test_labels_forward_and_backward_jumps() {
        let program = compile_ok(
            "let a = 3\nloop:\nset a = a - 1\nif a == 0 goto done\ngoto loop\ndone:\nemit a\nhalt",
        );
        assert!(program.disassembly.iter().any(|l| l.ends_with("JZ 9")));
        assert!(program.disassembly.iter().any(|l| l.ends_with("JMP 2")));
        let report = simulate_ok(&program.bytecode, 0, MAIA_MAX_STEPS);
        assert!(report.halted);
        assert!(!report.contained);
        assert_eq!(report.faults, 0);
        assert_eq!(report.emitted_values, vec![0]);
    }

    #[test]
    fn test_expression_precedence() {
        let program = compile_ok("let x = 2 + 3 * 4\nemit x\nhalt");
        let report = simulate_ok(&program.bytecode, 0, MAIA_MAX_STEPS);
        assert_eq!(report.emitted_values, vec![14]);
        assert_eq!(report.last_value, 14);
        assert_eq!(program.variable_slots, vec![("x".to_string(), 0)]);
    }

    #[test]
    fn test_unary_minus_and_parentheses() {
        let program = compile_ok("let x = -(2 + 3) * -4\nemit x\nhalt");
        let report = simulate_ok(&program.bytecode, 0, MAIA_MAX_STEPS);
        assert_eq!(report.emitted_values, vec![20]);
    }

    #[test]
    fn test_capability_aliases_match_oss_abi_bits() {
        let program = compile_ok(
            "require cap telemetry\nrequire cap ota_commit\nrequire cap ring0_halt\nhalt",
        );
        assert_eq!(program.required_caps_mask, 0b1_1001);
        let bundle = compile_ok("require cap OSS_CAP_BUNDLE_READ\nhalt");
        assert_eq!(bundle.required_caps_mask, 0b10);
        let observe = compile_ok("require cap sched-observe\nhalt");
        assert_eq!(observe.required_caps_mask, 0b100);
    }

    #[test]
    fn test_capability_rejections() {
        assert_eq!(compile_err("require cap 32").code, "BAD_CAPABILITY");
        assert_eq!(compile_err("require cap nope").code, "UNKNOWN_CAPABILITY");
    }

    #[test]
    fn test_simulation_matches_reference_selftest() {
        let program = compile_ok("push 7\npush 5\nadd\nemit\ncap_check 0\nhalt");
        let report = simulate_ok(&program.bytecode, 1, MAIA_MAX_STEPS);
        assert!(report.halted);
        assert!(!report.contained);
        assert_eq!(report.faults, 0);
        assert_eq!(report.last_value, 12);
        assert_eq!(report.emitted_values, vec![12]);
        assert_eq!(report.caps_requested, 1);
        assert_eq!(report.steps, 6);
        assert_eq!(report.pc, 6);
        assert_eq!(report.stack_top, 1);
    }

    #[test]
    fn test_simulation_cap_fault_is_contained() {
        let program = compile_ok("cap_check 4\nhalt");
        let report = simulate_ok(&program.bytecode, 0, MAIA_MAX_STEPS);
        assert!(report.halted);
        assert!(report.contained);
        assert_eq!(report.faults, 1);
        assert_eq!(report.caps_requested, 16);
        assert_eq!(report.steps, 1);
        assert_eq!(report.pc, 1);
    }

    #[test]
    fn test_simulation_stack_underflow_is_contained() {
        let program = compile_ok("push 1\nadd");
        let report = simulate_ok(&program.bytecode, 0, MAIA_MAX_STEPS);
        assert!(report.contained);
        assert_eq!(report.faults, 1);
        assert_eq!(report.stack_top, 1);
    }

    #[test]
    fn test_simulation_step_budget_and_clamp() {
        let program = compile_ok("loop:\ngoto loop");
        let report = simulate_ok(&program.bytecode, 0, 10);
        assert!(!report.halted);
        assert!(!report.contained);
        assert_eq!(report.steps, 10);
        assert_eq!(report.pc, 0);
        let clamped = simulate_ok(&program.bytecode, 0, u32::MAX);
        assert_eq!(clamped.steps, MAIA_MAX_STEPS);
    }

    #[test]
    fn test_simulation_yield_stops_with_budget_remaining() {
        let program = compile_ok("push 1\nyield\npush 2\nhalt");
        let report = simulate_ok(&program.bytecode, 0, 10);
        assert!(!report.halted);
        assert!(!report.contained);
        assert_eq!(report.steps, 2);
        assert_eq!(report.pc, 2);
        assert_eq!(report.stack_top, 1);
        assert_eq!(report.last_value, 1);
    }

    #[test]
    fn test_wrapping_arithmetic_matches_int32() {
        let program = compile_ok("push 2147483647\npush 1\nadd\nhalt");
        let report = simulate_ok(&program.bytecode, 0, MAIA_MAX_STEPS);
        assert_eq!(report.last_value, i32::MIN);
    }

    #[test]
    fn test_memory_store_load_roundtrip() {
        let program = compile_ok("push 42\nstore 5\nload 5\nemit\nhalt");
        let report = simulate_ok(&program.bytecode, 0, MAIA_MAX_STEPS);
        assert_eq!(report.emitted_values, vec![42]);
        assert_eq!(report.last_value, 42);
    }

    #[test]
    fn test_log_data_section_layout() {
        let program = compile_ok("log \"hello\"\nlog \"world\"\nhalt");
        assert_eq!(program.data_bytes, 10);
        assert_eq!(program.op_count, 3);
        assert!(program.bytecode.ends_with(b"helloworld"));
        assert!(program.disassembly[0].contains("LOG off=0 len=5 \"hello\""));
        assert!(program.disassembly[1].contains("LOG off=5 len=5 \"world\""));
        let report = simulate_ok(&program.bytecode, 0, MAIA_MAX_STEPS);
        assert_eq!(
            report.log_lines,
            vec!["task 0 pc 0 val 0", "task 0 pc 1 val 0"]
        );
    }

    #[test]
    fn test_disassembler_roundtrip_and_magic_readings() {
        let program = compile_ok("let a = 1\nrequire cap bundle\nemit a\nhalt");
        let decoded = disassemble_maia_bytecode(&program.bytecode);
        assert_eq!(decoded.ok(), Some(program.disassembly.clone()));

        let mut ascii_magic = program.bytecode.clone();
        ascii_magic[..4].copy_from_slice(b"MAIA");
        assert!(disassemble_maia_bytecode(&ascii_magic).is_ok());
    }

    #[test]
    fn test_disassembler_rejects_malformed_images() {
        let program = compile_ok("halt");
        assert_eq!(
            disassemble_maia_bytecode(&program.bytecode[..7])
                .unwrap_err()
                .code,
            "BAD_BYTECODE"
        );

        let mut bad_magic = program.bytecode.clone();
        bad_magic[..4].copy_from_slice(&0xDEAD_BEEFu32.to_le_bytes());
        assert_eq!(
            disassemble_maia_bytecode(&bad_magic).unwrap_err().code,
            "BAD_BYTECODE"
        );

        let mut bad_version = program.bytecode.clone();
        bad_version[4..6].copy_from_slice(&9u16.to_le_bytes());
        assert_eq!(
            disassemble_maia_bytecode(&bad_version).unwrap_err().code,
            "BAD_BYTECODE"
        );
    }

    #[test]
    fn test_unknown_opcode_disassembles_as_error_but_faults_at_runtime() {
        let insns = [RawInsn::new(99), RawInsn::new(OP_HALT)];
        let bytecode = encode_bytecode(&insns, &[]);
        assert!(disassemble_maia_bytecode(&bytecode).is_err());
        let report = simulate_ok(&bytecode, 0, 100);
        assert!(report.contained);
        assert!(report.halted);
        assert_eq!(report.faults, 1);
        assert_eq!(report.steps, 1);
    }

    #[test]
    fn test_empty_program_faults_like_the_kernel() {
        let bytecode = encode_bytecode(&[], &[]);
        let report = simulate_ok(&bytecode, 0, 100);
        assert!(report.contained);
        assert_eq!(report.faults, 1);
        assert_eq!(report.steps, 0);
    }

    #[test]
    fn test_source_rejections() {
        assert_eq!(compile_err("").code, "EMPTY_SOURCE");
        assert_eq!(compile_err("  \n# only a comment\n").code, "EMPTY_SOURCE");
        assert_eq!(
            compile_err(&"#".repeat(MAIA_SOURCE_MAX + 1)).code,
            "SOURCE_TOO_LARGE"
        );
        assert_eq!(
            compile_err("label:\nhalt\nlabel:\n").code,
            "DUPLICATE_LABEL"
        );
        assert_eq!(compile_err("goto missing\nhalt").code, "UNDEFINED_LABEL");
        assert_eq!(compile_err("goto 99\nhalt").code, "BAD_JUMP_TARGET");
        assert_eq!(compile_err("set ghost = 1").code, "UNKNOWN_IDENTIFIER");
        assert_eq!(compile_err("emit ghost").code, "UNKNOWN_IDENTIFIER");
        assert_eq!(
            compile_err("let a = 1\nlet a = 2").code,
            "DUPLICATE_BINDING"
        );
        assert_eq!(compile_err("load 64").code, "BAD_SLOT");
        assert_eq!(compile_err("log \"oops").code, "BAD_STRING");
        assert_eq!(compile_err("log \"a\tb\"").code, "BAD_STRING");
        assert_eq!(compile_err("log \"a\\nb\"").code, "BAD_STRING");
        assert_eq!(compile_err("let x = 1 +\n").code, "BAD_EXPR");
    }

    #[test]
    fn test_too_many_operations_rejected() {
        let source = vec!["push 1"; MAIA_MAX_OPS + 1].join("\n");
        assert_eq!(compile_err(&source).code, "TOO_MANY_OPS");
    }

    #[test]
    fn test_semicolon_separators_and_comments() {
        let program = compile_ok("let a = 2; let b = 3 // inline\n# full line\nemit a * b; halt");
        let report = simulate_ok(&program.bytecode, 0, MAIA_MAX_STEPS);
        assert_eq!(report.emitted_values, vec![6]);
        assert!(report.halted);
    }
}
