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
//! names to the 256 words of Maia data memory, `require cap` guards a
//! capability, `emit`, `log`, `goto`, `jz`, `if ... == 0 goto`, `yield` and
//! `halt` cover output and control flow, and every native mnemonic (`push`,
//! `add`, `sub`, `mul`, `div`, `mod`, `eq`, `ne`, `lt`, `gt`, `le`, `ge`,
//! `dup`, `swap`, `pop`, `hostcall`, `load`, `store`, `cap_check`, `jmp`,
//! `jz`, `log <off> <len>`, `emit`, `yield`, `halt`) is also accepted directly.
//!
//! Compilation is fail-closed: empty or oversized source, more than
//! [`MAIA_MAX_OPS`] instructions, more than [`MAIA_MEM_SLOTS`] named slots,
//! bytecode images larger than [`MAIA_MAX_BYTECODE_BYTES`], undefined or
//! duplicated labels, out-of-range jump targets, unknown identifiers and
//! capability bits of 32 or more are all rejected before a single byte is
//! emitted.

use crate::vcs::blake3_hex;
use std::collections::BTreeMap;
use std::fmt;

/// Wire magic of the frozen Maia payload image (`MAIA_MAGIC` in `maia_vm.h`).
pub const MAIA_MAGIC: u32 = 0x4D41_4941;
/// Wire format version understood by `maia_vm.c` (`MAIA_VERSION`).
pub const MAIA_VERSION: u16 = 1;
/// Maximum instructions in one payload (`MAIA_MAX_OPS`).
pub const MAIA_MAX_OPS: usize = 512;
/// Maximum operand stack depth in int32 words (`MAIA_STACK_MAX`).
pub const MAIA_STACK_MAX: usize = 64;
/// Maximum executed steps per run (`MAIA_MAX_STEPS`).
pub const MAIA_MAX_STEPS: u32 = 4096;
/// Maia data-memory words addressable through `arg & 255` (`maia_vm_t.mem`).
pub const MAIA_MEM_SLOTS: usize = 256;
/// Bytes of the wire header: magic, version, op count.
pub const MAIA_HEADER_BYTES: usize = 8;
/// Bytes per encoded instruction.
pub const MAIA_INSN_BYTES: usize = 12;
/// Maximum size in bytes of one wire image, including its data section.
pub const MAIA_MAX_BYTECODE_BYTES: usize = 8192;

/// ASCII reading of the magic field, `M A I A` as a little-endian `u32`.
const MAIA_MAGIC_ASCII: u32 = 0x4149_414D;
/// Hard limit on Maia source bytes (`MAIA_MAX_SOURCE_BYTES` in SPEC.md).
pub const MAIA_SOURCE_MAX: usize = 65536;
/// Width of the kernel capability mask.
const MAIA_CAP_BITS: u32 = 32;
/// Address mask for Maia data memory (`MAIA_MEM_MASK` in `maia_vm.c`).
pub const MAIA_MEM_MASK: u16 = 255;
/// Maximum expression nesting accepted by the parser.
const MAIA_EXPR_DEPTH_MAX: usize = 64;

pub const OP_HALT: u8 = 0;
pub const OP_PUSH: u8 = 1;
pub const OP_ADD: u8 = 2;
pub const OP_SUB: u8 = 3;
pub const OP_MUL: u8 = 4;
pub const OP_DUP: u8 = 5;
pub const OP_SWAP: u8 = 6;
pub const OP_EMIT: u8 = 7;
pub const OP_CAP_CHECK: u8 = 8;
pub const OP_YIELD: u8 = 9;
pub const OP_JMP: u8 = 10;
pub const OP_JZ: u8 = 11;
pub const OP_LOAD: u8 = 12;
pub const OP_STORE: u8 = 13;
pub const OP_LOG: u8 = 14;
pub const OP_EQ: u8 = 15;
pub const OP_NE: u8 = 16;
pub const OP_LT: u8 = 17;
pub const OP_GT: u8 = 18;
pub const OP_LE: u8 = 19;
pub const OP_GE: u8 = 20;
pub const OP_DIV: u8 = 21;
pub const OP_MOD: u8 = 22;
pub const OP_HOSTCALL: u8 = 23;
pub const OP_POP: u8 = 24;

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

/// Number of host input and output panel words exposed to `af_read`/`af_write`.
pub const MAIA_HOST_SLOTS: usize = 32;

/// Host-side input/output panel state for a simulated run.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct MaiaHostIo {
    pub inputs: [i32; MAIA_HOST_SLOTS],
    pub outputs: [i32; MAIA_HOST_SLOTS],
}

/// One entry of the shared host-call descriptor table (`maia/host_abi.h`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct MaiaHostDescriptor {
    pub name: &'static str,
    pub arity: u8,
    pub cap_bit: i8,
}

/// Canonical `MAIA_HOST_CALLS` order; the descriptor index is the HOSTCALL arg.
pub const MAIA_HOST_DESCRIPTORS: [MaiaHostDescriptor; 19] = [
    MaiaHostDescriptor { name: "wm_ticks", arity: 0, cap_bit: -1 },
    MaiaHostDescriptor { name: "wm_mouse_x", arity: 0, cap_bit: -1 },
    MaiaHostDescriptor { name: "wm_mouse_y", arity: 0, cap_bit: -1 },
    MaiaHostDescriptor { name: "wm_mouse_buttons", arity: 0, cap_bit: -1 },
    MaiaHostDescriptor { name: "wm_mouse_clicked", arity: 0, cap_bit: -1 },
    MaiaHostDescriptor { name: "wm_mouse_released", arity: 0, cap_bit: -1 },
    MaiaHostDescriptor { name: "wm_win_count", arity: 0, cap_bit: -1 },
    MaiaHostDescriptor { name: "wm_win_x", arity: 1, cap_bit: -1 },
    MaiaHostDescriptor { name: "wm_win_y", arity: 1, cap_bit: -1 },
    MaiaHostDescriptor { name: "wm_win_w", arity: 1, cap_bit: -1 },
    MaiaHostDescriptor { name: "wm_win_h", arity: 1, cap_bit: -1 },
    MaiaHostDescriptor { name: "wm_win_focus", arity: 1, cap_bit: 1 },
    MaiaHostDescriptor { name: "wm_win_minimize", arity: 2, cap_bit: 1 },
    MaiaHostDescriptor { name: "wm_win_move", arity: 3, cap_bit: 1 },
    MaiaHostDescriptor { name: "wm_win_resize", arity: 3, cap_bit: 1 },
    MaiaHostDescriptor { name: "wm_win_maximize", arity: 1, cap_bit: 1 },
    MaiaHostDescriptor { name: "wm_title_h", arity: 0, cap_bit: -1 },
    MaiaHostDescriptor { name: "af_read", arity: 1, cap_bit: -1 },
    MaiaHostDescriptor { name: "af_write", arity: 2, cap_bit: -1 },
];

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
        if insn.op > OP_POP {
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
    let mut host = MaiaHostIo::default();
    simulate_maia_bytecode_with_host(bytecode, granted_caps, max_steps, &mut host)
}

/// Executes a Maia wire image against an explicit host I/O panel.
pub fn simulate_maia_bytecode_with_host(
    bytecode: &[u8],
    granted_caps: u32,
    max_steps: u32,
    host: &mut MaiaHostIo,
) -> Result<MaiaHostRunReport, MaiaCompileError> {
    let (insns, _data) = decode_bytecode(bytecode)?;
    Ok(run_maia(&insns, granted_caps, max_steps, host))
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
            "div" => self.parse_simple(OP_DIV, rest, line, "div"),
            "mod" => self.parse_simple(OP_MOD, rest, line, "mod"),
            "eq" => self.parse_simple(OP_EQ, rest, line, "eq"),
            "ne" => self.parse_simple(OP_NE, rest, line, "ne"),
            "lt" => self.parse_simple(OP_LT, rest, line, "lt"),
            "gt" => self.parse_simple(OP_GT, rest, line, "gt"),
            "le" => self.parse_simple(OP_LE, rest, line, "le"),
            "ge" => self.parse_simple(OP_GE, rest, line, "ge"),
            "dup" => self.parse_simple(OP_DUP, rest, line, "dup"),
            "swap" => self.parse_simple(OP_SWAP, rest, line, "swap"),
            "pop" => self.parse_simple(OP_POP, rest, line, "pop"),
            "hostcall" => self.parse_hostcall(rest, line),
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

    fn parse_hostcall(&mut self, rest: &str, line: usize) -> Result<(), MaiaCompileError> {
        let spec = rest.trim();
        let index: u16 = spec.parse().map_err(|_| {
            MaiaCompileError::new(
                "BAD_SYNTAX",
                line,
                format!("expected a host-call index, got {rest:?}"),
            )
        })?;
        if usize::from(index) >= MAIA_HOST_DESCRIPTORS.len() {
            return Err(MaiaCompileError::new(
                "UNKNOWN_HOSTCALL",
                line,
                format!(
                    "host-call index {index} is outside 0..{}",
                    MAIA_HOST_DESCRIPTORS.len()
                ),
            ));
        }
        self.emit(
            RawInsn {
                arg: index,
                ..RawInsn::new(OP_HOSTCALL)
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

        let bytecode = encode_bytecode(&self.insns, &self.data)?;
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

fn encode_bytecode(insns: &[RawInsn], data: &[u8]) -> Result<Vec<u8>, MaiaCompileError> {
    if insns.len() > MAIA_MAX_OPS {
        return Err(MaiaCompileError::new(
            "TOO_MANY_OPS",
            0,
            format!("program has {} instructions, the limit is {MAIA_MAX_OPS}", insns.len()),
        ));
    }
    let insn_bytes = insns
        .len()
        .checked_mul(MAIA_INSN_BYTES)
        .ok_or_else(|| MaiaCompileError::new("BYTECODE_TOO_LARGE", 0, "bytecode size overflow"))?;
    let total = MAIA_HEADER_BYTES
        .checked_add(insn_bytes)
        .and_then(|value| value.checked_add(data.len()))
        .ok_or_else(|| MaiaCompileError::new("BYTECODE_TOO_LARGE", 0, "bytecode size overflow"))?;
    if total > MAIA_MAX_BYTECODE_BYTES {
        return Err(MaiaCompileError::new(
            "BYTECODE_TOO_LARGE",
            0,
            format!("bytecode is {total} bytes, the limit is {MAIA_MAX_BYTECODE_BYTES}"),
        ));
    }
    let mut out = Vec::with_capacity(total);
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
    Ok(out)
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
    if bytecode.len() > MAIA_MAX_BYTECODE_BYTES {
        return Err(MaiaCompileError::new(
            "BYTECODE_TOO_LARGE",
            0,
            format!(
                "bytecode is {} bytes, the limit is {MAIA_MAX_BYTECODE_BYTES}",
                bytecode.len()
            ),
        ));
    }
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
        return Err(MaiaCompileError::new(
            "TOO_MANY_OPS",
            0,
            format!("op_count {op_count} exceeds {MAIA_MAX_OPS}"),
        ));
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
        OP_EQ => "EQ".to_string(),
        OP_NE => "NE".to_string(),
        OP_LT => "LT".to_string(),
        OP_GT => "GT".to_string(),
        OP_LE => "LE".to_string(),
        OP_GE => "GE".to_string(),
        OP_DIV => "DIV".to_string(),
        OP_MOD => "MOD".to_string(),
        OP_HOSTCALL => format!("HOSTCALL host={}", insn.arg),
        OP_POP => "POP".to_string(),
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

/// Dispatches one host call in `MAIA_HOST_CALLS` order against the panel.
fn host_call_result(index: usize, args: &[i32], host: &mut MaiaHostIo) -> i32 {
    match index {
        // wm_* desktop window-manager calls: fail-closed zero on the host.
        0..=16 => 0,
        // af_read(slot)
        17 => {
            let slot = args.first().copied().unwrap_or(-1);
            if slot >= 0 && (slot as usize) < MAIA_HOST_SLOTS {
                host.inputs[slot as usize]
            } else {
                0
            }
        }
        // af_write(slot, value): store in-range, fail-closed zero out-of-range.
        18 => {
            let slot = args.first().copied().unwrap_or(-1);
            let value = args.get(1).copied().unwrap_or(0);
            if slot >= 0 && (slot as usize) < MAIA_HOST_SLOTS {
                host.outputs[slot as usize] = value;
                value
            } else {
                0
            }
        }
        _ => 0,
    }
}

/// Executes decoded instructions with the exact state machine of `maia_vm_run`.
fn run_maia(
    insns: &[RawInsn],
    granted_caps: u32,
    max_steps: u32,
    host: &mut MaiaHostIo,
) -> MaiaHostRunReport {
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
            OP_EQ | OP_NE | OP_LT | OP_GT | OP_LE | OP_GE => {
                if sp < 2 {
                    stop = Some(Stop::Fault);
                    break;
                }
                let lhs = stack[sp - 2];
                let rhs = stack[sp - 1];
                let result = match insn.op {
                    OP_EQ => lhs == rhs,
                    OP_NE => lhs != rhs,
                    OP_LT => lhs < rhs,
                    OP_GT => lhs > rhs,
                    OP_LE => lhs <= rhs,
                    _ => lhs >= rhs,
                };
                let value = if result { 1 } else { 0 };
                stack[sp - 2] = value;
                sp -= 1;
                last_value = value;
            }
            OP_DIV | OP_MOD => {
                if sp < 2 {
                    stop = Some(Stop::Fault);
                    break;
                }
                let lhs = stack[sp - 2];
                let rhs = stack[sp - 1];
                if rhs == 0 || (lhs == i32::MIN && rhs == -1) {
                    stop = Some(Stop::Fault);
                    break;
                }
                let value = if insn.op == OP_DIV {
                    lhs / rhs
                } else {
                    lhs % rhs
                };
                stack[sp - 2] = value;
                sp -= 1;
                last_value = value;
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
            OP_HOSTCALL => {
                let Some(entry) = MAIA_HOST_DESCRIPTORS.get(usize::from(insn.arg)) else {
                    stop = Some(Stop::Fault);
                    break;
                };
                if entry.cap_bit >= 0 {
                    let need = 1u32.wrapping_shl(entry.cap_bit as u32);
                    caps_requested |= need;
                    if granted_caps & need == 0 {
                        stop = Some(Stop::Fault);
                        break;
                    }
                }
                let arity = usize::from(entry.arity);
                if arity > 8 || sp < arity {
                    stop = Some(Stop::Fault);
                    break;
                }
                let mut args = [0i32; 8];
                for (i, slot) in args.iter_mut().take(arity).enumerate() {
                    *slot = stack[sp - arity + i];
                }
                let result = host_call_result(usize::from(insn.arg), &args[..arity], host);
                sp -= arity;
                if sp >= MAIA_STACK_MAX {
                    stop = Some(Stop::Fault);
                    break;
                }
                stack[sp] = result;
                sp += 1;
                last_value = result;
            }
            OP_YIELD => {
                stop = Some(Stop::Yield);
                break;
            }
            OP_POP => {
                if sp < 1 {
                    stop = Some(Stop::Fault);
                    break;
                }
                sp -= 1;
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
    use std::collections::BTreeMap;
    use std::fs;
    use std::path::{Path, PathBuf};
    use std::process::Command;
    use std::sync::atomic::{AtomicU64, Ordering};
    use std::time::{SystemTime, UNIX_EPOCH};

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
    fn test_host_descriptor_table_digest_matches_c_abi() {
        let mut bytes = Vec::new();
        bytes.extend_from_slice(b"wright-maia-host-abi-v1");
        bytes.extend_from_slice(&(MAIA_HOST_DESCRIPTORS.len() as u32).to_le_bytes());
        for desc in &MAIA_HOST_DESCRIPTORS {
            let name = desc.name.as_bytes();
            bytes.extend_from_slice(&(name.len() as u32).to_le_bytes());
            bytes.extend_from_slice(name);
            bytes.push(desc.arity);
            bytes.push(desc.cap_bit as u8);
        }
        assert_eq!(bytes.len(), 353);
        assert_eq!(
            blake3_hex(&bytes),
            "81c79f6e6ae3927a28bd3c7ebd341e82ee5e497e23c84554186ba43900967d24"
        );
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
        let bytecode = encode_bytecode(&insns, &[]).expect("encode unknown opcode");
        assert!(disassemble_maia_bytecode(&bytecode).is_err());
        let report = simulate_ok(&bytecode, 0, 100);
        assert!(report.contained);
        assert!(report.halted);
        assert_eq!(report.faults, 1);
        assert_eq!(report.steps, 1);
    }

    #[test]
    fn test_empty_program_faults_like_the_kernel() {
        let bytecode = encode_bytecode(&[], &[]).expect("encode empty program");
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
        assert_eq!(compile_err("load 256").code, "BAD_SLOT");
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

    #[test]
    fn test_v02_comparisons_division_and_pop() {
        for (source, expected) in [
            ("push 3\npush 3\neq\nhalt", 1),
            ("push 3\npush 4\neq\nhalt", 0),
            ("push 3\npush 4\nne\nhalt", 1),
            ("push -1\npush 2\nlt\nhalt", 1),
            ("push 5\npush 2\ngt\nhalt", 1),
            ("push 3\npush 3\nle\nhalt", 1),
            ("push 2\npush 3\nge\nhalt", 0),
        ] {
            let program = compile_ok(source);
            let report = simulate_ok(&program.bytecode, 0, MAIA_MAX_STEPS);
            assert!(report.halted, "{source}");
            assert_eq!(report.faults, 0, "{source}");
            assert_eq!(report.last_value, expected, "{source}");
            assert_eq!(report.stack_top, 1, "{source}");
        }

        let program = compile_ok(
            "push 7\npush 3\ndiv\nemit\npush -7\npush 3\nmod\nemit\nhalt",
        );
        let report = simulate_ok(&program.bytecode, 0, MAIA_MAX_STEPS);
        assert!(report.halted);
        assert_eq!(report.faults, 0);
        assert_eq!(report.emitted_values, vec![2, -1]);
        assert_eq!(report.last_value, -1);

        for source in [
            "push 1\npush 0\ndiv\nhalt",
            "push 1\npush 0\nmod\nhalt",
            "push -2147483648\npush -1\ndiv\nhalt",
            "push -2147483648\npush -1\nmod\nhalt",
        ] {
            let program = compile_ok(source);
            let report = simulate_ok(&program.bytecode, 0, MAIA_MAX_STEPS);
            assert!(report.halted, "{source}");
            assert!(report.contained, "{source}");
            assert_eq!(report.faults, 1, "{source}");
        }

        let program = compile_ok("push 1\npush 2\npop\nemit\nhalt");
        let report = simulate_ok(&program.bytecode, 0, MAIA_MAX_STEPS);
        assert!(report.halted);
        assert_eq!(report.faults, 0);
        assert_eq!(report.last_value, 2);
        assert_eq!(report.emitted_values, vec![2]);
        assert_eq!(report.stack_top, 1);

        let program = compile_ok("pop\nhalt");
        let report = simulate_ok(&program.bytecode, 0, MAIA_MAX_STEPS);
        assert!(report.contained);
        assert_eq!(report.faults, 1);
    }

    #[test]
    fn test_v02_hostcall_af_panel_and_capability() {
        let program = compile_ok(
            "push 3\nhostcall 17\nemit\npush 0\npush 42\nhostcall 18\nemit\nhalt",
        );
        let mut host = MaiaHostIo::default();
        host.inputs[3] = 777;
        let report = simulate_maia_bytecode_with_host(&program.bytecode, 0, MAIA_MAX_STEPS, &mut host)
            .expect("host simulation");
        assert!(report.halted);
        assert!(!report.contained);
        assert_eq!(report.faults, 0);
        assert_eq!(report.emitted_values, vec![777, 42]);
        assert_eq!(report.last_value, 42);
        assert_eq!(host.outputs[0], 42);

        let program = compile_ok(
            "push 99\nhostcall 17\nemit\npush 99\npush 5\nhostcall 18\nemit\nhalt",
        );
        let mut host = MaiaHostIo::default();
        let report = simulate_maia_bytecode_with_host(&program.bytecode, 0, MAIA_MAX_STEPS, &mut host)
            .expect("host simulation");
        assert!(report.halted);
        assert_eq!(report.faults, 0);
        assert_eq!(report.emitted_values, vec![0, 0]);
        assert!(host.outputs.iter().all(|&v| v == 0));

        let program = compile_ok("push 0\nhostcall 11\nhalt");
        let mut host = MaiaHostIo::default();
        let denied = simulate_maia_bytecode_with_host(&program.bytecode, 0, MAIA_MAX_STEPS, &mut host)
            .expect("host simulation");
        assert!(denied.contained);
        assert_eq!(denied.faults, 1);
        assert_eq!(denied.caps_requested, 2);
        assert_eq!(denied.steps, 2);
        let mut host = MaiaHostIo::default();
        let allowed = simulate_maia_bytecode_with_host(&program.bytecode, 2, MAIA_MAX_STEPS, &mut host)
            .expect("host simulation");
        assert!(allowed.halted);
        assert!(!allowed.contained);
        assert_eq!(allowed.faults, 0);
        assert_eq!(allowed.last_value, 0);
        assert_eq!(allowed.caps_requested, 2);
        assert_eq!(allowed.steps, 3);

        let insns = [
            RawInsn {
                arg: 19,
                ..RawInsn::new(OP_HOSTCALL)
            },
            RawInsn::new(OP_HALT),
        ];
        let bytecode = encode_bytecode(&insns, &[]).expect("encode");
        let report = simulate_ok(&bytecode, 0, 100);
        assert!(report.contained);
        assert_eq!(report.faults, 1);
        assert_eq!(report.steps, 1);

        let program = compile_ok("hostcall 17\nhalt");
        let report = simulate_ok(&program.bytecode, 0, 100);
        assert!(report.contained);
        assert_eq!(report.faults, 1);

        assert_eq!(
            compile_err("hostcall 19").code,
            "UNKNOWN_HOSTCALL"
        );
    }

    #[test]
    fn test_v02_limits_slots_and_bytecode_cap() {
        let program = compile_ok(
            "push 123\nstore 255\nload 255\nemit\nhalt",
        );
        let report = simulate_ok(&program.bytecode, 0, MAIA_MAX_STEPS);
        assert_eq!(report.emitted_values, vec![123]);
        assert_eq!(report.last_value, 123);
        assert_eq!(compile_err("load 256").code, "BAD_SLOT");

        let near = compile_ok(&vec!["push 1"; MAIA_MAX_OPS - 1].join("\n"));
        assert_eq!(near.op_count, 512);
        assert_eq!(
            near.bytecode.len(),
            MAIA_HEADER_BYTES + 512 * MAIA_INSN_BYTES
        );
        assert_eq!(
            disassemble_maia_bytecode(&near.bytecode)
                .expect("disassemble 512 ops")
                .len(),
            512
        );
        let full = compile_ok(&vec!["push 1"; MAIA_MAX_OPS].join("\n"));
        assert_eq!(full.op_count, 512);
        assert_eq!(
            compile_err(&vec!["push 1"; MAIA_MAX_OPS + 1].join("\n")).code,
            "TOO_MANY_OPS"
        );

        let oversized_log = format!(
            "log \"{}\"\nhalt",
            "A".repeat(MAIA_MAX_BYTECODE_BYTES)
        );
        assert_eq!(compile_err(&oversized_log).code, "BYTECODE_TOO_LARGE");
        let too_many = vec![RawInsn::new(OP_HALT); MAIA_MAX_OPS + 1];
        assert_eq!(
            encode_bytecode(&too_many, &[]).unwrap_err().code,
            "TOO_MANY_OPS"
        );
        let two_halt = vec![RawInsn::new(OP_HALT); 2];
        assert_eq!(
            encode_bytecode(&two_halt, &vec![0u8; MAIA_MAX_BYTECODE_BYTES])
                .unwrap_err()
                .code,
            "BYTECODE_TOO_LARGE"
        );
        let oversized_raw = vec![0u8; MAIA_MAX_BYTECODE_BYTES + 1];
        assert_eq!(
            simulate_maia_bytecode(&oversized_raw, 0, 10)
                .unwrap_err()
                .code,
            "BYTECODE_TOO_LARGE"
        );
        assert_eq!(
            disassemble_maia_bytecode(&oversized_raw)
                .unwrap_err()
                .code,
            "BYTECODE_TOO_LARGE"
        );
        let mut bad_count = Vec::new();
        bad_count.extend_from_slice(&MAIA_MAGIC.to_le_bytes());
        bad_count.extend_from_slice(&MAIA_VERSION.to_le_bytes());
        bad_count.extend_from_slice(&513u16.to_le_bytes());
        assert_eq!(
            disassemble_maia_bytecode(&bad_count)
                .unwrap_err()
                .code,
            "TOO_MANY_OPS"
        );

        let max_source = format!("halt\n#{}", "x".repeat(MAIA_SOURCE_MAX - 6));
        assert_eq!(max_source.len(), MAIA_SOURCE_MAX);
        assert!(compile_maia_source(&max_source).is_ok());
        let over_source = format!("halt\n#{}", "x".repeat(MAIA_SOURCE_MAX - 5));
        assert_eq!(
            compile_maia_source(&over_source).unwrap_err().code,
            "SOURCE_TOO_LARGE"
        );
    }

    #[test]
    fn test_v02_disassembler_full_opcode_range() {
        let mut insns: Vec<RawInsn> = (0..=OP_POP).map(RawInsn::new).collect();
        insns[usize::from(OP_HOSTCALL)].arg = 7;
        let bytecode = encode_bytecode(&insns, &[]).expect("encode all opcodes");
        let lines = disassemble_maia_bytecode(&bytecode).expect("disassemble all opcodes");
        assert_eq!(lines.len(), 25);
        let expected = [
            "HALT",
            "PUSH 0",
            "ADD",
            "SUB",
            "MUL",
            "DUP",
            "SWAP",
            "EMIT",
            "CAP_CHECK cap=0",
            "YIELD",
            "JMP 0",
            "JZ 0",
            "LOAD slot=0",
            "STORE slot=0",
            "LOG off=0 len=0 \"\"",
            "EQ",
            "NE",
            "LT",
            "GT",
            "LE",
            "GE",
            "DIV",
            "MOD",
            "HOSTCALL host=7",
            "POP",
        ];
        for (line, suffix) in lines.iter().zip(expected) {
            assert!(line.ends_with(suffix), "{line:?} should end with {suffix:?}");
        }
        let unsupported = encode_bytecode(&[RawInsn::new(OP_POP + 1)], &[]).expect("encode");
        assert_eq!(
            disassemble_maia_bytecode(&unsupported)
                .unwrap_err()
                .code,
            "BAD_BYTECODE"
        );
    }

    fn lane5c_temp_dir(tag: &str) -> PathBuf {
        static SEQ: AtomicU64 = AtomicU64::new(0);
        let base = if Path::new("/tmp/opencode").is_dir() {
            PathBuf::from("/tmp/opencode")
        } else {
            std::env::temp_dir()
        };
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .expect("clock")
            .as_nanos();
        let dir = base.join(format!(
            "wright-maia-lane5c-{tag}-{}-{nanos}-{}",
            std::process::id(),
            SEQ.fetch_add(1, Ordering::Relaxed)
        ));
        fs::create_dir_all(&dir).expect("create temp dir");
        dir
    }

    fn lane5c_run(mut cmd: Command, label: &str) -> String {
        let output = cmd
            .output()
            .unwrap_or_else(|e| panic!("{label}: command failed to start: {e}"));
        assert!(
            output.status.success(),
            "{label} failed (status {:?})\nstdout:\n{}\nstderr:\n{}",
            output.status,
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        );
        String::from_utf8_lossy(&output.stdout).into_owned()
    }

    fn lane5c_wright_oss() -> PathBuf {
        let path = std::env::var_os("WRIGHT_OSS_DIR")
            .map(PathBuf::from)
            .unwrap_or_else(|| {
                PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../../wright-oss")
            });
        let path = fs::canonicalize(&path).unwrap_or(path);
        assert!(
            path.join("tools/maia_compile.c").is_file(),
            "wright-oss sources not found at {}",
            path.display()
        );
        path
    }

    fn lane5c_af1_maia_dir() -> PathBuf {
        let path = std::env::var_os("AF1_MAIA_DIR")
            .map(PathBuf::from)
            .unwrap_or_else(|| {
                PathBuf::from(env!("CARGO_MANIFEST_DIR"))
                    .join("../../../konektika-unified/attention_frontier/maia")
            });
        let path = fs::canonicalize(&path).unwrap_or(path);
        assert!(
            path.join("af1_sdcs.maia").is_file(),
            "AF1 Maia sources not found at {}",
            path.display()
        );
        path
    }

    fn lane5c_parse_header_bytes(header: &str) -> Vec<u8> {
        let start = header
            .find("[] = {")
            .expect("generated header byte array")
            + "[] = {".len();
        let end = header[start..]
            .find("};")
            .expect("generated header terminator")
            + start;
        let mut bytes = Vec::new();
        for token in header[start..end].split(|c: char| c.is_whitespace() || c == ',') {
            let token = token.trim();
            if let Some(hex) = token.strip_prefix("0x").or_else(|| token.strip_prefix("0X")) {
                let byte = u8::from_str_radix(hex, 16)
                    .unwrap_or_else(|_| panic!("bad hex byte {token:?} in header"));
                bytes.push(byte);
            }
        }
        bytes
    }

    fn lane5c_header_declared_count(header: &str, symbol: &str, suffix: &str) -> u32 {
        let marker = format!("{symbol}_{suffix} = ");
        let start = header
            .find(&marker)
            .unwrap_or_else(|| panic!("missing {marker:?} in header"))
            + marker.len();
        let digits: String = header[start..]
            .chars()
            .take_while(|c| c.is_ascii_digit())
            .collect();
        digits
            .parse()
            .unwrap_or_else(|_| panic!("bad {marker:?} value {digits:?}"))
    }

    fn lane5c_c_compile(compiler: &Path, src: &Path, out: &Path, symbol: &str) -> Vec<u8> {
        let mut cmd = Command::new(compiler);
        cmd.arg(src).arg(out).arg(symbol);
        let stdout = lane5c_run(cmd, "maia_compile");
        assert!(stdout.contains("compiled"), "unexpected compiler stdout: {stdout}");
        let header = fs::read_to_string(out).expect("read generated header");
        let bytes = lane5c_parse_header_bytes(&header);
        let declared_len = lane5c_header_declared_count(&header, symbol, "len") as usize;
        let declared_ops = lane5c_header_declared_count(&header, symbol, "ops") as usize;
        assert_eq!(declared_len, bytes.len(), "declared length mismatch");
        let header_ops = usize::from(u16::from_le_bytes([bytes[6], bytes[7]]));
        assert_eq!(declared_ops, header_ops, "declared op count mismatch");
        bytes
    }

    fn lane5c_build_c_compiler(oss: &Path, maia: &Path, kernel: &Path, tmp: &Path) -> PathBuf {
        let bin = tmp.join("maia_compile");
        let mut cmd = Command::new("gcc");
        cmd.arg("-std=c11")
            .arg("-O2")
            .arg(format!("-I{}", maia.display()))
            .arg(format!("-I{}", maia.join("tests").display()))
            .arg(format!("-I{}", kernel.display()))
            .arg(oss.join("tools/maia_compile.c"))
            .arg(maia.join("lexer.c"))
            .arg(maia.join("parser.c"))
            .arg(maia.join("checker.c"))
            .arg(maia.join("codegen.c"))
            .arg("-o")
            .arg(&bin);
        lane5c_run(cmd, "gcc build maia_compile");
        bin
    }

    const LANE5C_HARNESS_C: &str = r#"#include "maia_vm.h"
#include "maia_host.h"

#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>

void oss_serial_putc(char c) { (void)c; }
void oss_serial_puts(const char *s) { (void)s; }
void oss_serial_put_u64(uint64_t val) { (void)val; }
void oss_audit_record(oss_audit_level_t level, const char *tag, const char *msg)
{
    (void)level;
    (void)tag;
    (void)msg;
}
uint64_t oss_ticks_ms(void) { return 0u; }

static int32_t lane5c_stub_host(maia_vm_t *vm, const int32_t *args)
{
    (void)vm;
    (void)args;
    return 0;
}

const maia_host_entry_t maia_host_table[] = {
    { { "lane5c_stub", 0, -1 }, lane5c_stub_host },
};
const uint32_t maia_host_table_count = 1u;

int main(int argc, char **argv)
{
    FILE *f;
    long n;
    uint8_t *buf;
    uint32_t caps;
    uint32_t max_steps;
    int loaded;
    int rc;
    maia_vm_t vm;
    const maia_vm_state_t *st;

    if (argc != 4) {
        fprintf(stderr, "usage: harness <bytecode> <granted_caps> <max_steps>\n");
        return 2;
    }
    f = fopen(argv[1], "rb");
    if (f == NULL) {
        perror("fopen");
        return 3;
    }
    if (fseek(f, 0, SEEK_END) != 0) {
        fclose(f);
        return 4;
    }
    n = ftell(f);
    if (n < 0 || n > 1048576 || fseek(f, 0, SEEK_SET) != 0) {
        fclose(f);
        return 4;
    }
    buf = (uint8_t *)malloc((size_t)n + 1u);
    if (buf == NULL || fread(buf, 1u, (size_t)n, f) != (size_t)n) {
        free(buf);
        fclose(f);
        return 5;
    }
    fclose(f);
    caps = (uint32_t)strtoul(argv[2], NULL, 0);
    max_steps = (uint32_t)strtoul(argv[3], NULL, 0);
    maia_vm_init(&vm, 0u, caps);
    loaded = maia_vm_load(&vm, buf, (uint32_t)n) ? 1 : 0;
    rc = loaded ? (int)maia_vm_run(&vm, max_steps) : -2;
    st = maia_vm_state(&vm);
    printf("loaded=%d\n", loaded);
    printf("rc=%d\n", rc);
    printf("last_value=%u\n", st ? st->last_value : 0u);
    printf("steps=%u\n", st ? st->steps : 0u);
    printf("faults=%u\n", st ? st->faults : 0u);
    printf("halted=%u\n", (st != NULL && st->halted) ? 1u : 0u);
    printf("contained=%u\n", (st != NULL && st->contained) ? 1u : 0u);
    printf("stack_top=%u\n", st ? st->stack_top : 0u);
    printf("caps_requested=%u\n", st ? st->caps_requested : 0u);
    free(buf);
    return 0;
}
"#;

    fn lane5c_run_c_harness(
        harness: &Path,
        bytecode: &Path,
        granted_caps: u32,
        max_steps: u32,
    ) -> BTreeMap<String, String> {
        let mut cmd = Command::new(harness);
        cmd.arg(bytecode)
            .arg(granted_caps.to_string())
            .arg(max_steps.to_string());
        let stdout = lane5c_run(cmd, "maia_vm harness");
        let mut out = BTreeMap::new();
        for line in stdout.lines() {
            if let Some((key, value)) = line.split_once('=') {
                out.insert(key.trim().to_string(), value.trim().to_string());
            }
        }
        out
    }

    fn lane5c_assert_parity(
        rust: &MaiaHostRunReport,
        c_vm: &BTreeMap<String, String>,
        context: &str,
    ) {
        let expect = |key: &str, value: String| {
            assert_eq!(
                c_vm.get(key).map(String::as_str),
                Some(value.as_str()),
                "{context}: field {key} mismatch in {c_vm:?}"
            );
        };
        expect("loaded", "1".into());
        expect("rc", if rust.faults > 0 { "-1".into() } else { "0".into() });
        expect("last_value", (rust.last_value as u32).to_string());
        expect("steps", rust.steps.to_string());
        expect("faults", rust.faults.to_string());
        expect("halted", if rust.halted { "1".into() } else { "0".into() });
        expect(
            "contained",
            if rust.contained { "1".into() } else { "0".into() },
        );
        expect("stack_top", rust.stack_top.to_string());
        expect("caps_requested", rust.caps_requested.to_string());
    }

    #[test]
    fn test_wave5_lane5c_cross_compiler_differential_conformance() {
        let oss = lane5c_wright_oss();
        let maia = oss.join("maia");
        let kernel = oss.join("kernel");
        let af1 = lane5c_af1_maia_dir();
        let tmp = lane5c_temp_dir("differential");
        let compiler = lane5c_build_c_compiler(&oss, &maia, &kernel, &tmp);

        // ---- C -> Rust: real AF1 kernels and a small arithmetic program ----
        let sdcs_bytes = lane5c_c_compile(
            &compiler,
            &af1.join("af1_sdcs.maia"),
            &tmp.join("af1_sdcs_bytecode.h"),
            "af1_sdcs_bytecode",
        );
        let path_bytes = lane5c_c_compile(
            &compiler,
            &af1.join("af1_pathology.maia"),
            &tmp.join("af1_pathology_bytecode.h"),
            "af1_pathology_bytecode",
        );
        assert_eq!(sdcs_bytes.len(), 3692);
        assert_eq!(u16::from_le_bytes([sdcs_bytes[6], sdcs_bytes[7]]), 307);
        assert_eq!(path_bytes.len(), 6068);
        assert_eq!(u16::from_le_bytes([path_bytes[6], path_bytes[7]]), 505);
        let sdcs_lines = disassemble_maia_bytecode(&sdcs_bytes).expect("disassemble AF1 SDCS");
        assert_eq!(sdcs_lines.len(), 307);
        let path_lines = disassemble_maia_bytecode(&path_bytes).expect("disassemble AF1 pathology");
        assert_eq!(path_lines.len(), 505);

        let mut sdcs_host = MaiaHostIo::default();
        sdcs_host.inputs[0] = 1000;
        sdcs_host.inputs[1] = 5500;
        sdcs_host.inputs[2] = 500;
        sdcs_host.inputs[3] = 80000;
        sdcs_host.inputs[4] = 0;
        sdcs_host.inputs[5] = 5000;
        sdcs_host.inputs[6] = 5000;
        sdcs_host.inputs[11] = 5500;
        let sdcs_report =
            simulate_maia_bytecode_with_host(&sdcs_bytes, 0, MAIA_MAX_STEPS, &mut sdcs_host)
                .expect("simulate AF1 SDCS");
        assert!(sdcs_report.halted);
        assert!(!sdcs_report.contained);
        assert_eq!(sdcs_report.faults, 0);
        assert!(sdcs_host.outputs[0] < 5000);
        assert_eq!(sdcs_host.outputs[1], 0);
        assert_eq!(sdcs_host.outputs[3] + sdcs_host.outputs[4], 10000);
        assert_eq!(sdcs_host.outputs[5], 0);

        let mut path_host = MaiaHostIo::default();
        for (i, value) in [8500, 5000, 5000, 5000, 5000, 5000, 5000, 5000, 500].iter().enumerate() {
            path_host.inputs[i] = *value;
        }
        let path_report =
            simulate_maia_bytecode_with_host(&path_bytes, 0, MAIA_MAX_STEPS, &mut path_host)
                .expect("simulate AF1 pathology");
        assert!(path_report.halted);
        assert!(!path_report.contained);
        assert_eq!(path_report.faults, 0);
        assert_eq!(path_host.outputs[1], 1);
        assert!(path_host.outputs[5] >= 3);
        assert!(path_host.outputs[6] > 0);
        assert_eq!(path_host.outputs[13] & 2, 2);

        let small_src = tmp.join("small.maia");
        fs::write(
            &small_src,
            "fn main() -> int { let x: int = 7; let y: int = 5; let z: int = (x + y) * 2; return z; }",
        )
        .expect("write small.maia");
        let small_bytes = lane5c_c_compile(
            &compiler,
            &small_src,
            &tmp.join("small_bytecode.h"),
            "small_bytecode",
        );
        let small_lines = disassemble_maia_bytecode(&small_bytes).expect("disassemble small C program");
        assert!(!small_lines.is_empty());
        let small_report = simulate_ok(&small_bytes, 0, MAIA_MAX_STEPS);
        assert!(small_report.halted);
        assert_eq!(small_report.faults, 0);
        assert_eq!(small_report.last_value, 24);
        let small_digest = blake3_hex(&small_bytes);
        assert_eq!(small_digest.len(), 64);
        assert!(small_digest.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b)));

        // ---- Rust -> C: compile in Rust, execute on the real C VM ----
        let harness_src = tmp.join("lane5c_harness.c");
        fs::write(&harness_src, LANE5C_HARNESS_C).expect("write harness");
        let harness = tmp.join("lane5c_harness");
        let mut cmd = Command::new("gcc");
        cmd.arg("-std=c11")
            .arg("-O2")
            .arg(format!("-I{}", maia.display()))
            .arg(format!("-I{}", kernel.display()))
            .arg(&harness_src)
            .arg(kernel.join("maia_vm.c"))
            .arg("-o")
            .arg(&harness);
        lane5c_run(cmd, "gcc build maia_vm harness");

        let rust_src = "let a = 7\nlet b = 5\nlet z = (a + b) * 2\nemit z\nhalt";
        let rust_program = compile_ok(rust_src);
        let rust_bc = tmp.join("rust_arith.bytecode");
        fs::write(&rust_bc, &rust_program.bytecode).expect("write Rust bytecode");
        let rust_report = simulate_ok(&rust_program.bytecode, 0, MAIA_MAX_STEPS);
        assert_eq!(rust_report.last_value, 24);
        assert!(rust_report.halted);
        assert_eq!(rust_report.faults, 0);
        let c_report = lane5c_run_c_harness(&harness, &rust_bc, 0, MAIA_MAX_STEPS);
        lane5c_assert_parity(&rust_report, &c_report, "Rust arithmetic");

        let cap_src = "require cap telemetry\nhalt";
        let cap_program = compile_ok(cap_src);
        let cap_bc = tmp.join("rust_cap_check.bytecode");
        fs::write(&cap_bc, &cap_program.bytecode).expect("write cap bytecode");
        for grants in [0u32, 1u32] {
            let rust_report = simulate_ok(&cap_program.bytecode, grants, MAIA_MAX_STEPS);
            let c_report = lane5c_run_c_harness(&harness, &cap_bc, grants, MAIA_MAX_STEPS);
            lane5c_assert_parity(&rust_report, &c_report, &format!("CAP_CHECK grants={grants}"));
            if grants == 0 {
                assert!(rust_report.contained);
                assert_eq!(rust_report.faults, 1);
            } else {
                assert!(!rust_report.contained);
                assert_eq!(rust_report.faults, 0);
            }
        }
    }

    #[test]
    fn test_wave5_lane5c_failbefore_spec_limits() {
        let source = vec!["push 1"; 40].join("\n");
        let program = compile_maia_source(&source).expect("40 ops must compile under the 512-op limit");
        assert_eq!(program.op_count, 41);
        let slot_program = compile_maia_source("push 1\nstore 255\nload 255\nhalt")
            .expect("slot 255 must be valid under 256 data-memory slots");
        assert_eq!(
            simulate_ok(&slot_program.bytecode, 0, MAIA_MAX_STEPS).last_value,
            1
        );
        let mut bytecode = Vec::new();
        bytecode.extend_from_slice(&MAIA_MAGIC.to_le_bytes());
        bytecode.extend_from_slice(&MAIA_VERSION.to_le_bytes());
        bytecode.extend_from_slice(&33u16.to_le_bytes());
        for _ in 0..33 {
            bytecode.extend_from_slice(&[OP_HALT, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]);
        }
        assert_eq!(
            disassemble_maia_bytecode(&bytecode)
                .expect("33-op image must decode under the 512-op limit")
                .len(),
            33
        );
    }
}
