---
title: "Sovereign Maia Program Library"
status: active
operator: "M"
scope: "oss-session/maia_examples"
compiler_reference: "crates/wright-kerneld/src/maia_compiler.rs"
wire_format: "MAIA v1"
---

# Sovereign Maia Program Library

A curated library of eight deterministic Maia payloads covering thermal gating, PolyARCH RAM budgeting, Konektika SEI connection-gate progress, SaaS.Dex centavo parity, TENSA severity escalation, bounded-loop determinism, capability containment and sovereign heartbeat telemetry. Every program is written against the exact grammar, opcode set and run semantics implemented in [`maia_compiler.rs`](../../crates/wright-kerneld/src/maia_compiler.rs), and every expected value in [`sovereign_programs.json`](sovereign_programs.json) is re-derived by the pure-Python mirror of that compiler and VM in [`../tests/test_maia_examples.py`](../tests/test_maia_examples.py).

## 1. Execution model

Maia is the ring-2 payload language of the Wright OSS kernel. A payload is compiled on the host into a frozen `"MAIA"` v1 wire image, verified on the host VM, and then handed to the freestanding kernel Maia engine (`maia_vm_load` / `maia_vm_run`, documented in `maia_compiler.rs` as the counterpart of `kernel/maia_vm.c`). On the bare-metal QEMU target the kernel's serial console is COM1, so the `EMIT` opcode is the telemetry path that makes a heartbeat visible on the wire.

The host and kernel interpreters share the same state machine: a 64-word operand stack, 64 words of data memory, wrapping 32-bit arithmetic, a 4096-step budget per run, and a fail-closed fault model in which any bad capability, bad jump target, stack fault or unknown opcode is *contained* (the kernel is never harmed).

## 2. Wire format

Little-endian, matching `maia_vm.h`:

```text
u32 magic ("MAIA") | u16 version (= 1) | u16 op_count |
op_count * { u8 op, u8 cap, u16 arg, u32 imm, u32 imm2 } |
optional data section
```

- Header: 8 bytes.
- Instruction: 12 bytes.
- Maximum 32 instructions per payload (`MAIA_MAX_OPS`).
- Source limit: 4096 bytes (`MAIA_SOURCE_MAX`).
- The data section is appended by `log "<ascii>"` statements and is tolerated but not interpreted by the kernel.

## 3. Verified grammar subset

Statements are separated by newlines or semicolons. `#` and `//` start comments. Labels are `ident:` and resolve to instruction indices.

| Statement | Accepted form | Emitted instructions |
|---|---|---|
| Binding | `let <name> = <expr>` | expression code, then `STORE <slot>` |
| Re-binding | `set <name> = <expr>` | expression code, then `STORE <slot>` |
| Capability guard | `require cap <bit_or_alias>` | `CAP_CHECK cap=<bit>` |
| Native capability guard | `cap_check <bit_or_alias>` | `CAP_CHECK cap=<bit>` |
| Emit | `emit` or `emit <expr>` | expression code (if any), then `EMIT` |
| Log | `log "<ascii>"` or `log <off> <len>` | `LOG off=<off> len=<len>` |
| Jump | `goto <label>` or `jmp <label>` | `JMP <pc>` |
| Conditional jump | `jz <label>` | `JZ <pc>` |
| Equality gate | `if <var> == 0 goto <label>` | `LOAD <var>`, `JZ <pc>` |
| Yield | `yield` | `YIELD` |
| Halt | `halt` | `HALT` |
| Native stack ops | `push <i32>`, `dup`, `swap` | `PUSH`, `DUP`, `SWAP` |
| Native arithmetic | `add`, `sub`, `mul` | `ADD`, `SUB`, `MUL` |
| Native memory ops | `load <slot_or_name>`, `store <slot_or_name>` | `LOAD`, `STORE` |

If the final instruction is not `HALT` and the payload is shorter than 32 instructions, the compiler appends `HALT` automatically. Every program in this library ends with an explicit `halt` so the instruction count is fully explicit.

### 3.1 Expressions

Expression grammar, in precedence order:

```text
expr   := term (("+" | "-") term)*
term   := factor ("*" factor)*
factor := <i32 literal> | <bound variable> | "(" expr ")" | "-" factor
```

There is no division, no comparison operator and no modulo. Conditional logic therefore uses `JZ`, which tests a value for exact equality with zero: a statement such as `if delta == 0 goto trip` is an exact zero test on `delta`, not a less-than test. Programs in this library compute a difference first and gate on the exact boundary.

## 4. Capability mask bits

`require cap` resolves aliases to the `OSS_CAP_*` bit positions from `oss_abi.h`:

| Alias(es) | Bit | `OSS_CAP_*` | Mask value |
|---|---|---|---|
| `telemetry`, `telemetry_tx`, `telem` | 0 | `OSS_CAP_TELEMETRY_TX` | 1 |
| `bundle`, `bundle_read` | 1 | `OSS_CAP_BUNDLE_READ` | 2 |
| `sched`, `sched_observe`, `scheduler`, `observe` | 2 | `OSS_CAP_SCHED_OBSERVE` | 4 |
| `ota`, `ota_commit` | 3 | `OSS_CAP_OTA_COMMIT` | 8 |
| `ring0`, `ring0_halt`, `supervisor` | 4 | `OSS_CAP_RING0_HALT` | 16 |

The `required_caps_mask` field of each JSON entry is the union of every `CAP_CHECK` bit in the program, exactly as `MaiaCompiledProgram::required_caps_mask` computes it. Bits of 32 or more are rejected by the compiler.

## 5. Program library

| ID | Domain | Caps mask | Expected last value | Expected emits | Contained |
|---|---|---|---|---|---|
| `thermal_guard_check` | thermal | 0 | 2 | 20, 2 | no |
| `lane_a_budget_audit` | memory-budget | 0 | 1024 | 7, 1024 | no |
| `konektika_connection_progress_bps` | konektika-sei | 0 | 9900 | 9900 | no |
| `saasdex_zero_drift_centavo_check` | saas-dex | 0 | 0 | 1, 0 | no |
| `tensa_severity_escalation_gate` | tensa | 0 | 1 | 3, 1 | no |
| `fibonacci_deterministic_proof` | determinism | 0 | 233 | 233 | no |
| `capability_boundary_drill` | capability | 17 | 0 | none | yes |
| `sovereign_heartbeat_emitter` | telemetry | 1 | 9 | 7, 8, 9 | no |

### 5.1 Expected-value convention

- Each entry is executed with `granted_caps = required_caps_mask`, except entries with `expect_contained: true`, which are executed with `granted_caps = 0` to prove fail-closed behaviour.
- `expected_last_value` is the VM's `last_value`: the last value produced by a value-producing instruction (`PUSH`, `ADD`, `SUB`, `MUL`, `DUP`, `SWAP`, `LOAD`). `STORE`, `EMIT`, `LOG`, `CAP_CHECK` and jumps do not change it.
- `expected_emitted_values` is the ordered list of values printed by `EMIT`. `EMIT` publishes `last_value` and does not pop the operand stack.
- `expect_contained` is true when the run ends in a contained fault (`faults = 1`, `halted = true`) instead of `HALT`.

The `capability_boundary_drill` requires bits 0 and 4 (mask 17). With no capabilities granted, the first `CAP_CHECK` faults before any output, so the contained run reports last value 0 and no emits. Granting mask 17 instead lets it reach `HALT` and emit `16`.

## 6. Compile and execution paths

```mermaid
flowchart TD
    SRC["Maia source in sovereign_programs.json"] --> SCAN["scan_statements: newline or semicolon split, hash and slash-slash comments"]
    SCAN --> PARSE["Compiler::parse_statement"]
    PARSE --> EXPR["Expression parser: plus, minus, star, parentheses with precedence"]
    PARSE --> CAP["CAP_CHECK bit and alias resolution"]
    EXPR --> ENC["encode_bytecode: 8-byte header, 12-byte instructions, data section"]
    CAP --> ENC
    ENC --> WIRE["MAIA v1 wire image: magic, version 1, op_count"]
    WIRE --> HOST["Host verification VM: simulate_maia_bytecode"]
    WIRE --> KERNEL["Kernel Maia engine: maia_vm_load and maia_vm_run"]
    KERNEL --> QEMU["QEMU bare-metal run: EMIT telemetry on COM1"]
    HOST --> REPORT["MaiaHostRunReport: last_value, emitted_values, faults, steps"]
```

- **Host path:** `compile_maia_source` then `simulate_maia_bytecode` produce a `MaiaHostRunReport` with instruction-for-instruction parity against the kernel interpreter. This is how the expected values in the JSON are defined.
- **Bare-metal path:** the same wire image is loaded by the kernel engine and executed in ring 2 on the QEMU target; `EMIT` values appear on the COM1 serial console. The kernel C sources are not part of this workspace checkout, so kernel-side specifics are scoped to what `maia_compiler.rs` documents.

## 7. Verification

The Python suite mirrors the compiler's scanner, statement grammar, expression precedence, 32-instruction cap, capability resolution and run semantics (including wrapping i32 arithmetic and contained faults), then checks every JSON expectation against that mirror:

```bash
ruff check oss-session/tests/test_maia_examples.py
pytest -v oss-session/tests/test_maia_examples.py
```

The Rust counterpart tests live in `maia_compiler.rs` and run under `cargo test`; they are not part of this documentation pass.

## 8. Adding a program

1. Write the Maia source using only the statements in section 3.
2. Keep the compiled instruction count at or below 32, including any auto-appended `HALT`.
3. Keep loop bodies inside the 4096-step budget: `fibonacci_deterministic_proof` uses 236 steps and `konektika_connection_progress_bps` uses 1112.
4. Derive `expected_last_value` and `expected_emitted_values` from the run semantics in section 5.1, then let the Python mirror confirm them.
5. Add the entry to `sovereign_programs.json` and the ID to `REQUIRED_IDS` in the test suite.
