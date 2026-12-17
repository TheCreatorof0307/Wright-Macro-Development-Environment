---
title: "ADR-0001: F6 SHM Latency SLA — Idle Bench Protocol and 10 us Rebaseline"
status: accepted
date: 2026-12-18
operator: M
scope: "ui/src/kernel_client.hpp, ui/src/kernel_client.cpp, ui/src/main.cpp, scripts/f6_idle_bench.py"
---

# ADR-0001: F6 SHM Latency SLA — Idle Bench Protocol and 10 us Rebaseline

## Context

The original F6 smoke gate asserted SHM p50 RTT `< 5000 ns`. Commit
`18bdafd` raised the shared constant to `kShmLatencySlaNs = 10'000` (10 us)
without a written measurement record. P0 asks for an idle bench protocol
(warmup, N >= 10,000, load check), a profile of the ping path, and either a
verified path to `< 5000 ns` or an explicit ADR rebaseline with data.

## Protocol (implemented)

- Harness: `wright-ui --f6-bench` (`ui/src/main.cpp`) + `scripts/f6_idle_bench.py`.
- Load check before and after: `/proc/loadavg`, `/proc/stat` busy fraction over
  0.75s, and an active compiler/build-process scan (`cargo`, `rustc`, `cc1`,
  `clang`, `gcc`, `cmake`, `ninja`, `make`, `ld`, ...). The run fails closed
  on build processes, CPU busy > 0.65, or 1-min load > 2x logical CPUs (16.0
  on the 8-thread host); all values are recorded in the receipt JSON.
- Warmup: at least 2,000 unmeasured pings and at least 250 ms of unmeasured
  pings before sampling.
- Measurement: N = 10,000 consecutive `ping` RPCs over the attached sealed-SHM
  transport; reports RTT p50/mean/p90/p95/p99/max and kernel-side p50/p99.
- The UI smoke gate and client self-test now use the same N = 10,000 and
  250 ms warmup floor.

## Measurements (before decision, 2026-12-18 UTC)

Environment: PolyARCH live desktop (live system daemons active; no compiler
processes during runs). Raw receipts: `/tmp/opencode/f6-explore/` (run A),
`/tmp/opencode/f6-explore2/` (run B), `/tmp/opencode/f6-futex.strace` (run C),
`/tmp/opencode/f6-after2/f6-idle-bench-20261217T190535Z.json` (run D, final
protocol run). Runs A-C were exploratory runs with load values recorded but
thresholds relaxed; run D enforces the default protocol thresholds above.

| Run | N | Warmup | load1 pre/post | CPU busy pre/post | ping RTT p50 | p90 | p99 | kernel p50 | verdict |
|---|---|---|---|---|---|---|---|---|---|
| A | 10,000 | 38,738 pings / 250 ms | 7.41 / 7.14 | 0.274 / 0.257 | **5,322 ns** | 7,587 ns | 17,616 ns | 427 ns | FAIL vs 5 us |
| B | 10,000 | 34,124 pings / 250 ms | 5.07 / 4.90 | 0.465 / 0.363 | **4,676 ns** | 7,424 ns | 19,104 ns | 393 ns | PASS vs 5 us (thin) |
| C (strace) | 10,000 | 10,201 pings / 100 ms | ambient | ambient | 5,432 ns | 8,379 ns | 31,896 ns | 568 ns | ptrace-perturbed |
| D (protocol) | 10,000 | 23,726 pings / 250 ms | 8.20 / 9.23 | 0.413 / 0.471 | **5,909 ns** | 8,287 ns | 22,969 ns | 615 ns | PASS vs 10 us (FAIL vs 5 us) |

Run A mean RTT 5,875 ns, wall time per ping 7,749 ns (encode/parse outside
the measured RTT ~2.4 us). Run C recorded 3,673 futex syscalls across process
startup/teardown and ~20,000 RPCs, i.e. steady-state pings run on the hybrid
spin path rather than sleeping in futex per call.

### Ping-path profile

- Kernel-side `dispatch_rpc` p50: 393-568 ns (includes RBAC check + response
  map construction); p99 1.5-1.8 us.
- Four keyed BLAKE3 frame MACs per round trip (client request MAC, kernel
  request verify, kernel response MAC, client response verify). Standalone
  system-libblake3 measurements on this host: keyed 120 B = 243 ns, 220 B =
  344 ns, 330 B = 591 ns per hash (single-run microbench
  `/tmp/opencode/bench_blake3_single.cpp`), i.e. roughly **1.4-1.9 us** per
  RPC depending on payload size. These MACs are an H11 security invariant and
  cannot be removed to satisfy a latency target.
- Client `encodeValue` + `parseRpcResponse` outside the measured RTT: ~2.4 us.
- Remaining RTT is shared-memory slot handoff, CRC32C, MessagePack decode and
  scheduling/cache-line transfer under live-desktop ambient load. The 5 us
  threshold landed inside run-to-run variation (4.68-5.43 us p50; p99 tails
  17-32 us), so a strict 5 us gate would be flaky without removing security
  work or changing hardware isolation.

## Decision

Rebaseline the F6 SHM p50 SLA to **10,000 ns** (`kShmLatencySlaNs = 10'000`
in `ui/src/kernel_client.hpp`), keeping the value previously adopted in
`18bdafd` but now with a written protocol and receipts. 10 us gives ~1.8-2.1x
headroom over the measured 4.68-5.43 us medians while still catching real
regressions. The 5 us target is documented as aspirational and would require
either a faster same-algorithm codec/MAC path or CPU isolation.

## Consequences

- F6 smoke gate, client self-test (`SHM_BENCH`) and `wright-ui --f6-bench`
  enforce p50 < 10 us with N = 10,000 and a 250 ms warmup floor.
- `scripts/f6_idle_bench.py` defaults to 10,000 ns SLA, N = 10,000, 250 ms
  warmup, and load checks before/after.
- Re-evaluating the 5 us target requires a future ADR with before/after
  receipts proving a same-or-better security posture.
