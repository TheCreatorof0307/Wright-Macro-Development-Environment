# Pod K7 — IPC Protocol Abuse: UDS + MessagePack + SHM

Status: complete — Gate 0 Catastrophe Sweep
Date: 2026-12-17
Operator: M
Repo: `~/wright-sde`
Scope: `wright-kerneld` UDS framing, MessagePack decoder/dispatch, RBAC/auth boundaries, SHM handshake/lease/slot lifecycle, and representative RPC parameter boundaries.
Constraint compliance: temp sandboxes only (`/tmp/opencode/catsweep-k7-01..03`), no source edits, no builds, no `rm -rf`, no secrets printed/read from secret stores, no git writes, no sudo/network, temp daemons killed at end.

---

## 1. Target, Method, and Safety Boundary

### 1.1 Target binary (VERIFIED)

```text
$ sha256sum /mnt/kira1/build/wright-sde/cargo/release/wright-kerneld
ffe074c938418178198379d98f13c7d2440816164381a5c2285c368e2f3a3fb8  /mnt/kira1/build/wright-sde/cargo/release/wright-kerneld
$ stat -c '%y %s %n' /mnt/kira1/build/wright-sde/cargo/release/wright-kerneld
2026-12-17 17:36:43.645290384 +0800 9387544 /mnt/kira1/build/wright-sde/cargo/release/wright-kerneld
```

Source-line references below were verified by reading the current working tree (`crates/wright-kerneld/src/main.rs`, `rbac.rs`, `lib.rs`, `shm_simd.rs`, `shm_mux.rs`, `flight_recorder.rs`, `maia_compiler.rs`, `ring1_core.rs`). Note: `lib.rs` mtime is 17:46 (after the 17:36 binary); protocol behavior claims are from the live binary, while line references are from the current tree.

### 1.2 Temp daemon launch (VERIFIED)

Each daemon used an isolated sandbox and environment (no real runtime socket/config/data, no repo `.wright` touched):

```bash
SB=/tmp/opencode/catsweep-k7-0N
mkdir -p "$SB"/{home,data,ws,sock,logs,run,xdg-data,xdg-config,xdg-cache}
cd "$SB/ws"
env -i PATH=/usr/bin:/bin \
  HOME="$SB/home" XDG_RUNTIME_DIR="$SB/run" XDG_DATA_HOME="$SB/xdg-data" \
  XDG_CONFIG_HOME="$SB/xdg-config" XDG_CACHE_HOME="$SB/xdg-cache" \
  WRIGHT_SDE_DATA_DIR="$SB/data" WRIGHT_SDE_DB_PATH="$SB/data/capabilities.db" \
  WRIGHT_SDE_PREMISE_PATH="$SB/data/default.premise.conf" WRIGHT_ENABLE_AGENTS=0 \
  setsid /mnt/kira1/build/wright-sde/cargo/release/wright-kerneld \
    --socket "$SB/sock/wright-sde.sock" --db "$SB/data/capabilities.db" \
    < /dev/null > "$SB/logs/kerneld.out" 2>&1 &
```

Observed startup baseline: socket `0600`, `<sock>.token` `0600` (65 bytes), daemon fds `15`, threads `8`, RSS `~29.3 MiB`, `indexed 7985 capabilities in ~400 ms`. Daemon stdout log contained only the indexing line; no panics occurred in any run.

### 1.3 Wire protocol and probe scripts

Frames are `4-byte big-endian length + MessagePack`; `MAX_FRAME_BYTES = 16 * 1024 * 1024` and `MAX_MSGPACK_DEPTH = 64` (`lib.rs:440-441`). `<sock>.token` is the bootstrap **Tier 3 HumanOperator** token (`rbac.rs:685-687, 773-777`); no separate read-only bootstrap token exists. Read-only/low-tier tokens were minted via the `rde_session_open` RPC using the bootstrap token internally; scripts read the token file in memory only, never print tokens, and redact `session_token`/`shm_mac_key`/etc. in output.

Scripts saved for reproducibility:

- `docs/swarm/catastrophe/scripts/k7_ipc_fuzz.py` — framing probes A1-A12 (`/tmp/opencode/catsweep-k7-01/logs/groupA.out`)
- `docs/swarm/catastrophe/scripts/k7_group_b_to_e.py` — MessagePack, auth/RBAC, SHM, boundary probes B/C/D/E (`/tmp/opencode/catsweep-k7-02/logs/probe2.out`)
- `docs/swarm/catastrophe/scripts/k7_extra.py` — missing-params, offset-param, invalid-ping burst probes X1-X5 (`/tmp/opencode/catsweep-k7-03/logs/extra.out`)

Probe bounds: max payload 16 MiB frame, max concurrency 4 (3 slow-drip + 1 ping; 4 parallel SHM negotiate threads), 15 MiB valid ping junk, 16 MiB max-frame boundary test once, no host-wide DoS, timeouts on every recv.

### 1.4 End-state cleanup (VERIFIED)

Three temp daemon PIDs were spawned and terminated with `SIGTERM` only for our PIDs:

- `381344` (sandbox 01) — terminated before sandbox 02 launch; `alive=no`, log only indexing.
- `404221` (sandbox 02) — terminated; `after alive=no`, `socket_exists=no`, `token_exists=no`, log only: `indexed 7985 capabilities in 408 ms ...`.
- `412250` (sandbox 03) — terminated; `after alive=no`, `socket_exists=no`, `token_exists=no`, log only: `indexed 7985 capabilities in 486 ms ...`.

Raw logs retained under `/tmp/opencode/catsweep-k7-0{1,2,3}/logs/` (not deleted).

---

## 2. Findings Table

| ID | Severity | Status | Repro command / payload | Verbatim output excerpt | Verified file:line |
|---|---|---|---|---|---|
| K7-F01 | HIGH | FAIL (reproduced) | Unknown method string of 1 MiB / 8 MiB / max-frame (16,777,203 bytes method in 16,777,216-byte frame), no auth required | `E1_huge_unknown_1MiB`: `audit_delta_bytes:2097522`, `response.resp_bytes:1048779`; `E1_huge_unknown_8MiB`: `audit_delta_bytes:16777586`, `response.resp_bytes:8388813`; `E1_huge_unknown_maxframe_payload_16777203`: `response:{"timeout_no_response":true}`, `audit_delta_bytes:33554776`, RSS `155172→242024 kB`; final `F_stability` RSS `242972 kB` vs baseline `29404 kB`; `after_huge.chain_valid:true` | `rbac.rs:1918-1930` (record before token check), `rbac.rs:351-354` PolicyBlocked Display echoes method, `rbac.rs:294-308,1251-1273` audit line/sink, `lib.rs:497-528` frame max, `main.rs:15862-15888` silent drop on encode error |
| K7-F02 | MED | FAIL (reproduced) | 1000 invalid-token `ping` frames in one write on one UDS connection while a valid `ping` connects concurrently (`k7_extra.py` X3) | `{"audit_delta_bytes":355930,"concurrent_valid_ping":{"ms":9.24,"ok":true},"first_response_ms":14.22,"input_bytes":45000,"probe":"X3_invalid_ping_burst","resp_bytes":193031,"responses":1000,"rss_after_kb":31384,"rss_before_kb":30496,"ticks_delta":2,"total_elapsed_ms":27.9}` | `main.rs:15588-15647` inline ping + `rbac.check`; `main.rs:16164-16171` event-loop inline dispatch; `rbac.rs:1931-1950` PolicyBlocked record per invalid token; `rbac.rs:1251-1273` synchronous audit sink write |
| K7-F03 | MED | FAIL (reproduced) | `negotiate_shm` with `slot_id` wrong types: `-1` (Int), `null`, `"0"`, `[]`, `{}`, `true` (`k7_group_b_to_e.py` D4) | `"negative_int": {"fd_meta":[{"seals":7,"size":4194304}],"fds":1,"resp":{"attached":true,"lease_generation":4,...,"ok":true,"shm_transport":"memfd",...}}`; same for `nil`/`string`/`array`/`map`/`bool`; `"u64max": {"resp":{"error":"invalid slot_id","ok":false},"fds":0}` | `main.rs:2642-2647` only matches `Some(MsgValue::Uint(raw_slot))`, else `main.rs:2736-2789` global arena fallback; `main.rs:961-994` lease |
| K7-F04 | MED | FAIL (reproduced) | One write containing 1000 or 5000 zero-length frames (`\x00\x00\x00\x00` repeated) | `A10_zero_burst_1000`: `input_bytes:4000, resp_bytes:80000, frames_recv:1000, rss_before:29936, rss_queued:29944`; `A10_zero_burst_5000`: `input_bytes:20000, resp_bytes:400000, frames_recv:5000, rss_before:29944, rss_queued:30516`; `alive:true` | `main.rs:15769-15777` unbounded `read_buf`/`write_queue`; `main.rs:16122-16160` drain loop; `main.rs:16166-16169,16200-16214,16224-16229` `push_back` without cap; `main.rs:1469-1476` decode-error response; `main.rs:15793-15820` flush only socket-throttled |
| K7-F05 | MED | FAIL (source + bounded repro) | Hold 3 connections with partial frames (`4-byte len + 8 bytes`), never complete; source lacks read timeout/client cap | `A6b_slowloris_hold`: `held_conns:3, fds_before:18, fds_after:18, ping_ms:0.12, ping_ok:true`; `A6b_after_close`: fds returns to 15; source: no `set_read_timeout` in production loop, only `#[cfg(test)] handle_client` (`main.rs:15572`) | `main.rs:16015` `clients: Vec<ClientConn>`, `main.rs:16095-16116` accept loop unbounded, `main.rs:16108` nonblocking, `main.rs:16130-16155` `read_buf` cap `MAX_FRAME_BYTES+4` per client, poll timeout only `main.rs:16056` |
| K7-F06 | MED | FAIL (reproduced) | Same connection one write: frame 1 `oss_kinematic_ledger_list` (`request_id:101`), frame 2 `ping` (`request_id:102`) | `{"first_keys":["status","version"],"first_ok":true,"first_rid":102,"probe":"A7b_heavy_then_ping_one_write","second_keys":["records"],"second_ok":true,"second_rid":101}` | `main.rs:16164-16171` inline ping enqueues response immediately; `main.rs:16224-16231` worker response arrives later; `main.rs:15873-15888` worker completion |
| K7-F07 | LOW-MED | FAIL (reproduced) | `set_workspace_root` with `workspace_root` = `null`, `1`, `[]`, `{}`, `true` (Tier 3 bootstrap token) | `"set_workspace_root_types": {"array":{"ok":true},"bool":{"ok":true},"int":{"ok":true},"map":{"ok":true},"null":{"ok":true},"valid_temp_ws":{"ok":true},"root_slash":{"code":"POLICY_BLOCKED","error":"WorkspaceNotSelected: '/' is too broad","ok":false,"status":"POLICY_BLOCKED"},"nonexistent":{"error":"invalid workspace_root: /tmp/opencode/catsweep-k7-02-nope","ok":false}}` | `main.rs:2791-2798` `as_str(...).unwrap_or("")`, empty clears `active_workspace_root` and returns `ok:true` |
| K7-F08 | LOW | FAIL (reproduced inconsistencies) | Mixed malformed inputs: wrong-owner `negotiate_shm`, wrong types for `role`/`request_shm`/`session_id`/`pending_tasks`, missing/non-map `params`, duplicate JSON/msgpack keys | `D4 wrong_token: {"error":"POLICY_BLOCKED: session_token does not own SHM slot","ok":false}` (no `code`); `role_int: {"ok":true,"role":"ReadOnlyObserver","tier":0}`; `shm_str: {"ok":true,"shm_attached":false,"slot_id":null}`; `sid_int: {"closed":false,"ok":true}`; `X1 ledger_root_fields_no_params: {"ok":true,...}`; B4 duplicate first-wins: `dup_token_bad_first` blocked, `dup_token_good_first` `{"ok":true}` | `main.rs:2679-2681` + `1469-1476` (err_response lacks code); `main.rs:2265-2281`; `main.rs:2360-2362`; `main.rs:2036,2071-2074,15596-15599` params/root fallback; `main.rs:1437-1442` first-wins map_get; `flight_recorder.rs:323-334` ignores non-array pending_tasks |
| K7-F09 | INFO/OBS | OBSERVATION (verified) | Fresh T0 ReadOnlyObserver session sends 3 unknown-method requests; T2 VerifierNode sends 4 unknown-method requests | `{"T0_3_denials":[{"code":"POLICY_BLOCKED",...},...],"T0_ping_after":{"code":"POLICY_BLOCKED","error":"POLICY_BLOCKED: actor 'unknown' (Tier0Observe) denied 'ping' ...","ok":false},"T2_4_denials":[...],"T2_ping_after":{"ok":true,"status":"ok"}}` | `ring1_core.rs:46-47` thresholds 60 s / 3 denials, `ring1_core.rs:1375-1430` containment; `main.rs:653-671` callback; `rbac.rs:1770-1805` only roles/tier ≤ Tier1 contained |
| K7-F10 | INFO/OBS | OBSERVATION / SAFE | Fill all 16 SHM slots (`rde_session_open request_shm:true`), then 17th request | `D5_slot_saturation`: `capacity:16, slots_active_at_full:16, overflow_resp:{"ok":true,"shm_attached":false,"shm_transport":"none","slot_id":null}, closed_ok:17, slots_active_after_close:0, proc_at_full:{"fds":47,"rss_kb":97680,"threads":24}, proc_after_close:{"fds":15,"rss_kb":32268,"threads":8}` | `shm_mux.rs:17` `MAX_SHM_SLOTS=16`, `main.rs:2288-2336`, `shm_simd.rs:21-33` 4 MiB zeroed sealed memfd per slot |

Legend: **FAIL** = reproducible protocol weakness; **SAFE** = fail-closed / no failure observed; **OBSERVATION** = verified behavior needing contract/documentation or CDRM treatment.

---

## 3. Detailed Findings and Receipts

### K7-F01 (HIGH, reproduced) — Unknown-method reflection/audit amplification and silent oversized-response drop

**Repro (script `k7_group_b_to_e.py`, section E1):**
- 1 MiB unknown method `k7huge_<Z...>` in a 1,048,589-byte frame, no `session_token`.
- 8 MiB unknown method in an 8,388,621-byte frame.
- Max-frame boundary: 16,777,203-byte method name inside a 16,777,216-byte payload (`MAX_FRAME_BYTES` exactly).

**Verbatim output excerpts (from `/tmp/opencode/catsweep-k7-02/logs/probe2.out`):**

```json
{"alive": true, "audit_delta_bytes": 2097522, "elapsed_ms": 28.6, "method_bytes": 1048576, "probe": "E1_huge_unknown_1MiB", "request_frame_bytes": 1048589, "response": {"code": "POLICY_BLOCKED", "error_len": 1048663, "ok": false, "resp_bytes": 1048779}, "rss_after_kb": 52776, "rss_before_kb": 32812}
{"alive": true, "audit_delta_bytes": 16777586, "elapsed_ms": 253.2, "method_bytes": 8388608, "probe": "E1_huge_unknown_8MiB", "request_frame_bytes": 8388621, "response": {"code": "POLICY_BLOCKED", "error_len": 8388695, "ok": false, "resp_bytes": 8388813}, "rss_after_kb": 155172, "rss_before_kb": 52784}
{"alive": true, "audit_delta_bytes": 33554776, "elapsed_ms": 4027.1, "method_bytes": 16777203, "probe": "E1_huge_unknown_maxframe_payload_16777203", "request_frame_bytes": 16777216, "response": {"timeout_no_response": true}, "rss_after_kb": 242024, "rss_before_kb": 155172}
{"idle_ticks_delta": 0, "ping_ms": 0.1, "ping_ok": true, "probe": "F_stability", "proc_after_idle": {"alive": true, "fds": 15, "rss_kb": 242972, "threads": 8, "ticks": 106}, "proc_before_idle": {"alive": true, "fds": 15, "rss_kb": 242972, "threads": 8, "ticks": 106}}
```

From `E_summary.after_huge` (same run):

```json
{"audit_bytes": 52639626, "chain_valid": true, "ping_ms": 0.26, "ping_ok": true, "proc": {"alive": true, "fds": 15, "rss_kb": 242044, "threads": 8, "ticks": 105}}
```

**Root cause (VERIFIED file:line):**
1. `dispatch_rpc_inner` always calls `rbac.check(session_token, effective_rbac_method)` before auth (`main.rs:2115-2133`). `required_tier_strict` returns `None` for unregistered methods (`rbac.rs:399-403,676`); `check` then records an `AuditEvent` with full `method` and `detail = format!("unknown RPC method '{method}' denied (fail-closed)")` (`rbac.rs:1918-1929`) before checking the token. `PolicyBlocked` Display echoes the full method again (`rbac.rs:351-354`), and the response is built by `policy_blocked_response(pb.to_string(), ...)` (`main.rs:2131,1880-1893`). `AuditEvent::json_line` serializes full `method` and `detail` into the on-disk JSONL audit sink (`rbac.rs:294-308,1251-1273`), doubling bytes (~2x request size in audit file).
2. `AUDIT_RING_CAPACITY = 4096` bounds event count, not byte size (`rbac.rs:31,1160,1251`), so large strings remain resident in the in-memory ring until 4096 subsequent events; RSS grew from ~29 MiB baseline to `242,972 kB` (~237 MiB).
3. When the response payload exceeds `MAX_FRAME_BYTES`, `encode_frame` fails (`lib.rs:488-501`); the worker loop does `if let Ok(out_bytes) = encode_frame(&resp) { ... send ... wake ... }` with no `else` (`main.rs:15873-15888`), so the client receives **no response and no close** (observed 4 s timeout; connection left open). `rde_audit_log` limit cap (`main.rs:2609-2612`, `rbac.rs:2124`) prevents limit abuse, but does not bound per-event method/detail size.

**Impact:** A same-UID local client (no token required for unknown-method PolicyBlocked) can force large disk writes, retain ~2x request bytes in daemon memory per request, and cause silent no-response hangs at the frame boundary. `ping` and event loop remain responsive (`ping_ms: 0.26`, `idle_ticks_delta: 0`).

### K7-F02 (MED, reproduced) — Invalid-token `ping` burst stalls event loop and amplifies audit writes

**Repro:** 1000 `{"method":"ping","session_token":"invalid-token"}` frames concatenated on one connection; a second connection sends valid `ping` with bootstrap token 5 ms later (`k7_extra.py` X3).

**Verbatim output excerpt (`/tmp/opencode/catsweep-k7-03/logs/extra.out`):**

```json
{"alive": true, "audit_delta_bytes": 355930, "concurrent_valid_ping": {"ms": 9.24, "ok": true}, "first_response_ms": 14.22, "input_bytes": 45000, "probe": "X3_invalid_ping_burst", "resp_bytes": 193031, "responses": 1000, "rss_after_kb": 31384, "rss_before_kb": 30496, "sent": 1000, "ticks_delta": 2, "total_elapsed_ms": 27.9}
```

Audit JSONL remained valid before/after this burst: `{"bytes":360955,"lines":1014,"ok":true,"probe":"X4_audit_jsonl_check"}`.

**Root cause (VERIFIED file:line):** `ping` is dispatched inline in the single event-loop thread before lane queueing (`main.rs:16164-16171` -> `try_dispatch_inline_ping` `main.rs:15588-15647`). For invalid/missing token, `shared.rbac.check` records a PolicyBlocked audit event synchronously and `emit_policy_blocked_pb` publishes the bus event (`main.rs:15604-15637`; `rbac.rs:1931-1950`); `record` locks the audit sink and calls `write_all` on the journal file (`rbac.rs:1251-1273`). Head-of-line blocking is visible as 9.24 ms valid-ping latency (baseline ~0.1 ms) and 14.22 ms to first response, scaling with burst size (DERIVED; not extrapolated as a measured number beyond 1000 frames). Response bytes 193,031 from 45,000 input bytes (~4.3x) and audit delta 355,930 bytes (~7.9x) are measured.

### K7-F03 (MED, reproduced) — Malformed `slot_id` types silently downgrade to global SHM arena

**Repro:** `negotiate_shm` with valid Tier0 token and `params.slot_id` set to `-1` (Int), `null`, `"0"`, `[]`, `{}`, `true`; slot 0 was occupied by another session. Compare numeric `u64::MAX` and free slot 15.

**Verbatim output excerpt (subset of raw `D4_slot_handshake` line, `/tmp/opencode/catsweep-k7-02/logs/probe2.out`):**

```json
"slot_id_type_tests": {"array": {"fd_meta": [{"seals": 7, "size": 4194304}], "fds": 1, "resp": {"attached": true, "lease_generation": 7, "next_seq": 1, "ok": true, "req_offset": 4096, "resp_offset": 2097152, "shm_bytes": 4194304, "shm_transport": "memfd", "slot_payload_cap": 2092992}}, "bool": {"fd_meta": [{"seals": 7, "size": 4194304}], "fds": 1, "resp": {"attached": true, "lease_generation": 9, "next_seq": 1, "ok": true, "req_offset": 4096, "resp_offset": 2097152, "shm_bytes": 4194304, "shm_transport": "memfd", "slot_payload_cap": 2092992}}, "free_slot_15": {"fd_meta": [], "fds": 0, "resp": {"error": "SHM slot not found", "ok": false}}, "map": {"fd_meta": [{"seals": 7, "size": 4194304}], "fds": 1, "resp": {"attached": true, "lease_generation": 8, "next_seq": 1, "ok": true, "req_offset": 4096, "resp_offset": 2097152, "shm_bytes": 4194304, "shm_transport": "memfd", "slot_payload_cap": 2092992}}, "negative_int": {"fd_meta": [{"seals": 7, "size": 4194304}], "fds": 1, "resp": {"attached": true, "lease_generation": 4, "next_seq": 1, "ok": true, "req_offset": 4096, "resp_offset": 2097152, "shm_bytes": 4194304, "shm_transport": "memfd", "slot_payload_cap": 2092992}}, "nil": {"fd_meta": [{"seals": 7, "size": 4194304}], "fds": 1, "resp": {"attached": true, "lease_generation": 5, "next_seq": 1, "ok": true, "req_offset": 4096, "resp_offset": 2097152, "shm_bytes": 4194304, "shm_transport": "memfd", "slot_payload_cap": 2092992}}, "string": {"fd_meta": [{"seals": 7, "size": 4194304}], "fds": 1, "resp": {"attached": true, "lease_generation": 6, "next_seq": 1, "ok": true, "req_offset": 4096, "resp_offset": 2097152, "shm_bytes": 4194304, "shm_transport": "memfd", "slot_payload_cap": 2092992}}, "u64max": {"fd_meta": [], "fds": 0, "resp": {"error": "invalid slot_id", "ok": false}}}
```

**Root cause (VERIFIED file:line):** `negotiate_shm` checks `if let Some(MsgValue::Uint(raw_slot)) = map_get(params, "slot_id")` (`main.rs:2642-2647`); any other msgpack type/negative Int falls into the `else` branch (`main.rs:2736`) which acquires the legacy global SHM lease and returns the 4 MiB memfd + MAC key. Auth still requires a valid Tier0+ token (`required_tier_strict` `negotiate_shm` is Tier0, `rbac.rs:550-553`), and slot ownership/wrong-token checks are otherwise fail-closed (`main.rs:2652-2682`). Impact: malformed request silently returns a *different* memory arena than requested; violates strict parameter validation / fail-closed semantics and can desynchronize a client expecting per-session isolation.

### K7-F04 (MED, reproduced) — Zero-length-frame burst causes 20x response amplification and unbounded write queue

**Repro:** one connection writes `N` identical 4-byte zero-length frames in one `sendall`, waits 150 ms without reading so responses queue, then reads all (`k7_ipc_fuzz.py` A10).

**Verbatim output excerpts (`/tmp/opencode/catsweep-k7-01/logs/groupA.out`):**

```json
{"alive": true, "elapsed_ms": 155.8, "err": null, "frames_recv": 1000, "frames_sent": 1000, "input_bytes": 4000, "probe": "A10_zero_burst_1000", "resp_bytes": 80000, "rss_after": 29944, "rss_before": 29936, "rss_queued": 29944, "rss_settled": 29944}
{"alive": true, "elapsed_ms": 196.7, "err": null, "frames_recv": 5000, "frames_sent": 5000, "input_bytes": 20000, "probe": "A10_zero_burst_5000", "resp_bytes": 400000, "rss_after": 30516, "rss_before": 29944, "rss_queued": 30516, "rss_settled": 30516}
```

**Root cause (VERIFIED file:line):** each zero-length frame is decoded as empty payload (`Truncated`), producing an ~80-byte framed `decode error: truncated messagepack frame` response (`main.rs:16208-16214` -> `err_response` `main.rs:1469-1476`). The event-loop drain loop consumes every complete frame in the 8 KiB read buffer and `push_back`s each response into `ClientConn.write_queue` (`main.rs:16145-16217`, fields `main.rs:15769-15777`) with no byte/frame cap; `flush_writes` is best-effort nonblocking (`main.rs:15793-15820`). `rss_queued` already includes the full queued responses before the client reads; growth is linear (~116 B RSS per 4-byte input frame; 5000 frames -> +572 kB RSS, 400,000 B response). DERIVED from linear scaling: a full 16 MiB buffer of 4-byte zero frames (~4.19M frames) would enqueue ~486 MB of response data in memory; this extrapolation was not executed (host safety). No crash/panic; daemon alive and responsive after the bounded bursts.

### K7-F05 (MED, source + bounded repro) — Slowloris: no per-client read timeout, client cap, or pre-parse buffer limit

**Repro:** 3 connections each send a 4-byte length `64` plus 4 partial payload bytes and hold open; separate valid ping measured. Source inspection confirms no privileged timeout/cap.

**Verbatim output excerpts (`/tmp/opencode/catsweep-k7-01/logs/groupA.out`):**

```json
{"fds_after": 18, "fds_before": 18, "held_conns": 3, "ping_ms": 0.12, "ping_ok": true, "probe": "A6b_slowloris_hold", "rss_kb": 29328}
{"probe": "A6b_after_close", "proc": {"alive": true, "fds": 15, "rss_kb": 29328, "threads": 8, "ticks": 19}}
```

Also `A4b_declared_longer_open` showed a connection declaring +50 bytes with no close is held pending with no timeout; concurrent ping `0.11 ms`. `A6_slow_drip` (109-byte frame, 10 ms/byte = 1.1 s) completed and returned `{"final_resp_ok": true, "rid": 99}` while concurrent pings stayed `<= 0.22 ms`.

**Root cause (VERIFIED file:line):** `serve_uds_with_stop` accepts every same-UID connection into `clients: Vec<ClientConn>` with no cap (`main.rs:16015,16095-16116`), sets nonblocking (`main.rs:16108`), and never sets a read/write timeout on accepted streams (only `#[cfg(test)] handle_client` sets 30 s at `main.rs:15571-15575`). `read_buf` is bounded at `MAX_FRAME_BYTES + 4` per client (`main.rs:16130-16135`) but there is no aggregate cap across clients and no timeout for partial headers/payloads. Bounded test shows 3 held connections = +3 daemon fds (`15 -> 18 -> 15` after close); each client can hold up to ~16 MiB buffer + unbounded write queue (F-04). Local same-UID DoS / fd/thread exhaustion vector.

### K7-F06 (MED, reproduced) — Pipelined requests on one connection are answered out of order

**Repro:** one connection writes frame 1 `oss_kinematic_ledger_list` (`request_id:101`) immediately followed by frame 2 `ping` (`request_id:102`) (`k7_ipc_fuzz.py` A7b). Both are valid, authenticated with bootstrap token.

**Verbatim output excerpt (`/tmp/opencode/catsweep-k7-01/logs/groupA.out`):**

```json
{"first_keys": ["status", "version"], "first_ok": true, "first_rid": 102, "probe": "A7b_heavy_then_ping_one_write", "second_keys": ["records"], "second_ok": true, "second_rid": 101}
```

By contrast two pings in one write preserved order: `{"oks":[true,true],"probe":"A7_two_pings_one_write","rids":[11,12]}`.

**Root cause (VERIFIED file:line):** `try_dispatch_inline_ping` is executed in the event-loop parse loop and pushes its response directly to `write_queue` (`main.rs:16164-16171`), while non-ping requests are queued to worker lanes (`main.rs:16173-16206`) and their responses are delivered later through `rx_done` (`main.rs:16224-16231`). A client without `request_id` correlation that pipelines frames (or expects strict FIFO) will bind the wrong response to the wrong request. Note responses echo `request_id` (`main.rs:15869-15871,16142-16144`), so correlation is possible if clients supply request IDs, but the wire contract does not state out-of-order delivery.

### K7-F07 (LOW-MED, reproduced) — `set_workspace_root` wrong type silently clears root and returns success

**Repro:** Tier 3 bootstrap token; `set_workspace_root` with `params.workspace_root` set to `null`, `1`, `[]`, `{}`, `true` (`k7_group_b_to_e.py` B6).

**Verbatim output excerpt (subset of raw `B6_field_type_matrix` line, `/tmp/opencode/catsweep-k7-02/logs/probe2.out`):**

```json
"set_workspace_root_types": {"array": {"ok": true}, "bool": {"ok": true}, "int": {"ok": true}, "map": {"ok": true}, "nonexistent": {"error": "invalid workspace_root: /tmp/opencode/catsweep-k7-02-nope", "ok": false}, "null": {"ok": true}, "root_slash": {"code": "POLICY_BLOCKED", "error": "WorkspaceNotSelected: '/' is too broad", "ok": false, "status": "POLICY_BLOCKED"}, "valid_temp_ws": {"ok": true}}
```

**Root cause (VERIFIED file:line):** handler uses `as_str(map_get(params, "workspace_root")).or_else(...).unwrap_or("")` (`main.rs:2791-2795`), then `if root_str.is_empty() { *active_workspace_root = None; return ok:true }` (`main.rs:2795-2798`). Thus wrong-type values are indistinguishable from "clear workspace root" and succeed. `"/"` is rejected fail-closed (`WorkspaceNotSelected`) and nonexistent path errors. Requires Tier 3 auth, so severity limited; still violates fail-closed type validation and can silently drop workspace confinement state for an operator/UI bug.

### K7-F08 (LOW, reproduced inconsistencies — type leniency, error schema, params fallback, duplicate keys)

**Reproduced items and verbatim excerpts:**

- Wrong-owner slot negotiation returns `ok:false` with `error` prefixed `POLICY_BLOCKED:` but **no `code` field**, unlike `policy_blocked_response` (`main.rs:2679-2681` uses `err_response` `main.rs:1469-1476`; standard response `main.rs:1880-1893`):
  ```json
  "wrong_token": {"error": "POLICY_BLOCKED: session_token does not own SHM slot", "ok": false}
  "free_slot_15": {"fd_meta": [], "fds": 0, "resp": {"error": "SHM slot not found", "ok": false}}
  "u64max": {"fd_meta": [], "fds": 0, "resp": {"error": "invalid slot_id", "ok": false}}
  ```
- Wrong-type `role` (int/null/array) silently defaults to `ReadOnlyObserver` tier 0; wrong-type `request_shm` silently becomes false; wrong-type `session_id` on `rde_session_close` returns `{"closed":false,"ok":true}` (no validation error):
  ```json
  "role_array": {"code": null, "error_prefix": "", "ok": true, "role": "ReadOnlyObserver", "tier": 0}
  "role_int": {"code": null, "error_prefix": "", "ok": true, "role": "ReadOnlyObserver", "tier": 0}
  "shm_str": {"ok": true, "shm_attached": false, "slot_id": null}
  "sid_int": {"closed": false, "ok": true}
  ```
- Missing or non-map `params` falls back to treating the root map as params (`main.rs:2036,2071-2074,15596-15599`). Observed in `k7_extra.py` X1:
  ```json
  {"ledger_no_params":{"error":"missing workspace_root","ok":false},"ledger_root_fields_no_params":{"ok":true,"records":"<len=0>","total_executions":0},"negotiate_no_params":{"lease_generation":1,"next_seq":1,"ok":true,"req_offset":4096,"resp_offset":2097152,"shm_bytes":4194304,"shm_transport":"memfd","slot_payload_cap":2092992},"open_session_root_fields_no_params":{"ok":true,"role":"ReadOnlyObserver","session_id":"94ade531efb125bf9ef7ebd9998d1f67","shm_attached":false,"shm_transport":"none","slot_id":null,"tier":0}}
  ```
  (The X1 `session_id` value is an identifier, not a token.)
- Duplicate MessagePack keys: `map_get` returns the **first** match (`main.rs:1437-1442`). Both auth and dispatch use the same helper, so internal behavior is self-consistent and fail-closed when the first token is bad. Observed B4:
  ```json
  "dup_method_ping_first": {"ok": true, "status": "ok"},
  "dup_method_tier3_first_T0": {"code": "POLICY_BLOCKED", "error": "POLICY_BLOCKED: actor 'k7-dupkeys' (Tier0Observe) denied 'rde_principal_list' (requires Tier3Commit)", "ok": false, "status": "POLICY_BLOCKED"},
  "dup_token_bad_first": {"code": "POLICY_BLOCKED", "error": "POLICY_BLOCKED: actor 'unknown' (Tier0Observe) denied 'ping' (requires Tier0Observe)", "ok": false, "status": "POLICY_BLOCKED"},
  "dup_token_good_first": {"ok": true, "status": "ok"}
  ```
  Risk: any external proxy/firewall using last-wins duplicate-key semantics disagrees with the kernel's first-wins; parser differential. No internal auth bypass found.
- `flight_checkpoint_save` non-array `pending_tasks` is ignored and the call succeeds (`main.rs:9634-9641`); during E3 the test sequence `pending_wrong_type` returned `{"ok":true}` (saved checkpoint `cp-1`), causing subsequent `cp_valid` to fail with `POLICY_BLOCKED: checkpoint ID already used`. `pending_nonstring` array entries are filtered to strings silently.

### K7-F09 (INFO/OBSERVATION) — Ring 1 auto-containment after 3 PolicyBlocked denials (Tier 0/1 only)

**Verbatim output excerpt (`/tmp/opencode/catsweep-k7-02/logs/probe2.out`):**

```json
{"probe": "C2b_ring1_containment", "results": {"T0_3_denials": [{"code": "POLICY_BLOCKED", "error_prefix": "POLICY_BLOCKED: actor 'k7-contain' (Tier0Observe) denied 'k7_unknown_0' (require", "ok": false}, {"code": "POLICY_BLOCKED", "error_prefix": "POLICY_BLOCKED: actor 'k7-contain' (Tier0Observe) denied 'k7_unknown_1' (require", "ok": false}, {"code": "POLICY_BLOCKED", "error_prefix": "POLICY_BLOCKED: actor 'k7-contain' (Tier0Observe) denied 'k7_unknown_2' (require", "ok": false}], "T0_ping_after": {"code": "POLICY_BLOCKED", "error": "POLICY_BLOCKED: actor 'unknown' (Tier0Observe) denied 'ping' (requires Tier0Observe)", "ok": false, "status": "POLICY_BLOCKED"}, "T2_4_denials": [{"code": "POLICY_BLOCKED", "ok": false}, {"code": "POLICY_BLOCKED", "ok": false}, {"code": "POLICY_BLOCKED", "ok": false}, {"code": "POLICY_BLOCKED", "ok": false}], "T2_ping_after": {"ok": true, "status": "ok"}}}
```

**Verified source:** `RING1_POLICY_BURST_THRESHOLD = 3`, window 60 s (`ring1_core.rs:46-47`); sentinel and callback (`ring1_core.rs:1375-1430`, `main.rs:653-671`); containment restricted to non-HumanOperator, tier <= Tier1 (`rbac.rs:1770-1805`). This is designed behavior; it means a low-tier client that generates 3 policy blocks is revoked and receives generic `actor 'unknown'` errors, while Tier 2/3 are immune. Needs explicit CDRM visibility/re-auth behavior; not a bypass.

### K7-F10 (INFO/OBSERVATION / SAFE) — SHM slot saturation and resource envelope

**Verbatim output excerpt (`/tmp/opencode/catsweep-k7-02/logs/probe2.out`):**

```json
{"probe": "D5_slot_saturation", "results": {"capacity": 16, "closed_ok": 17, "opened_sessions": 15, "overflow_resp": {"ok": true, "role": "ReadOnlyObserver", "session_id": "6b1b4b8da5383e27dc3c8b37e8d3e383", "shm_attached": false, "shm_transport": "none", "slot_id": null, "tier": 0}, "proc_after_close": {"alive": true, "fds": 15, "rss_kb": 32268, "threads": 8, "ticks": 33}, "proc_at_full": {"alive": true, "fds": 47, "rss_kb": 97680, "threads": 24, "ticks": 31}, "slots_active_after_close": 0, "slots_active_at_full": 16, "to_close": 17, "unattached_indices": []}}
```

**Verified behavior:** `MAX_SHM_SLOTS = 16` (`shm_mux.rs:17`); each slot is a 4 MiB zeroed sealed memfd (`shm_simd.rs:21-33`; `main.rs:2288-2336`). At 16 slots: fds `15 -> 47` (+32: 16 arena fds + 16 listener fds), threads `8 -> 24` (+16 slot listener threads), RSS `32,268 -> 97,680 kB` (+~64 MiB). The 17th `request_shm:true` session still opens with `shm_attached:false` / `slot_id:null` (graceful UDS fallback), and closing all 17 sessions restores 15 fds, 8 threads, ~32 MiB RSS, active slots 0 (no leak). `D6` repeated 50x negotiate: fds 15→15, RSS 32268→32296, all 50 with exactly 1 fd. `D7` abnormal close releases lease; next acquire succeeds. `D8` two negotiate frames in one write returns both ok + 2 fds total, no leak.

---

## 4. Verified Safe / Fail-Closed Behavior Matrix

Raw logs: `/tmp/opencode/catsweep-k7-01/logs/groupA.out`, `/tmp/opencode/catsweep-k7-02/logs/probe2.out`, `/tmp/opencode/catsweep-k7-03/logs/extra.out`.

### 4.1 Framing (A1-A12)

| Probe | Observed result | Status |
|---|---|---|
| A1 zero length + reuse | `resp0:{"error":"decode error: truncated messagepack frame","ok":false}`, followed ping ok, rid 7 | SAFE |
| A2/A3 truncated header/payload | connection clean EOF, no response, daemon alive; `["eof",0]` | SAFE |
| A4a/b declared longer than sent | with close: clean EOF; open: held pending, other ping ok `0.11 ms` | SAFE (timeout gap = F-05) |
| A4c declared shorter than payload | decode error `truncated messagepack frame`, leftover header triggered close | SAFE |
| A5 declared `u32::MAX`, `MAX+1` | connection EOF (`["eof",0]`), daemon alive; no allocation from declared length | SAFE |
| A6 slow drip 109 B at 10 ms/B | completes `ok:true`, rid 99; concurrent pings `<=0.22 ms` | SAFE |
| A6b 3 held partial conns | fds 15→18→15 after close; ping ok `0.12 ms` | SAFE bounded (F-05) |
| A7 two pings one write | rids `[11,12]`, both ok | SAFE |
| A7b heavy + ping one write | ping rid 102 before heavy rid 101 | F-06 |
| A8 half-close after frame | response delivered `{"ok":true,"status":"ok"}` | SAFE |
| A9 20 immediate close | fds 15→15, alive | SAFE |
| A10 zero burst | 20x response amplification, RSS linear growth | F-04 |
| A11 two 8 MiB pipelined frames | aggregate 16,777,430 B, 2 responses both ok; no aggregate drop observed | SAFE (no failure reproduced) |
| A12 50 malformed frames | 50 error responses, ping ok `0.25 ms`, alive | SAFE |

### 4.2 MessagePack (B1-B7)

| Probe | Observed result | Status |
|---|---|---|
| B1 unsupported tags | `0xc1`, ext8/16/32, fixext1/2/4/8/16, float32/64 all `decode error: unsupported messagepack tag: 0x..` | SAFE |
| B2 truncated payloads | empty, truncated fixmap/str/uint/array/map, map32/array32 `\xff\xff\xff\xff`, bin32 `\x7f\xff\xff\xff`, str32 `\xff\xff\xff\xff` all `truncated messagepack frame`, ~0.05-0.06 ms | SAFE |
| B3 nesting | arrays 63/64 accepted (reject as non-map), 65/66/200/1000 -> `messagepack nesting depth exceeds 64`; maps 64 accepted (missing method), 65 rejected | SAFE |
| B4 duplicate keys | first occurrence wins consistently (auth+dispatch); bad-first blocked, good-first accepted | F-08 observation |
| B5 wrong method/params/root/trailing/UTF-8 | method non-str -> `missing 'method' field`; params non-map -> fallback root, ping ok; non-map roots -> `request must be a MessagePack map`; trailing bytes -> `trailing bytes after root value`; invalid UTF-8 fixstr/str8 -> `invalid UTF-8 string in messagepack`; unknown methods (including empty, PING, space, NUL, unicode, quote/newline) -> `POLICY_BLOCKED` fail-closed | SAFE (F-01/F-08 caveats) |
| B6 field type matrix | `oss_kinematic_ledger_list` limits 0/1/64/u64max/i64max/neg1/string/bool/null/array/map -> all `ok:true records:0`; workspace_root wrong types -> `missing workspace_root`; nonexistent/NUL -> `IO_ERROR` safe; `rde_audit_log` limits 0/1/u64max/neg1/string/null -> events `[0,1,37,38,39,40]`, chain valid true, resp ≤ ~11 kB; `rde_session_open` requested_tier extremes (neg/-1, 4, 255, 256, 2^32, u64max, string/null/bool/array/map) all `POLICY_BLOCKED` (256 did not wrap); invalid role `Wizard` -> `POLICY_BLOCKED invalid actor role`; `set_workspace_root` wrong types -> F-07; session_token wrong types -> POLICY_BLOCKED | Mostly SAFE, F-07/F-08 |
| B7 audit JSONL pre-huge check | 108 lines / 39,468 bytes, all lines valid JSON with seq + entry_hash | SAFE |

Note: `rde_audit_log` returns the last `limit` events capped at `AUDIT_RING_CAPACITY`; limit=1 returned `events_len:1`, `resp_bytes:356`.

### 4.3 Auth, RBAC, and privilege boundaries (C1-C7)

| Probe | Observed result | Status |
|---|---|---|
| C1 token rejection | missing, empty, random 64-hex, `"x"`, leading space, trailing newline, truncated 63-char, uppercase replica -> all `code:"POLICY_BLOCKED"`, `ok:false` | SAFE |
| C2 low-tier matrix | T0 ReadOnlyObserver denied all 16 tested Tier1/2/3 methods; T1 NmiWorker denied all 13 Tier2/3; T2 VerifierNode denied all 10 Tier3; every response `POLICY_BLOCKED`, zero unintended allowances | SAFE |
| C3 delegation | T0/T1 `rde_session_open` denied (`requires Tier2Execute`); T2 minted T0/T1 ok, denied T2/T3/HumanOperator tier0; T2 `rde_session_revoke` denied; T0 self-revoke denied; bootstrap revoking `bootstrap-operator` -> `{"ok":true,"revoked":false}`, root still valid | SAFE |
| C4 revoked token | before ping `ok:true`; `rde_session_revoke` `{"ok":true,"revoked":true}`; after ping `POLICY_BLOCKED actor 'unknown'` | SAFE |
| C5 self-close | `{"ok":true,"closed":true}`, subsequent ping `POLICY_BLOCKED` | SAFE |
| C6 invalid principal auth | random/empty/int/null/64 KiB secret all `POLICY_BLOCKED: invalid or revoked principal_secret` (resp 158-164 B, no echo) | SAFE |
| C7 agent/kill-switch false flags | T0/T1/T2 `attach_agent allow_agents:false` and `mde_policy_kill_switch active:false` -> all `POLICY_BLOCKED requires Tier3Commit`, `policy_ws_after_denied=false`; T1 submit_agent_proposal false -> `code:"POLICY_BLOCKED"` (`unknown or expired NMI session: nmi-x`); T3 attach allow_agents false -> `ok:true, attached:true, allow_agents:false`; T3 attach allow_agents true with `WRIGHT_ENABLE_AGENTS=0` -> `allow_agents:false`; T3 kill switch active false on temp ws -> `ok:true, kill_switch_active:false`; string `"false"`, int `0`, missing active -> `error:"missing boolean 'active'"`; temp `.wright` created only after T3 call | SAFE |

### 4.4 SHM handshake (D1-D8)

| Probe | Observed result | Status |
|---|---|---|
| D1 no token | `POLICY_BLOCKED ... denied 'negotiate_shm'`, fds 0 | SAFE |
| D2 global lease | first `ok:true, attached:true, lease_generation:1`, fd `{size:4194304, seals:7}`; repeat same conn `ok:true, lease_generation:1, mac_key_changed:true, fd_count:1`; second concurrent conn `ok:false, attached:false, reason:"shm_lease_busy", fd_count:0`; owner close -> next conn `ok:true, lease_generation:2`, fd 4 MiB seals 7 | SAFE |
| D3 parallel 4 conns | `ok:1, busy:3`, alive, fds 15 | SAFE |
| D4 slot owner | T2 `rde_session_open request_shm:true` -> `ok:true, shm_attached:true, shm_transport:"memfd", slot_id:0`, fd `{4194304, seals 7}`; owner negotiate fixed `req_offset:4096, resp_offset:2097152, shm_bytes:4194304, slot_payload_cap:2092992`; extra `req_offset:-1/cap:u64max` ignored (fixed offsets) | SAFE |
| D4 wrong-owner slot | `{"error":"POLICY_BLOCKED: session_token does not own SHM slot","ok":false}`, fds 0 (missing `code` = F-08) | SAFE fail-closed |
| D4 malformed slot_id | non-Uint falls to global arena, ok true + 4 MiB fd | F-03 |
| D5 slot saturation | capacity 16, active 16, 17th gets `shm_attached:false`; close restores active 0/fds 15/threads 8/RSS 32 MiB | SAFE bounded (F-10) |
| D6 50x negotiate | all 50 ok + exactly 1 fd; fds 15→15; RSS 32268→32296; alive | SAFE |
| D7 abnormal close | `first_ok:true`, next attempt `ok:true, attached:true, next_fds:1` | SAFE |
| D8 two negotiate one write | both `ok:true`, each 1 fd, total 2; proc fds 15 | SAFE |

### 4.5 Parameter boundaries (E1-E5 + X1-X5)

| Probe | Observed result | Status |
|---|---|---|
| E1 ping 15 MiB junk | `ok:true, rid:"huge", elapsed_ms:26.5`, RSS 32296→48164→32812 kB, after ping `0.12 ms` alive | SAFE |
| E1 huge unknown method | 1 MiB/8 MiB reflect into response+audit; maxframe payload 16,777,216 B -> no response, audit +33,554,776 B, RSS +~87 MiB; final audit 52,639,626 B, chain_valid true | F-01 |
| E2 huge workspace_root 64 KiB / 1 MiB | tiny `IO_ERROR` (131/132 B response), `0.8/2.9 ms`, RSS unchanged; NUL path -> `IO_ERROR: file name contained an unexpected NUL byte` | SAFE |
| E3 flight boundary | missing/wrong-type ws -> `missing 'workspace_root'`; run_id int/empty/traversal/bad digest -> `INVALID_ARGUMENT`; nonexistent -> `NOT_FOUND`; checkpoint ids empty/129/traversal/control -> `INVALID_ARGUMENT`; owner_pid neg/2^32/u64max/string/null -> `invalid 'owner_pid'`; failover pid neg/u64max/string/null -> `invalid 'new_owner_pid'`; non-array pending_tasks ignored (`ok:true`, cp saved); files only `.wright/flight_recorder.*` inside temp ws | SAFE (leniency = F-08) |
| E4 maia_compile_verify | missing/wrong-type source -> `missing source`; empty -> `EMPTY_SOURCE`; valid -> `ok:true op_count:5 host_steps:5`; NUL -> `BAD_SYNTAX`; unicode valid -> ok; 5 KiB/1 MiB source -> `SOURCE_TOO_LARGE` (limit 4096); max_steps 0/u64max/neg/string -> clamped/default ok `host_steps:2`; caps u64max/neg/string -> ok; ≤1.1 ms, RSS delta 0 | SAFE |
| E5 huge label 256 KiB | `rde_session_open` -> `ok:true tier:0`, resp_bytes 303, RSS 242248→242972 kB; closed after | SAFE / observation |
| X1 missing params | ledger no params -> `missing workspace_root`; root fields with no params -> ledger ok, negotiate global lease ok, open_session ok | F-08 observation |
| X2 open_session offset params | `request_shm:true` with `req_offset:-1 cap:u64max` -> ok, slot0, fd 4194304 B; negotiate fixed offsets; after close fds 15, threads 8, RSS 30496 | SAFE |
| X3 invalid ping burst | 45,000 B -> 193,031 B responses; audit +355,930 B; valid ping delayed 9.24 ms; total 27.9 ms; alive | F-02 |
| X4 audit JSONL after burst | 1014 lines / 360,955 bytes all valid JSON | SAFE |

### 4.6 Global stability observations

- Daemon alive after every probe in all three runs; no panic lines in daemon stdout/stderr logs (`kerneld.out` only indexing line).
- No fd leak after connection churn, SHM negotiate 50x, SHM saturation/close, slot listeners: baseline fds 15 restored; threads 8 restored; `idle_ticks_delta: 0`.
- Audit chain integrity: `rde_audit_log` reported `chain_valid: true` after 1 MiB huge method (`E1_chain_after_1MiB`) and after max-frame huge method (`E_summary.after_huge.chain_valid:true`); JSONL parse validated before huge entries (108/1014 lines) — after max-frame event the audit line is ~33.5 MB and was not re-parsed in Python, only chain-validated by daemon; that is a CDRM recovery concern.
- No daemon crash, hang, or busy loop observed; but F-01/F-02/F-04/F-05 show local same-UID memory/disk/CPU/availability weaknesses that are bounded only by request size and the length of the client session.

---

## 5. CDRM Requirements and Deterministic Tests

These requirements are derived directly from the reproducible failures above and should be implemented in the unintegrated `frontier_cdr`/kernel hardening pass, then wired into `wright-ipc-test` (no tolerance weakening). Each test should run against a temp daemon exactly like this sweep (temp `XDG_RUNTIME_DIR`/`HOME`/DB/workspace, 0600 socket/token).

### CDRM-IPC-01 — Bound reflected method/error/audit payloads (addresses K7-F01)

- Requirement: enforce a hard max length for `method` strings before audit/record/response (e.g. reject >256 bytes with generic error that does not echo the method); truncate or hash method/detail in `AuditEvent` and `PolicyBlocked` Display; cap audit entry bytes and total audit ring bytes (not just 4096 event count); cap `rde_audit_log` per-event serialized bytes.
- Test T-IPC-01: send unknown method sizes `256 B`, `1 MiB`, `MAX_FRAME_BYTES`; assert response is a small bounded error (or clean POLICY_BLOCKED) with `resp_bytes <= 4096`, audit file delta `< 8 KiB`, daemon RSS delta `< 8 MiB`, audit chain remains valid, and client always receives either a response or explicit EOF within timeout. Assert `rde_audit_log` chain_valid true.

### CDRM-IPC-02 — Never silently drop an unencodable response (addresses K7-F01)

- Requirement: in worker completion (`main.rs:15862-15888`), if `encode_frame(&resp)` fails (`FrameTooLarge`), send a minimal bounded error frame (`RESPONSE_TOO_LARGE` / `INTERNAL_ENCODE_ERROR`) and/or close the connection; increment metric; never leave the caller waiting with an open connection and no response. Add request timeout and response-size guard.
- Test T-IPC-02: reproduce max-frame unknown method; assert client receives a bounded error or clean EOF within e.g. 1 s; no silent timeout; metric increments; disconnect does not leak worker/fd state; next `ping` succeeds.

### CDRM-IPC-03 — Bounded per-client queue/read-buffer/client count with timeouts (addresses K7-F04, K7-F05)

- Requirement: cap per-client `write_queue` bytes and total queued frames; when exceeded, either return bounded `BUSY_BACKPRESSURE`/close or pause parsing (apply backpressure); cap `clients` count and total buffered bytes; add idle/partial-frame read timeout (e.g. 5 s) on accepted UDS connections; enforce per-event-loop work budget (max frames parsed per poll iteration).
- Test T-IPC-03a: send 5000 zero-length frames in one write; assert daemon RSS growth bounded (e.g. <= 4 MiB), no unbounded response queue, daemon remains pingable, client gets either bounded responses or controlled backpressure/close; no crash.
- Test T-IPC-03b: open N+1 slowloris connections (bounded test cap) with partial frames; assert connections beyond cap/timeout are closed, daemon fds return to baseline, valid ping latency stays within gate, no partial-frame memory leak.
- Test T-IPC-03c: verify normal frames after the cap still work and backpressure clears.

### CDRM-IPC-04 — Deterministic per-connection ordering contract (addresses K7-F06)

- Requirement: either strictly preserve response order per UDS connection (e.g. ping inline response queued behind any earlier parsed request, or all requests go through an ordered per-client sequencer), or explicitly reject pipelining/re-assign `request_id` requirement and return an error for missing `request_id` when more than one frame is in flight. Document in protocol contract.
- Test T-IPC-04: write `[heavy request_id=101, ping request_id=102]` in one write; assert response order is `[101,102]` (strict FIFO) or documented reject; assert no response cross-talk; verify 2 pings preserve `[11,12]`.

### CDRM-IPC-05 — Strict SHM parameter and schema validation (addresses K7-F03, K7-F08)

- Requirement: if `slot_id` key present, require `MsgValue::Uint` (reject Int/negative/nil/string/array/map/bool with structured `INVALID_ARGUMENT`/`POLICY_BLOCKED` carrying `code`), never fall back to legacy global arena; validate any exposed offset/cap fields against fixed constants; return consistent `policy_blocked_response` schema (`ok:false, code, status, error`) for wrong-owner slot and auth/slot errors; reject wrong-type `role`/`request_shm`/`session_id`/`pending_tasks` rather than silent coercion; define duplicate-key policy (reject duplicate keys at decode or document canonical first-wins and reject conflicting duplicates); require per-method parameter schema rather than implicit root-as-params fallback.
- Tests T-IPC-05a: send `slot_id` types Int(-1)/nil/string/array/map/bool/u64max/free uint; assert `ok:false` with error/code, zero fds, no lease generation change, no global lease acquired.
- Tests T-IPC-05b: wrong-owner slot token -> `code:"POLICY_BLOCKED"`, `status`, error; missing token; wrong types for role/shm/sid/pending_tasks; missing/non-map params; duplicate method/token keys good-first/bad-first/bad-second -> documented deterministic result, no auth bypass.

### CDRM-IPC-06 — Strict state-mutating parameter validation (addresses K7-F07)

- Requirement: `set_workspace_root` must reject non-string `workspace_root` with explicit schema error; only explicit string `""` may clear root (or require explicit `clear:true`), never wrong types; audit both failure and success; similarly validate `rde_session_open` role/tier/tier_u64/no-wrap checks with explicit error schema.
- Test T-IPC-06: call `set_workspace_root` with null/int/array/map/bool/nonexistent/"/" under Tier3 token; assert `ok:false` error and active root unchanged; valid temp ws succeeds; clearing requires explicit documented input; audit records decision.

### CDRM-IPC-07 — Isolate/limit inline fast path and synchronous audit I/O (addresses K7-F02)

- Requirement: `try_dispatch_inline_ping` must not perform synchronous disk audit writes or unbounded work in the single event loop; enqueue audit/PolicyBlocked telemetry asynchronously/bounded, rate-limit invalid-token pings per connection/UID, or route all audit writes through a bounded writer; impose frame-per-iteration work budget.
- Test T-IPC-07: 1000 invalid-token pings in one write with concurrent valid ping; assert valid ping latency stays within gate (e.g. `< 2 ms`), audit file growth bounded per request, event-loop tick/work bounded, no panic; verify idle CPU stays 0 after burst. Repeat at 5000 bounded frames.
- Test T-IPC-07b: verify `ping` valid path remains atomic-only and fast, and no auth bypass occurs in inline path.

### CDRM-IPC-08 — SHM lease/slot lifecycle limits and resource accounting (addresses K7-F10 and validates D2-D8)

- Requirement: keep single-owner global lease and per-slot token ownership; enforce `MAX_SHM_SLOTS=16`; account and expose slot memory/fd/thread cost; document graceful UDS fallback at saturation; ensure close/revoke/abnormal disconnect releases leases/slots/listener threads and rotates MAC keys. Consider lazy allocation/smaller reservation or a configurable lower cap if memory budget matters (16 slots = ~64 MiB RSS).
- Tests T-IPC-08a: fill 16 slots + 17th fallback; assert active=16 capacity=16, 17th `shm_attached:false`, close all -> active=0, fds/threads/RSS return near baseline.
- Test T-IPC-08b: 50x repeated negotiate; parallel 4 connections -> exactly 1 lease owner, 3 busy; abnormal close -> next owner succeeds with generation increment and rotated MAC key; zero fd leaks.

### CDRM-IPC-09 — Ring 1 containment visibility and recovery (addresses K7-F09)

- Requirement: document and expose metric/audit for auto-containment after 3 PolicyBlocked denials within 60 s for Tier0/Tier1 non-human sessions; ensure clients receive explicit `SESSION_CONTAINED` / re-auth guidance (or at least audit/metrics distinguish containment from unknown token); verify Tier2/3 immunity and that root bootstrap cannot be revoked (already `revoked:false`).
- Test T-IPC-09: T0 session 3 unknown-method calls -> 4th ping blocked and audit contains `ring1_anomaly_contain`; T2 4 denials -> ping ok; bootstrap `rde_session_revoke bootstrap-operator` -> revoked false; recovery/new session mint works.

### CDRM-IPC-10 — Catastrophe classification, incident lifecycle, and recovery hooks

- Requirement: classify F-01/F-02/F-04/F-05 as `RESOURCE_EXHAUSTION` / `AVAILABILITY_DEGRADATION` incidents with metrics (`oversized_response_dropped_total`, `write_queue_bytes`, `clients_active`, `slowloris_timeouts_total`, `audit_bytes_written`, `audit_ring_bytes`, `event_loop_max_iteration_us`, `inline_ping_rejected_total`, `shm_slots_active`, `shm_lease_owner_fd`); trigger bounded self-protection (audit rotation/truncation marker, backpressure, fail-closed rejects) and expose incident evidence in sealed audit journal. On recovery/restart, verify audit chain validity and preserve pre-incident records; explicitly state hardware-gated limits (no fake TPM/remote DR claim).
- Test T-IPC-10a: simulated F-01 request sequence; CDRM detects audit/RSS threshold, emits incident, keeps daemon responsive; recovery path restores healthy audit ring/file and chain_valid true; no audit truncation without sealed marker.
- Test T-IPC-10b: scripted fault matrix combining F-02 + F-04 concurrently (bounded, <=4 connections) asserts classification, incident evidence, and no crash/hang; deterministic replay via saved scripts.
- Test T-IPC-10c: run all `k7_*.py` scenarios as a regression harness against temp daemon and assert PASS for safe matrix + explicit failure assertions for the fixed findings (fail-closed with bounded responses).

---

## 6. Notes on Scope Boundaries and Non-Findings

- No panic, process exit, deadlock, or fd leak was observed in the daemon across all probes; `idle_ticks_delta: 0`; `ping` remained fast outside the deliberate invalid-ping burst; all temp daemons exited cleanly on SIGTERM and removed socket/token files.
- All auth/privilege tests (T0/T1/T2 vs Tier3, revoked/closed tokens, invalid/random/malformed tokens, root revoke guard, agent/kill-switch false flags, wrong `requested_tier` including `256`/`u64::MAX`, invalid principal secrets) were fail-closed with `POLICY_BLOCKED` or explicit errors. No auth bypass or unsafe success was found. The only "unsafe success" style issues observed were type-lenient successes: malformed `slot_id` returning a different global SHM arena (K7-F03) and wrong-type `set_workspace_root` returning `ok:true` while clearing root (K7-F07).
- `shm_mac_key` was redacted from all report excerpts; token values were read only in memory and never printed to logs or report. Temp sandbox config/secrets were never copied out; raw logs remain in `/tmp/opencode/catsweep-k7-0{1,2,3}/logs/`.
- Bounds/derived extrapolations (16 MiB zero-frame → ~486 MB queue; 1000-frame invalid ping latency scaling) are marked DERIVED and were not executed beyond the stated bounded runs.
