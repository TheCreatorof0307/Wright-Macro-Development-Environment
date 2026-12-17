# Frontier-Model Reference Notes — Invariant-Level Remediation

Status: reference guidance supplied by M (2026-12-17) for the catastrophe remediation cycle.
Naming: the target system is **CDDRM — Catastrophe & Disaster Discovery, Recovery and Management System/s**; Discovery (sweep, deterministic simulation/fault-schedule discovery, invariant clusters, permanent regression seeds) is a first-class pillar alongside Recovery and Management. Any "CDRM" wording in sweep reports is an alias to be folded into CDDRM in `SYNTHESIS.md`.
Scope: Wright MDE only (`/home/kira0/wright-sde`). Institutional frontier guidance, not "THE FRONTIER" / "PUSHING THE FRONTIER" ceiling.
Constraints: do not unfreeze source edits until the 12-pod catastrophe sweep is complete and `docs/swarm/catastrophe/SYNTHESIS.md` is reviewed. No global `RULES.md`/`AGENTS.md` edits in this cycle; guardrails remain in `docs/swarm/MEGA_SWARM_CHECKLIST.md`.

## 1. Tier 0 invariant — No Silent Genesis + typed failure propagation

All Tier 0 findings reduce to treating unreadable/missing state as freshly initialized state and allowing callers to ignore persistence failures.

- Separate provisioning from runtime open. Never auto-create a genesis store (`seq=1`) or rotate `anchor.key` during normal startup/request handling. Require explicit operator provisioning (signed workspace manifest); missing/zeroed/truncated/failed-attach state at runtime enters **Quarantined / Break-Glass Mode** with `healthy: false, chain_valid: false`.
- Bind auxiliary stores (`principals.db`, `capabilities.db`, `mde_policy.*`, kill-switch latch, `cicd.db`) under the journal trust root (`anchor.key` + monotonic epoch/MAC envelope) so offline edits/moves fail verification rather than resetting kill switch or escalating tiers.
- Make `ok:true` structurally impossible on persistence failure: commit APIs return mutually exclusive `Result<CommitReceipt, HardError>`; no `{ok:true, ledger_error}` responses.
- Path/denylist: pin `.wright` once (`O_PATH | O_DIRECTORY | O_CLOEXEC`), resolve children with `openat2(RESOLVE_BENEATH | RESOLVE_NO_SYMLINKS | RESOLVE_NO_MAGICLINKS)` (or equivalent verified dirfd-relative open), and enforce denylist on opened fd/inode rather than path strings.

## 2. Tier 2 invariant — Pre-auth ceilings, EMFILE backoff, true Lane A isolation

- Enforce small unauth partial-frame buffer ceiling before allocation; reject unknown methods with static error code and zero payload echo; reject zero-length frames at parser; bound session count, kitty placements, completed-job eventfds with eviction/reaping.
- Eliminate EMFILE busy-spin: retain a spare FD or disarm listener readiness on `EMFILE`/`ENFILE` with bounded backoff.
- Give Lane A its own bounded high-priority queue/worker path with strict work budgets for lower lanes (PTY starvation under FastControl is unacceptable).
- Bind SHM slot leases to peer lifecycle (`EPOLLHUP`/`EPOLLRDHUP`/pidfd exit) so abrupt disconnect deterministically reclaims slots; generation-tag handles so concurrent reap cannot double-release.

## 3. Tier 1 invariant — Exclusive lifecycle ownership + bounded boot parsing

- Acquire non-blocking exclusive `flock(LOCK_EX | LOCK_NB)` on sibling `.lock` before any socket unlink/bind; lock failure exits cleanly "already running" instead of stealing the socket/orphaning the live daemon.
- Arm `PR_SET_PDEATHSIG` + closed-pipe parent-death monitor on spawned kerneld/Ring-1 children; reconcile live PTYs/exited jobs on reconnect so stale shell `#1` never lingers.
- Reject empty/relative `--socket` and invalid overrides synchronously; deterministic single config hierarchy (`--config` > `XDG_CONFIG_HOME` > `$HOME/.config`, no split-brain); fail closed on invalid `WRIGHT_KERNELD`; `fstat`/byte-cap config reads with fallible allocation to prevent `std::bad_alloc` aborts.

## 4. Tier 3 invariant — Active liveness heartbeat + deterministic rendering

- Kernel main loop bumps SHM monotonic heartbeat counter + timestamp every tick; UI flips to `STALLED/FROZEN` if heartbeat freezes past 2–3 intervals (catches `SIGSTOP`). Replace generic 30 s boot timeout with per-phase boot heartbeats/tight phase timeouts.
- Horizontal dock collapse guards, strict typed settings schema (no coercion), UAX #29 grapheme/width handling with DECSET Mode 2027 for CJK/combining/ZWJ emoji.

## 5. K6 integration watchpoints

- Concurrent attach/rotate/policy updates land in Tier 0 store ownership + signed atomic rename.
- Concurrent SHM slot allocation vs disconnect reap needs generation-tagged handles.
- Fold K6 findings directly into these invariant clusters; do not create one-off patches per symptom.

## 6. Governance promotion policy

Keep guardrails repo-local in `MEGA_SWARM_CHECKLIST.md` during remediation. Promote universal invariants (permanent regression seeds, separate verifier, no silent genesis) to global governance only after friction-free operation is demonstrated.
