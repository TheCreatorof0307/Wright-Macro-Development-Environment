# UT2 Report — M1 UI Regression Tests: `kernel_client`

## Follow-up compile fixes (11 clang++ errors in `m1_cmake_resume5.log`)

Test-only edits inside `#ifdef WRIGHT_IPC_TEST_MAIN`; no assertions weakened and no production changes.

1. `makeF7SealedArena` (~11566): fully qualified `wright::ipc::ShmGlobalHeader`, `wright::ipc::kShmMagic`, `wright::ipc::kShmVersion` because the helper is outside `wright::ipc` in the global anonymous namespace. Fixes 4 errors.
2. `testF7ClientAttachShmFdPreservesWorkingChannel` (~11840/11856): changed `const auto before/after = findShm(&cli)` to mutable `auto` so the retained cleanup `before.reset(); after.reset();` compiles. Fixes 2 errors.
3. `f7EintrHandler` (~11954): replaced deprecated C++20 `++gF7EintrSignals` on `volatile std::sig_atomic_t` with `gF7EintrSignals = gF7EintrSignals + 1;`. Fixes 1 error.
4. `testF7UdsEintrRetry` (~11993-11999): renamed local `signals` to `signalCount` to avoid collision with Qt's `signals` macro. Fixes 4 errors.

5. `testF7UdsEintrRetry` (follow-up, verified `signals=0`): fixed `it_interval`/`it_value` from 1,000,000 us (1 s, slower than the 25 ms server delay) to 1000 us (1 ms) to match the documented SIGALRM storm. Added an RAII `SigAlarmRestore` guard that restores the old `SIGALRM` handler and disables `ITIMER_REAL` on every return path (explicitly stopped before `srv.finish()`). Also added a `setitimer` failure check. The `signalCount > 0` and response assertions are unchanged.

Static source inspection only per pod constraint; no build, test, or git writes performed. `git diff --check` clean.


Date: 2026-12-17
Pod: UT2
Owned file edited: `ui/src/kernel_client.cpp` (test-only, inside `#ifdef WRIGHT_IPC_TEST_MAIN`; no production path changes)
Report: `docs/swarm/waves/M1/reports/UT2.md`

## Summary

Added deterministic regression tests for the F7 (`C2-07/10/20/22/23/24`) fixes using only existing APIs and anonymous-namespace seams (`ShmChannel`, `findShm`, `encodeFrame`, `M10aSandbox`). No new network egress: the UDS framing tests bind local `AF_UNIX` sockets inside `/tmp/wright-m10a-*` sandboxes.

## Added tests and assertions

1. `testF7ShmAttachFdValidationPreservesOldChannel` (C2-24, no daemon)
   - Arms a valid sealed memfd arena, then attempts replacement with unsealed `/dev/null`, size-mismatched sealed arena, header-offset-mismatched arena, and negative fd.
   - Asserts every failure returns false, closes the incoming fd (`fcntl(F_GETFD)` EBADF), and preserves `ch.fd`, `ch.ptr`, mapping state, and old fd size.
   - Asserts a valid replacement swaps fd/map atomically, resets `nextSeq`, closes the old fd, and `closeChannel()` releases the new fd/mapping.

2. `testF7ClientAttachShmFdPreservesWorkingChannel` (C2-24 public API, no daemon)
   - Attaches a valid memfd via `attachShmFd`, records `findShm(&cli)` fd/ptr.
   - Invalid replacement (`/dev/null` fd) returns false, closes incoming fd, and leaves the old channel mapped.
   - Negative fd returns false without damage; `disconnectFromKernel()` detaches and closes the channel fd.

3. `testF7UdsCoalescedTrailingFramePreserved` (C2-10, local fake UDS server)
   - A forked local server sends the `negotiate_shm` response frame and a `ping` response frame coalesced in one write.
   - Asserts `connectToKernel(..., negotiateShm=true)` completes the UDS fallback and the following `ping()` parses `ok/status/version/indexed_tools=200` from the preserved trailing frame.

4. `testF7UdsCtruncFailsClosed` (C2-20, local fake UDS server)
   - Server sends a response with 16 `SCM_RIGHTS` fds in one `sendmsg`, overflowing the client's 64-byte control buffer to force `MSG_CTRUNC`.
   - Asserts `connectToKernel` returns false, client not connected, `lastError()` contains `MSG_CTRUNC`, and `/proc/self/fd` count does not grow (received fds closed, socket aborted, framing guard fired).

5. `testF7UdsEintrRetry` (C2-22, local fake UDS server)
   - Installs a 1 ms `SIGALRM` interval timer (`sa_flags = 0`, no `SA_RESTART`) across a 25 ms server-delayed coalesced response; restores signal handler/timer afterward.
   - Asserts negotiation + ping succeed despite delivered signals (`signals > 0`), exercising `poll`/`recvmsg` EINTR retry paths.

6. `runF7CancelAllDoubleCountGuard` (C2-23, live `--socket` daemon)
   - Idle `cancelAllAsyncRpc()` twice returns 0.
   - Enqueues 12 async pings; first cancel count <= 12, immediate second and third cancels return 0, pending count is 0, and every task gets exactly one callback (`cancelled + ok == 12`, no other failures).
   - In-flight probe waits until worker pops the task (`pendingAsyncRpcCount() == 0`), cancels twice: first <= 1, second == 0, probe gets exactly one callback.

7. `runF7RdeShmSlotLifecycle` (C2-07, live `--socket` daemon)
   - Opens a T3 `HumanOperator` session with slot attach: asserts `isShmAttached()` and `transportLabel() == "SHM"`; `rdeSessionClose(sessionId)` detaches and label becomes `"UDS"`.
   - Second client: open slot, close an unrelated session id and assert attached channel is preserved; `rdeSessionRevoke(sessionId)` detaches and label becomes `"UDS"`.
   - UDS-only client (`negotiateShm=false`): invalid `attachShmFd` fails, closes incoming fd, leaves `isShmAttached()==false`, `transportLabel()=="UDS"`, and ping succeeds on UDS fallback.

## Wiring

- Test-only includes added at start of `#ifdef WRIGHT_IPC_TEST_MAIN`: `<csignal>`, `<signal.h>`, `<sys/time.h>`.
- Added helpers/functions are inside the existing test anonymous namespace; main invokes the five daemon-free tests after `runH11SameUidCannotMapArena()`, `runF7CancelAllDoubleCountGuard` after `runAsyncCancelContractTest`, and `runF7RdeShmSlotLifecycle` after `testH4ShmTimeoutNoHang`.

## Verification status

Static source review only per pod constraint; no clang/cmake/g++ invocation, no build, no test execution, no git writes.

Compile-risk notes:
- New tests rely on anonymous-namespace `ShmChannel`/`findShm` visibility within the same translation unit; guaranteed by placement in the existing test block before `main`.
- Local fake server uses `fork` + raw `AF_UNIX` syscalls; child uses only syscalls/pre-fork `QByteArray` data and `_exit`.
- `testF7UdsEintrRetry` intentionally delivers `SIGALRM` every 1 ms for ~25 ms; slight timing variance is tolerated because assertions only require success and `signals > 0`.
- `testF7UdsCtruncFailsClosed` fd count uses `/proc/self/fd` equality (after <= before) and assumes no other threads open fds during that test; it runs before any worker threads are created.
- `runF7RdeShmSlotLifecycle` expects live daemon support for T3 `rde_session_open/close/revoke` and bootstrap auth for `ping` on a fresh UDS connection (existing F9 tests exercise the same RPCs).

## Coordinator commands

```bash
cd /home/kira0/wright-sde
clang++ -std=c++20 -fsyntax-only -Wall -Wextra -Werror $(pkg-config --cflags Qt6Core Qt6Network) -Iui/src -Iinclude -I/usr/include ui/src/kernel_client.cpp
clang++ -std=c++20 -fsyntax-only -Wall -Wextra -Werror -DWRIGHT_IPC_TEST_MAIN=1 $(pkg-config --cflags Qt6Core Qt6Network) -Iui/src -Iinclude -I/usr/include ui/src/kernel_client.cpp
g++ -std=c++20 -fsyntax-only -Wall -Wextra -Werror -DWRIGHT_IPC_TEST_MAIN=1 $(pkg-config --cflags Qt6Core Qt6Network) -Iui/src -Iinclude -I/usr/include ui/src/kernel_client.cpp
# build target wright-ipc-test, then run against a live test daemon socket:
./build/wright-ipc-test --socket <kernel-test.sock>
git diff --stat -- ui/src/kernel_client.cpp
```
