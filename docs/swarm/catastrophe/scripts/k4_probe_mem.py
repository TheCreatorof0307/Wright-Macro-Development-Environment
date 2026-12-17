#!/usr/bin/env python3
"""K4 Probe 2: memory pressure (RLIMIT_AS), concurrent partial-frame buffering, large workspace."""
import os
import socket
import struct
import sys
import threading
import time

sys.path.insert(0, os.path.dirname(__file__))
from k4_common import *  # noqa: F401,F403


def call_try(conn, token, method, params, timeout=30.0):
    try:
        return rpc(conn, token, method, params, timeout=timeout)
    except Exception as e:  # noqa: BLE001
        return {"_exc": f"{type(e).__name__}: {e}"}


def case_startup_limits():
    for mb in (400, 480, 520, 560, 600):
        paths = make_sandbox(f"mem-start-{mb}")
        lim = mb * 1024 * 1024
        proc, token = start_kerneld(paths, as_limit=lim, ready_timeout=4.0)
        time.sleep(0.2)
        st = proc_stats(proc)
        err = tail_file(paths["stderr"], 1200)
        print(f"[startup AS={mb}MiB] ready={bool(token)} alive={st['alive']} rc={st['rc']} stats={st} stderr={err.strip()[:700]!r}", flush=True)
        stop_proc(proc)


def case_concurrent_huge_frames():
    # Normal limit first: measure RSS growth from 8 unauthenticated partial frames of 12 MiB each.
    paths = make_sandbox("mem-partial-normal")
    proc, token = start_kerneld(paths)
    print(f"\n=== partial frames normal limit ready={bool(token)} stats={proc_stats(proc)} ===", flush=True)
    conns = [connect(paths["sock"], timeout=5.0) for _ in range(8)]
    hdr = struct.pack(">I", 16 * 1024 * 1024)
    for c in conns:
        c.sendall(hdr)
    chunk = b"P" * (1024 * 1024)
    sent_total = 0
    t0 = time.time()
    for c in conns:
        for _ in range(12):
            c.sendall(chunk)
            sent_total += len(chunk)
    dt = time.time() - t0
    time.sleep(0.3)
    print(f"sent_bytes={sent_total} dt={dt:.3f}s stats={proc_stats(proc)}", flush=True)
    # Ping on separate connection while 8 partial buffers are held.
    t0 = time.time()
    try:
        s = connect(paths["sock"], timeout=1.0)
        r = rpc(s, token, "ping", timeout=2.0)
        print(f"ping_while_partial_buffers held ok={r.get('ok')} dt={time.time()-t0:.3f}s", flush=True)
        s.close()
    except Exception as e:  # noqa: BLE001
        print(f"ping_while_partial_buffers EXC {type(e).__name__}: {e}", flush=True)
    for c in conns:
        try:
            c.close()
        except OSError:
            pass
    time.sleep(0.5)
    print(f"after_close stats={proc_stats(proc)}", flush=True)
    stop_proc(proc)

    # Under AS limit 600 MiB: 6 partial frames x 12 MiB should exceed headroom and abort.
    paths2 = make_sandbox("mem-partial-600")
    lim = 600 * 1024 * 1024
    proc2, token2 = start_kerneld(paths2, as_limit=lim)
    print(f"\n=== partial frames AS=600MiB ready={bool(token2)} stats={proc_stats(proc2)} ===", flush=True)
    if token2:
        conns = [connect(paths2["sock"], timeout=5.0) for _ in range(6)]
        hdr = struct.pack(">I", 16 * 1024 * 1024)
        for c in conns:
            c.sendall(hdr)
        chunk = b"Q" * (1024 * 1024)
        errs = []
        for idx, c in enumerate(conns):
            try:
                for _ in range(12):
                    c.sendall(chunk)
            except Exception as e:  # noqa: BLE001
                errs.append(f"conn{idx}:{type(e).__name__}:{e}")
                break
            st = proc_stats(proc2)
            if not st["alive"] or st["rc"] is not None:
                print(f"process exited while streaming conn{idx}: {st}", flush=True)
                break
        time.sleep(0.3)
        st = proc_stats(proc2)
        print(f"stream_result errs={errs[:3]} alive={st['alive']} rc={st['rc']} stderr={tail_file(paths2['stderr'], 1000).strip()[:700]!r}", flush=True)
        for c in conns:
            try:
                c.close()
            except OSError:
                pass
    stop_proc(proc2)


def case_single_exact_frame_under_limit():
    # Single 16 MiB valid frame under tight AS limit 550 MiB (baseline VmSize ~515 MiB).
    paths = make_sandbox("mem-frame-550")
    lim = 550 * 1024 * 1024
    proc, token = start_kerneld(paths, as_limit=lim)
    print(f"\n=== single huge RPC frame AS=550MiB ready={bool(token)} stats={proc_stats(proc)} ===", flush=True)
    if not token:
        print("startup stderr=" + tail_file(paths["stderr"], 900).strip()[:700], flush=True)
        stop_proc(proc)
        return
    base = {"method": "ping", "session_token": token, "request_id": 1}
    probe_pad = "A" * 200000
    pad_len = 200000 + ((16 * 1024 * 1024) - len(pack_frame({**base, "pad": probe_pad})))
    framed = pack_frame({**base, "pad": "A" * pad_len})
    print(f"frame_len={len(framed)}", flush=True)
    results = []
    for idx in range(3):
        try:
            s = connect(paths["sock"], timeout=4.0)
            s.sendall(framed)
            r = recv_frame(s)
            results.append(f"#{idx}:ok={r.get('ok')}")
            s.close()
        except Exception as e:  # noqa: BLE001
            results.append(f"#{idx}:EXC {type(e).__name__}:{e}")
        st = proc_stats(proc)
        print(f"after_frame#{idx} results={results[-1]} stats={st}", flush=True)
        if not st["alive"] or st["rc"] is not None:
            break
    time.sleep(0.2)
    print(f"final alive={proc_stats(proc)} stderr={tail_file(paths['stderr'], 1000).strip()[:700]!r}", flush=True)
    stop_proc(proc)


def case_large_workspace():
    paths = make_sandbox("mem-ws")
    ws = paths["ws"]
    # 500 small source files (~4 KB each) + some subdirs
    for d in range(10):
        sub = os.path.join(ws, f"pkg{d}")
        os.makedirs(sub, exist_ok=True)
        for i in range(50):
            p = os.path.join(sub, f"mod{i}.py")
            with open(p, "w") as f:
                f.write(f"def func_{d}_{i}(x):\n    return x + {i}\n")
                for line in range(60):
                    f.write(f"# filler line {line} {'x'*40}\n")
    print(f"\n=== large workspace files=500 ws={ws} ===", flush=True)
    proc, token = start_kerneld(paths)
    print(f"ready={bool(token)} stats={proc_stats(proc)}", flush=True)
    ctl = connect(paths["sock"], timeout=30.0)
    for method, params in [
        ("set_workspace_root", {"workspace_root": ws}),
        ("watch_workspace", {"repo_root": ws}),
        ("index_workspace_graph", {"workspace_root": ws}),
        ("index_workspace_graph", {"workspace_root": ws, "force": True}),
    ]:
        t0 = time.time()
        r = call_try(ctl, token, method, params, timeout=60.0)
        dt = time.time() - t0
        print(f"{method}: dt={dt:.3f}s resp={short(r, 350)} stats={proc_stats(proc)}", flush=True)
        if r.get("ok") is False and "index" in method:
            break
    ctl.close()
    print(f"stderr={tail_file(paths['stderr'], 600).strip()[:500]!r}", flush=True)
    stop_proc(proc)


def main():
    case_startup_limits()
    case_concurrent_huge_frames()
    case_single_exact_frame_under_limit()
    case_large_workspace()
    return 0


if __name__ == "__main__":
    sys.exit(main())
