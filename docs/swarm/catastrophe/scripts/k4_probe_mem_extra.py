#!/usr/bin/env python3
"""K4 Probe 2b: low startup RLIMIT_AS, 8 partial-frame OOM abort, huge audit line OOM abort."""
import os
import struct
import sys
import time

sys.path.insert(0, os.path.dirname(__file__))
from k4_common import *  # noqa: F401,F403


def main():
    for mb in (150, 200, 250, 300, 350):
        p = make_sandbox(f"mem-st-{mb}")
        proc, tok = start_kerneld(p, as_limit=mb * 1024 * 1024, ready_timeout=3.0)
        time.sleep(0.2)
        st = proc_stats(proc)
        print(f"[startup AS={mb}MiB] ready={bool(tok)} alive={st['alive']} rc={st['rc']} VmSize={st.get('VmSize')} RSS={st.get('VmRSS')} stderr={tail_file(p['stderr'], 300).strip()[:300]!r}", flush=True)
        stop_proc(proc)
    p = make_sandbox("mem-partial-600-8")
    proc, tok = start_kerneld(p, as_limit=600 * 1024 * 1024)
    print(f"\nAS=600 8 conns ready={bool(tok)} stats={proc_stats(proc)}", flush=True)
    conns = [connect(p["sock"], timeout=5.0) for _ in range(8)]
    hdr = struct.pack(">I", 16 * 1024 * 1024)
    for c in conns:
        c.sendall(hdr)
    chunk = b"R" * (1024 * 1024)
    for idx, c in enumerate(conns):
        try:
            for _ in range(12):
                c.sendall(chunk)
        except Exception as e:  # noqa: BLE001
            print(f"send EXC at conn {idx}: {type(e).__name__}: {e}", flush=True)
            break
        time.sleep(0.05)
        st = proc_stats(proc)
        if st["rc"] is not None or not st["alive"]:
            print(f"process died after conn {idx}: {st}", flush=True)
            break
    time.sleep(0.3)
    print("final", proc_stats(proc), "stderr=", repr(tail_file(p["stderr"], 800)[:600]), flush=True)
    for c in conns:
        try:
            c.close()
        except OSError:
            pass
    print("rc", stop_proc(proc), flush=True)

    p = make_sandbox("mem-audit-560")
    ap = p["sock"] + ".audit.jsonl"
    with open(ap, "wb") as f:
        ch = b"A" * (1024 * 1024)
        for _ in range(64):
            f.write(ch)
    proc, tok = start_kerneld(p, as_limit=560 * 1024 * 1024, ready_timeout=5.0)
    time.sleep(0.3)
    st = proc_stats(proc)
    print(f"\n[audit64MiB AS=560MiB] ready={bool(tok)} alive={st['alive']} rc={st['rc']} stderr={tail_file(p['stderr'], 800).strip()[:600]!r}", flush=True)
    stop_proc(proc)
    return 0


if __name__ == "__main__":
    sys.exit(main())
