#!/usr/bin/env python3
"""P3: PTY job_write/job_resize ordering, rapid resize+typing+output races."""
from __future__ import annotations

import json
import os
import re
import sys
import time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from k6_common import KernelSandbox, RpcClient


def read_all(cli: RpcClient, jid: int, off: int, wait_s: float = 0.0, want: bytes | None = None):
    buf = bytearray()
    end = time.time() + wait_s
    while True:
        r = cli.call("job_read", {"job_id": jid, "since_offset": off, "max_bytes": 262144}, timeout=3.0)
        if not r.get("ok"):
            return bytes(buf), off, r.get("error")
        raw = r.get("raw_data") or b""
        if isinstance(raw, str):
            raw = raw.encode()
        buf.extend(raw)
        off = r.get("next_offset", off)
        if want is not None and want in buf:
            break
        if not raw and time.time() >= end:
            break
        if raw and want is None and time.time() >= end:
            break
        time.sleep(0.01)
    return bytes(buf), off, None


def main():
    sb = KernelSandbox("p3pty").start()
    sb.make_workspace_files()
    rep = {"sandbox": sb.base}
    try:
        c = RpcClient(sb.sock, timeout=4.0)
        c.call("set_workspace_root", {"workspace_root": sb.ws})
        sp = c.call("job_spawn", {"shell_mode": True, "cwd": sb.ws, "cols": 100, "rows": 30}, timeout=6.0)
        if not sp.get("ok"):
            rep["spawn_error"] = {k: sp.get(k) for k in ("code", "error")}
            print(json.dumps(rep, indent=2))
            return
        jid = sp["job_id"]
        rep["job_id"] = jid
        off = 0
        buf, off, err = read_all(c, jid, off, wait_s=0.8)
        rep["initial_bytes"] = len(buf)

        # A. Ordered write/resize sequence (UI-like: one request at a time).
        markers = []
        off_saved = off
        ok_all = True
        resize_errs = []
        t0 = time.time()
        for i in range(12):
            cols = 40 + i * 5
            rows = 12 + (i % 4) * 3
            rr = c.call("job_resize", {"job_id": jid, "cols": cols, "rows": rows}, timeout=3.0)
            if not rr.get("ok"):
                resize_errs.append(rr.get("error"))
            m = f"K6SEQ{i:02d}"
            markers.append(m)
            wr = c.call("job_write", {"job_id": jid, "data": f"printf '{m}\\n'\n"}, timeout=3.0)
            if not wr.get("ok") or wr.get("bytes_written") != len(f"printf '{m}\\n'\n"):
                ok_all = False
            # Collect promptly
            chunk, off, rerr = read_all(c, jid, off, wait_s=0.15, want=m.encode())
            if rerr:
                ok_all = False
        # final size query
        final_cols, final_rows = 40 + 11 * 5, 12 + (11 % 4) * 3
        c.call("job_write", {"job_id": jid, "data": "echo K6SZ; stty size\n"}, timeout=3.0)
        tail, off, _ = read_all(c, jid, off, wait_s=0.8, want=b"K6SZ")
        time.sleep(0.1)
        tail2, off, _ = read_all(c, jid, off, wait_s=0.2)
        all_after = tail + tail2
        text_tail = all_after.decode(errors="replace")
        missing = [m for m in markers if m.encode() not in all_after and m.encode() not in buf]
        # Note: for chunks captured in earlier reads, marker presence check should cover all observed text.
        # Collect complete observed stream from stored pieces would be needed; simpler recheck markers via re-read from 0 at end.
        full = bytearray()
        o = 0
        while True:
            r = c.call("job_read", {"job_id": jid, "since_offset": o, "max_bytes": 262144}, timeout=3.0)
            raw = r.get("raw_data") or b""
            if isinstance(raw, str):
                raw = raw.encode()
            if not raw:
                break
            full.extend(raw)
            nxt = r.get("next_offset", o)
            if nxt <= o:
                break
            o = nxt
        full_text = full.decode(errors="replace")
        missing = [m for m in markers if m not in full_text]
        sz_match = re.findall(r"K6SZ\s*\r?\n\s*(\d+)\s+(\d+)", full_text)
        rep["ordered_sequence"] = {
            "markers": len(markers),
            "missing_markers": missing,
            "all_writes_full": ok_all,
            "resize_errors": resize_errs[:5],
            "expected_final_size": [final_rows, final_cols],
            "observed_stty_sizes": sz_match[-3:],
            "elapsed_s": round(time.time() - t0, 2),
            "ring_bytes": len(full),
        }

        # B. Pipelined resize storm on same socket: final request must be last resize.
        N = 60
        sent_rids = []
        for i in range(N):
            cols = 60 + (i % 45)
            rows = 15 + (i % 10)
            rid = c.send("job_resize", {"job_id": jid, "cols": cols, "rows": rows})
            sent_rids.append(rid)
        # Last request deliberately a distinctive size
        last_cols, last_rows = 133, 47
        last_rid = c.send("job_resize", {"job_id": jid, "cols": last_cols, "rows": last_rows})
        sent_rids.append(last_rid)
        resps = {}
        end = time.time() + 8.0
        while len(resps) < len(sent_rids) and time.time() < end:
            r = c.recv(timeout=2.0)
            rid = r.get("request_id")
            if rid in sent_rids:
                resps[rid] = r
        c.call("job_write", {"job_id": jid, "data": "echo K6RES; stty size\n"}, timeout=3.0)
        # Read tail from current offset
        tailb, off2, _ = read_all(c, jid, o, wait_s=1.0, want=b"K6RES")
        time.sleep(0.1)
        tailb2, off2, _ = read_all(c, jid, off2, wait_s=0.3)
        tail_text = (tailb + tailb2).decode(errors="replace")
        # Also find marker from full re-read
        full2 = bytearray()
        oo = 0
        # Only read from previous full length to avoid huge? Simpler full read may be large but capped ring 2MB; markers count modest.
        while True:
            r = c.call("job_read", {"job_id": jid, "since_offset": oo, "max_bytes": 262144}, timeout=3.0)
            raw = r.get("raw_data") or b""
            if isinstance(raw, str):
                raw = raw.encode()
            if not raw:
                break
            full2.extend(raw)
            nxt = r.get("next_offset", oo)
            if nxt <= oo:
                break
            oo = nxt
        full2_text = full2.decode(errors="replace")
        idx = full2_text.rfind("K6RES")
        sz = re.findall(r"K6RES\s*\r?\n\s*(\d+)\s+(\d+)", full2_text)
        rep["pipelined_resize_storm"] = {
            "requests": len(sent_rids),
            "responses": len(resps),
            "all_ok": all(r.get("ok") for r in resps.values()),
            "last_requested": [last_rows, last_cols],
            "observed_sizes": sz[-3:],
        }

        # C. Heavy PTY output + rapid resizes via a second client connection while typing.
        w = RpcClient(sb.sock, timeout=3.0, token=c.token)
        w.call("job_write", {"job_id": jid, "data": "seq 1 2000; echo K6FLOODDONE\n"}, timeout=3.0)
        r_errs = []
        t0 = time.time()
        for i in range(40):
            cols = 50 + (i % 70)
            rows = 18 + (i % 8)
            rr = w.call("job_resize", {"job_id": jid, "cols": cols, "rows": rows}, timeout=3.0)
            if not rr.get("ok"):
                r_errs.append(rr.get("error"))
            wr = w.call("job_write", {"job_id": jid, "data": f": K6F{i:02d}\n"}, timeout=3.0)
            if not wr.get("ok"):
                r_errs.append(wr.get("error"))
        # Drain output until K6FLOODDONE seen or timeout
        collected = bytearray()
        end = time.time() + 5.0
        st = 0
        while time.time() < end:
            r = c.call("job_read", {"job_id": jid, "since_offset": st, "max_bytes": 262144}, timeout=3.0)
            raw = r.get("raw_data") or b""
            if isinstance(raw, str):
                raw = raw.encode()
            if raw:
                collected.extend(raw)
            nst = r.get("next_offset", st)
            if b"K6FLOODDONE" in collected or nst <= st:
                break
            st = nst
            time.sleep(0.01)
        # verify sentinel line + no token commands lost (grep prompt echo may interleave)
        rep["concurrent_output_resize"] = {
            "resize_write_errors": r_errs[:5],
            "collected_bytes": len(collected),
            "flood_done_seen": b"K6FLOODDONE" in collected,
            "seq_end_seen": b"2000" in collected,
            "elapsed_s": round(time.time() - t0, 2),
        }
        w.close()

        # Cleanup job and verify daemon health
        cr = c.call("job_cancel", {"job_id": jid, "force": True}, timeout=4.0)
        pp = c.call("ping", timeout=3.0)
        rep["cleanup"] = {"cancel_ok": cr.get("ok"), "ping_ok": pp.get("ok")}
        rep["daemon_alive"] = bool(sb.proc and sb.proc.poll() is None)
        rep["daemon_stderr_bytes"] = len(sb.read_err())
        c.close()
    finally:
        sb.stop()
    print(json.dumps(rep, indent=2, sort_keys=True))


if __name__ == "__main__":
    main()
