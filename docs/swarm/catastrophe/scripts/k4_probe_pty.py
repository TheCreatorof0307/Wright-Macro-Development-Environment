#!/usr/bin/env python3
"""K4 Probe 4b: PTY/shell output floods through temp kerneld job_spawn/shell_spawn."""
import os
import sys
import time

sys.path.insert(0, os.path.dirname(__file__))
from k4_common import *  # noqa: F401,F403


def drain_until(conn, token, job_id, marker: bytes, since=0, timeout=25.0, max_bytes=262144):
    deadline = time.time() + timeout
    total_read = 0
    out = bytearray()
    last = {}
    max_seen_len = 0
    while time.time() < deadline:
        r = rpc(conn, token, "job_read", {"job_id": job_id, "since_offset": since, "max_bytes": max_bytes}, timeout=10.0)
        if not r.get("ok"):
            return {"error": r, "read": total_read, "last": last}
        last = r
        data = r.get("raw_data") or b""
        if isinstance(data, str):
            data = data.encode("utf-8", "replace")
        max_seen_len = max(max_seen_len, len(data))
        if data:
            total_read += len(data)
            out.extend(data)
            if len(out) > 4 * 1024 * 1024:
                del out[: len(out) - 4 * 1024 * 1024]
            since = r.get("next_offset", since)
            if marker in out:
                return {"marker": True, "read": total_read, "since": since, "last": last, "max_chunk": max_seen_len}
        if b"MARK_" in out and marker in out:
            break
        if marker in out:
            return {"marker": True, "read": total_read, "since": since, "last": last, "max_chunk": max_seen_len}
        time.sleep(0.005 if data else 0.02)
    return {"marker": marker in out, "timeout": True, "read": total_read, "since": since, "last": last, "max_chunk": max_seen_len}


def main():
    paths = make_sandbox("ptyflood")
    proc, token = start_kerneld(paths)
    print(f"ready={bool(token)} stats={proc_stats(proc)}", flush=True)
    ctl = connect(paths["sock"], timeout=5.0)
    r = rpc(ctl, token, "shell_spawn", {"cols": 100, "rows": 30, "cwd": paths["ws"]}, timeout=5.0)
    print("shell_spawn:", short(r, 300), "stats=" + str(proc_stats(proc)), flush=True)
    if not r.get("ok"):
        stop_proc(proc)
        return 1
    jid = r["job_id"]
    # Test job_write cap > 64 KiB
    big_in = "A" * 100000
    rw = rpc(ctl, token, "job_write", {"job_id": jid, "data": big_in}, timeout=5.0)
    print("job_write_100KB:", short(rw, 300), flush=True)
    rw2 = rpc(ctl, token, "job_write", {"job_id": jid, "data": "echo READY_$((1+1))\n"}, timeout=5.0)
    print("job_write_small:", short(rw2, 200), flush=True)
    time.sleep(0.3)
    init = rpc(ctl, token, "job_read", {"job_id": jid, "since_offset": 0, "max_bytes": 262144}, timeout=5.0)
    print("initial_read:", short(init, 300), flush=True)
    since = init.get("next_offset", 0)

    # Test job_read max_bytes cap: ask for 4 GiB with buffered output available.
    time.sleep(0.2)
    capr = rpc(ctl, token, "job_read", {"job_id": jid, "since_offset": 0, "max_bytes": 4 * 1024 * 1024 * 1024}, timeout=5.0)
    print("job_read_max_4GiB_cap:", "ok=", capr.get("ok"), "data_len=", len(capr.get("raw_data") or b""),
          "total_buffered=", capr.get("stream_offset"), flush=True)
    if capr.get("ok"):
        since = capr.get("next_offset", since)

    # Sequential PTY floods 4 MiB / 20 MiB / 100 MiB.
    for mib in (4, 20, 100):
        marker = f"MARK_{mib}_9001".encode()
        cmd = f"head -c {mib * 1024 * 1024} /dev/zero | tr '\\0' 'x'; echo MARK_{mib}_$((9000+1))\n"
        t0 = time.time()
        r = rpc(ctl, token, "job_write", {"job_id": jid, "data": cmd}, timeout=5.0)
        if not r.get("ok"):
            print(f"mib={mib} write failed {short(r,200)}", flush=True)
            break
        res = drain_until(ctl, token, jid, marker, since=since, timeout=25.0 if mib == 100 else 12.0)
        dt = time.time() - t0
        last = res.get("last", {})
        since = last.get("next_offset", since)
        st = proc_stats(proc)
        print(
            f"PTY_FLOOD mib={mib} marker={res.get('marker')} timeout={res.get('timeout')} dt={dt:.3f}s "
            f"read={res.get('read')} max_chunk={res.get('max_chunk')} state={last.get('state')} "
            f"stream_offset={last.get('stream_offset')} head_offset={last.get('head_offset')} dropped={last.get('dropped_bytes')} "
            f"RSS={st.get('VmRSS')} VmSize={st.get('VmSize')} fds={st.get('fds')}",
            flush=True,
        )
        # Ping responsiveness right after flood
        p = rpc(ctl, token, "ping", timeout=3.0)
        print(f"  ping_after_ok={p.get('ok')} kernel_us={p.get('kernel_us')}", flush=True)

    # Concurrent flood: 4 shells each emitting 4 MiB simultaneously, check bounded rings.
    other = []
    for i in range(4):
        rr = rpc(ctl, token, "shell_spawn", {"cols": 100, "rows": 30, "cwd": paths["ws"]}, timeout=5.0)
        if rr.get("ok"):
            other.append(rr["job_id"])
            rpc(ctl, token, "job_write", {"job_id": rr["job_id"], "data": "head -c 4194304 /dev/zero | tr '\\0' 'y'; echo CONC_" + str(i) + "\n"}, timeout=5.0)
    print(f"concurrent_started={len(other)} stats={proc_stats(proc)}", flush=True)
    time.sleep(2.0)
    st = proc_stats(proc)
    print(f"concurrent_after_2s stats={st}", flush=True)
    for j in other + [jid]:
        rpc(ctl, token, "job_cancel", {"job_id": j, "force": True}, timeout=5.0)
    time.sleep(0.4)
    print("after_cancel stats=" + str(proc_stats(proc)), flush=True)
    ctl.close()
    print("stderr=" + tail_file(paths["stderr"], 800).replace("\n", "\\n"), flush=True)
    rc = stop_proc(proc)
    print(f"kerneld_exit={rc} sandbox={paths['base']}", flush=True)
    return 0


if __name__ == "__main__":
    sys.exit(main())
