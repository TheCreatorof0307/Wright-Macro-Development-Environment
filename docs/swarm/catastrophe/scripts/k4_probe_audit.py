#!/usr/bin/env python3
"""K4 Probe 3e: audit journal growth, RW-limit partial line, silent attach failure on huge line."""
import os
import sys
import time

sys.path.insert(0, os.path.dirname(__file__))
from k4_common import *  # noqa: F401,F403


def audit_path(paths):
    return paths["sock"] + ".audit.jsonl"


def count_lines(path):
    n = 0
    last = b""
    with open(path, "rb") as f:
        for line in f:
            n += 1
            last = line
    return n, last


def invalid_ping(conn, method="ping", rid=1, timeout=5.0):
    return rpc(conn, "invalid-token", method, {}, request_id=rid, timeout=timeout)


def part_fsize_audit():
    paths = make_sandbox("audit-fsize")
    fsize = 65536
    proc, token = start_kerneld(paths, fsize=fsize, ignore_xfsz=True)
    ap = audit_path(paths)
    print(f"\n=== audit under RLIMIT_FSIZE={fsize} ignore_xfsz=True ready={bool(token)} stats={proc_stats(proc)} ===", flush=True)
    print("startup_stderr=" + tail_file(paths["stderr"], 300).replace("\n", "\\n"), flush=True)
    if not token:
        stop_proc(proc)
        return
    ctl = connect(paths["sock"], timeout=5.0)
    failed_at = None
    for i in range(1, 500):
        try:
            r = invalid_ping(ctl, rid=i)
        except Exception as e:  # noqa: BLE001
            print(f"invalid_ping#{i} EXC {type(e).__name__}: {e}", flush=True)
            break
        if i % 20 == 0 or i > 145:
            size = os.path.getsize(ap) if os.path.exists(ap) else -1
            print(f"i={i} ok={r.get('ok')} file_size={size} stderr_has_fail={'audit journal write failed' in open(paths['stderr'], errors='replace').read()}", flush=True)
        err_txt = open(paths["stderr"], errors="replace").read()
        if "audit journal write failed" in err_txt:
            failed_at = i
            break
    print(f"first_failed_at_call={failed_at} file_size={os.path.getsize(ap) if os.path.exists(ap) else -1}", flush=True)
    nlines, last = count_lines(ap) if os.path.exists(ap) else (0, b"")
    raw = open(ap, "rb").read() if os.path.exists(ap) else b""
    print(f"lines={nlines} ends_with_newline={raw.endswith(b'\\n')} last_line_len={len(last)} last_80={last[-80:]!r}", flush=True)
    print("stderr_tail=" + tail_file(paths["stderr"], 600).replace("\n", "\\n"), flush=True)
    # In-memory audit view after failure
    rl = rpc(ctl, token, "rde_audit_log", {"limit": 3}, timeout=8.0)
    print(f"live_audit_log ok={rl.get('ok')} chain_valid={rl.get('chain_valid')} policy_blocked_total={rl.get('policy_blocked_total')} events={len(rl.get('events', []))}", flush=True)
    ctl.close()
    stop_proc(proc)

    # Restart with normal limits on the same (possibly partial) audit journal.
    p2 = dict(paths)
    p2["sock"] = os.path.join(paths["run"], "wright-sde-restart.sock")
    p2["token"] = p2["sock"] + ".token"
    p2["stdout"] = os.path.join(paths["base"], "kerneld2.out")
    p2["stderr"] = os.path.join(paths["base"], "kerneld2.err")
    ap2 = audit_path(p2)
    # NOTE: new socket name means new audit path; copy the partial journal to the new path.
    if os.path.exists(ap):
        import shutil

        shutil.copyfile(ap, ap2)
    t0 = time.time()
    proc2, token2 = start_kerneld(p2)
    print(f"restart_ready={bool(token2)} startup_s={time.time()-t0:.3f} stats={proc_stats(proc2)}", flush=True)
    if token2:
        c2 = connect(p2["sock"], timeout=5.0)
        rl2 = rpc(c2, token2, "rde_audit_log", {"limit": 3}, timeout=8.0)
        print(f"restart_audit_log ok={rl2.get('ok')} chain_valid={rl2.get('chain_valid')} policy_blocked_total={rl2.get('policy_blocked_total')} first_seq={rl2.get('events',[{}])[0].get('seq') if rl2.get('events') else None}", flush=True)
        before = os.path.getsize(ap2)
        for i in range(1, 5):
            invalid_ping(c2, rid=1000 + i)
        after = os.path.getsize(ap2)
        print(f"restart_after_4_blocked_events audit_size_before={before} after={after} stderr_tail={tail_file(p2['stderr'], 400).replace(chr(10),'\\n')!r}", flush=True)
        c2.close()
    stop_proc(proc2)


def part_scale_audit(n=10000):
    paths = make_sandbox("audit-scale")
    proc, token = start_kerneld(paths)
    ap = audit_path(paths)
    print(f"\n=== audit growth scale n={n} ready={bool(token)} stats={proc_stats(proc)} ===", flush=True)
    ctl = connect(paths["sock"], timeout=5.0)
    t0 = time.time()
    for i in range(1, n + 1):
        invalid_ping(ctl, rid=i)
    dt = time.time() - t0
    size = os.path.getsize(ap)
    print(f"generated={n} dt={dt:.2f}s audit_bytes={size} bytes_per_event={size/max(1,n):.1f}", flush=True)
    rl = rpc(ctl, token, "rde_audit_log", {"limit": 4096}, timeout=15.0)
    evs = rl.get("events", []) if isinstance(rl, dict) else []
    print(f"live_audit_log ok={rl.get('ok')} events={len(evs)} chain_valid={rl.get('chain_valid')} policy_blocked_total={rl.get('policy_blocked_total')} first_seq={evs[0].get('seq') if evs else None} last_seq={evs[-1].get('seq') if evs else None}", flush=True)
    ctl.close()
    stop_proc(proc)
    # Restart and measure replay startup time.
    p2 = dict(paths)
    p2["sock"] = os.path.join(paths["run"], "wright-sde-restart.sock")
    p2["token"] = p2["sock"] + ".token"
    p2["stdout"] = os.path.join(paths["base"], "kerneld2.out")
    p2["stderr"] = os.path.join(paths["base"], "kerneld2.err")
    ap2 = audit_path(p2)
    import shutil

    shutil.copyfile(ap, ap2)
    t0 = time.time()
    proc2, token2 = start_kerneld(p2, ready_timeout=30.0)
    dt2 = time.time() - t0
    print(f"restart_ready={bool(token2)} startup_s={dt2:.3f} stats={proc_stats(proc2)}", flush=True)
    if token2:
        c2 = connect(p2["sock"], timeout=5.0)
        rl2 = rpc(c2, token2, "rde_audit_log", {"limit": 1}, timeout=20.0)
        evs = rl2.get("events", [])
        print(f"restart_audit_log ok={rl2.get('ok')} chain_valid={rl2.get('chain_valid')} policy_blocked_total={rl2.get('policy_blocked_total')} last_seq={evs[-1].get('seq') if evs else None} events={len(evs)}", flush=True)
        c2.close()
    stop_proc(proc2)


def part_huge_line():
    paths = make_sandbox("audit-hugeline")
    ap = audit_path(paths)
    mib = 64
    with open(ap, "wb") as f:
        chunk = b"A" * (1024 * 1024)
        for _ in range(mib):
            f.write(chunk)
    print(f"\n=== audit huge single line {mib}MiB ready check ===", flush=True)
    t0 = time.time()
    proc, token = start_kerneld(paths, ready_timeout=30.0)
    dt = time.time() - t0
    print(f"ready={bool(token)} startup_s={dt:.3f} stats={proc_stats(proc)} stderr={tail_file(paths['stderr'], 500).replace(chr(10),'\\n')!r}", flush=True)
    if token:
        ctl = connect(paths["sock"], timeout=5.0)
        rl = rpc(ctl, token, "rde_audit_log", {"limit": 5}, timeout=8.0)
        print(f"initial_audit_log ok={rl.get('ok')} chain_valid={rl.get('chain_valid')} policy_blocked_total={rl.get('policy_blocked_total')}", flush=True)
        before = os.path.getsize(ap)
        for i in range(1, 4):
            invalid_ping(ctl, rid=i)
        after = os.path.getsize(ap)
        rl2 = rpc(ctl, token, "rde_audit_log", {"limit": 5}, timeout=8.0)
        print(f"after_3_events audit_size_before={before} after={after} chain_valid={rl2.get('chain_valid')} policy_blocked_total={rl2.get('policy_blocked_total')}", flush=True)
        ctl.close()
    stop_proc(proc)


def main():
    part_fsize_audit()
    part_scale_audit(10000)
    part_huge_line()
    return 0


if __name__ == "__main__":
    sys.exit(main())
