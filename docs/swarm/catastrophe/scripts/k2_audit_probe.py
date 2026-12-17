#!/usr/bin/env python3
"""Pod K2 probe: persistent RBAC audit journal <sock>.audit.jsonl corruption."""
from __future__ import annotations

import json
import os
import shutil
import stat
from pathlib import Path

from k2_rpc import TempKernel

TIMING = {"kernel_us", "kernel_ns", "queue_wait_ns", "exec_ns"}


def compact(resp):
    return {k: v for k, v in resp.items() if k not in TIMING} if isinstance(resp, dict) else resp


def summarize_log(path: Path):
    if not path.exists():
        return {"exists": False}
    st = path.stat()
    out = {"exists": True, "size": st.st_size, "mode": oct(stat.S_IMODE(st.st_mode)), "lines": 0,
           "seqs": [], "parse_ok": True}
    try:
        data = path.read_bytes()
    except OSError as e:
        out["read_error"] = type(e).__name__
        return out
    if data:
        try:
            text = data.decode("utf-8")
            lines = text.splitlines()
            out["lines"] = len(lines)
            for ln in lines[:50]:
                try:
                    obj = json.loads(ln)
                    out["seqs"].append(obj.get("seq"))
                except Exception:
                    out["parse_ok"] = False
                    out["seqs"].append("BAD")
        except UnicodeDecodeError:
            out["parse_ok"] = False
            out["lines"] = out["lines"] or -1
    return out


def audit_resp_summary(r):
    r = compact(r)
    ev = r.get("events", [])
    return {
        "ok": r.get("ok"), "chain_valid": r.get("chain_valid"),
        "policy_blocked_total": r.get("policy_blocked_total"),
        "event_seqs": [e.get("seq") for e in ev[-6:]],
        "event_methods": [e.get("method") for e in ev[-6:]],
        "error": r.get("error") or r.get("code"),
    }


def main():
    k = TempKernel("audit")
    print(f"META root={k.root} audit_path={k.audit_log}")
    trash = k.root / "trash"
    trash.mkdir(mode=0o700)
    backup = k.root / "audit-backup.jsonl"
    try:
        # Produce a valid audit journal with several events.
        k.start()
        ws = k.root / "ws"
        ws.mkdir(mode=0o700)
        show_calls = []
        for i in range(3):
            show_calls.append(compact(k.call("oss_kinematic_ledger_list", workspace_root=str(ws), limit=1)))
        show_calls.append(compact(k.call("rde_audit_log", limit=20)))
        print("GEN_RESPONSES:", json.dumps({
            "invocations": len(show_calls),
            "last_chain_valid": show_calls[-1].get("chain_valid"),
            "last_seqs": [e.get("seq") for e in show_calls[-1].get("events", [])],
        }, sort_keys=True))
        print("GEN_LOG_SUMMARY:", json.dumps(summarize_log(k.audit_log), sort_keys=True))
        shutil.copyfile(k.audit_log, backup)
        os.chmod(backup, 0o600)
        k.stop()

        orig_lines = backup.read_text().splitlines()
        print("BACKUP_LINES:", len(orig_lines))

        def reset_log(mutator):
            if k.audit_log.exists() or k.audit_log.is_symlink():
                dest = trash / f"audit-{os.urandom(3).hex()}"
                os.rename(k.audit_log, dest)
            shutil.copyfile(backup, k.audit_log)
            os.chmod(k.audit_log, 0o600)
            if mutator:
                mutator(k.audit_log)

        def run_audit_case(tag: str, mutator=None, pre_extra=None, do_rpc=True):
            if k.alive():
                k.stop()
            reset_log(mutator)
            if pre_extra:
                pre_extra()
            before = summarize_log(k.audit_log)
            exc = None
            try:
                k.start(wait=6.0)
            except Exception as e:
                exc = f"{type(e).__name__}: {e}"
            rc = k.proc.poll() if k.proc else None
            alive = k.alive()
            ping = None
            audit = None
            if alive and do_rpc:
                try:
                    ping = compact(k.call("ping")).get("ok")
                    audit = audit_resp_summary(k.call("rde_audit_log", limit=10))
                except Exception as e:
                    audit = {"PROBE_EXCEPTION": f"{type(e).__name__}: {e}"}
            after = summarize_log(k.audit_log)
            if alive:
                k.stop()
            print("AUDIT_CASE " + json.dumps({
                "tag": tag, "start_exception": exc, "exit_code_at_start": rc, "alive": alive,
                "ping_ok": ping, "audit": audit, "before": before, "after": after,
                "stderr_tail": k.stderr_text()[-300:].replace("\n", "\\n"),
            }, sort_keys=True), flush=True)

        # Baseline valid log restart: continuation expected.
        def noop_mut(_p):
            pass
        run_audit_case("valid_restart_continues", noop_mut)

        # custom cases with explicit bytes; reset to backup first each time
        def case_bytes(tag, transform, mode=0o600):
            if k.alive():
                k.stop()
            reset_log(None)
            p = k.audit_log
            data = transform(p.read_bytes())
            p.write_bytes(data)
            os.chmod(p, mode)
            before = summarize_log(p)
            try:
                k.start(wait=6.0)
                sx = None
            except Exception as e:
                sx = f"{type(e).__name__}: {e}"
            rc = k.proc.poll() if k.proc else None
            alive = k.alive()
            audit = None
            if alive:
                k.call("ping")
                audit = audit_resp_summary(k.call("rde_audit_log", limit=10))
            after = summarize_log(p)
            if alive:
                k.stop()
            print("AUDIT_CASE " + json.dumps({
                "tag": tag, "start_exception": sx, "exit_code_at_start": rc, "alive": alive,
                "audit": audit, "before": before, "after": after,
                "stderr_tail": k.stderr_text()[-300:].replace("\n", "\\n"),
            }, sort_keys=True), flush=True)

        case_bytes("zero_byte_empty_log", lambda b: b"")

        def tamper_middle_line(b):
            lines = b.decode().splitlines()
            if len(lines) > 2:
                # change detail text of middle line -> canonical line, stale MAC
                lines[1] = lines[1].replace('"detail":""', '"detail":"tampered"')
                if '"tampered"' not in lines[1]:
                    lines[1] = lines[1].replace('"detail":', '"detail":"tampered","old_detail":')
            return ("\n".join(lines) + "\n").encode()
        case_bytes("tamper_middle_line", tamper_middle_line)

        case_bytes("corrupt_tail_line", lambda b: b[:-1] + b'{"broken":\n')

        case_bytes("truncated_tail_json", lambda b: b[:-12])

        def invalid_utf8_mid(b):
            ba = bytearray(b)
            idx = ba.find(b"\n", len(ba) // 3)
            if idx > 0 and idx + 1 < len(ba):
                ba[idx + 1] = 0xFF
            return bytes(ba)
        case_bytes("invalid_utf8_in_middle", invalid_utf8_mid)

        def duplicate_last(b):
            return b + b.rsplit(b"\n", 2)[-2] + b"\n"
        case_bytes("duplicate_tail_record", duplicate_last)

        def swap_mid(b):
            lines = b.decode().splitlines()
            if len(lines) > 3:
                lines[2], lines[3] = lines[3], lines[2]
            return ("\n".join(lines) + "\n").encode()
        case_bytes("swapped_middle_lines", swap_mid)

        def drop_first(b):
            return b.split(b"\n", 1)[1]
        case_bytes("missing_first_line", drop_first)

        case_bytes("garbage_after_valid_tail", lambda b: b + b"surprise trailer\n")

        def tail_append_badmac(b):
            lines = b.decode().splitlines()
            if lines:
                last = lines[-1].replace('"entry_hash":"', '"entry_hash":"0', 1)
                # simpler: modify last line's method char while preserving canonical JSON shape
                lines[-1] = lines[-1].replace('"method":"rde_audit_log"', '"method":"rde_aupit_log"')
            return ("\n".join(lines) + "\n").encode()
        case_bytes("last_line_bad_mac", tail_append_badmac)

        # Permission mode 0644 on valid log: attach silently chmods to 0600?
        if k.alive():
            k.stop()
        reset_log(None)
        os.chmod(k.audit_log, 0o644)
        k.start()
        k.call("ping")
        a = audit_resp_summary(k.call("rde_audit_log", limit=5))
        print("AUDIT_CASE " + json.dumps({
            "tag": "valid_log_mode0644", "alive": k.alive(), "audit": a,
            "after": summarize_log(k.audit_log),
        }, sort_keys=True), flush=True)
        k.stop()

        # Mode 000 valid log: attach open fails (ignored) -> daemon fresh; restore chmod after.
        if k.alive():
            k.stop()
        reset_log(None)
        os.chmod(k.audit_log, 0)
        try:
            k.start(wait=6.0)
            k.call("ping")
            a = audit_resp_summary(k.call("rde_audit_log", limit=5))
            print("AUDIT_CASE " + json.dumps({
                "tag": "valid_log_mode000", "alive": k.alive(), "audit": a,
                "after": summarize_log(k.audit_log),
            }, sort_keys=True), flush=True)
            k.stop()
        finally:
            os.chmod(k.audit_log, 0o600)

        # Symlink audit log: O_NOFOLLOW rejects; daemon starts fresh in memory.
        if k.alive():
            k.stop()
        reset_log(None)
        target = k.root / "audit-symlink-target.jsonl"
        os.rename(k.audit_log, trash / "audit-before-symlink")
        target.write_bytes(b"")
        os.chmod(target, 0o600)
        os.symlink(target, k.audit_log)
        k.start()
        k.call("ping")
        a = audit_resp_summary(k.call("rde_audit_log", limit=5))
        print("AUDIT_CASE " + json.dumps({
            "tag": "symlink_audit_log", "alive": k.alive(), "audit": a,
            "path_is_symlink": k.audit_log.is_symlink(), "target_size": target.stat().st_size,
            "stderr_tail": k.stderr_text()[-200:].replace("\n", "\\n"),
        }, sort_keys=True), flush=True)
        k.stop()
        if k.audit_log.is_symlink():
            os.rename(k.audit_log, trash / "audit-symlink-moved")

        # Audit path is a directory.
        if k.alive():
            k.stop()
        if k.audit_log.exists():
            os.rename(k.audit_log, trash / "audit-before-dir")
        k.audit_log.mkdir(mode=0o700)
        k.start()
        k.call("ping")
        a = audit_resp_summary(k.call("rde_audit_log", limit=5))
        print("AUDIT_CASE " + json.dumps({
            "tag": "audit_path_is_directory", "alive": k.alive(), "audit": a,
            "still_dir": k.audit_log.is_dir(),
        }, sort_keys=True), flush=True)
        k.stop()
        os.rename(k.audit_log, trash / "audit-dir-moved")

        # Hardlink nlink=2 audit log -> attach rejects nlink != 1 (ignored).
        reset_log(None)
        hl = k.root / "audit-hardlink"
        os.link(k.audit_log, hl)
        k.start()
        k.call("ping")
        a = audit_resp_summary(k.call("rde_audit_log", limit=5))
        print("AUDIT_CASE " + json.dumps({
            "tag": "hardlink_audit_log_nlink2", "alive": k.alive(), "audit": a,
            "after": summarize_log(k.audit_log), "nlink": k.audit_log.stat().st_nlink,
        }, sort_keys=True), flush=True)
        k.stop()
        os.rename(hl, trash / "hardlink-audit-moved")

        # Live truncation while daemon holds FD, then restart.
        if k.alive():
            k.stop()
        reset_log(None)
        k.start()
        k.call("rde_audit_log", limit=5)
        with open(k.audit_log, "r+b") as fh:
            fh.truncate(0)
        pre_size = k.audit_log.stat().st_size
        a1 = audit_resp_summary(k.call("rde_audit_log", limit=5))
        live = summarize_log(k.audit_log)
        k.stop()
        k.start()
        k.call("ping")
        a2 = audit_resp_summary(k.call("rde_audit_log", limit=5))
        after_restart = summarize_log(k.audit_log)
        k.stop()
        print("AUDIT_CASE " + json.dumps({
            "tag": "live_truncate_while_daemon_running", "size_before_rpc_after_truncate": pre_size,
            "live_rpc": a1, "live_file": live, "after_restart_rpc": a2, "after_restart_file": after_restart,
        }, sort_keys=True), flush=True)

        # Live rename while daemon holds FD, then restart.
        if k.alive():
            k.stop()
        reset_log(None)
        k.start()
        a0 = audit_resp_summary(k.call("rde_audit_log", limit=5))
        moved = trash / "audit-moved-while-live"
        os.rename(k.audit_log, moved)
        a1 = audit_resp_summary(k.call("rde_audit_log", limit=5))
        path_exists = k.audit_log.exists()
        moved_sum = summarize_log(moved)
        k.stop()
        k.start()
        k.call("ping")
        a2 = audit_resp_summary(k.call("rde_audit_log", limit=5))
        new_sum = summarize_log(k.audit_log)
        k.stop()
        print("AUDIT_CASE " + json.dumps({
            "tag": "live_rename_while_daemon_running", "before_rpc": a0, "live_rpc": a1,
            "path_exists_while_live": path_exists, "moved_file": moved_sum,
            "after_restart_rpc": a2, "new_path_file": new_sum,
        }, sort_keys=True), flush=True)

        # Recovery: restore valid backup log and restart -> continuation succeeds.
        if k.alive():
            k.stop()
        if k.audit_log.exists():
            os.rename(k.audit_log, trash / "audit-pre-recovery")
        shutil.copyfile(backup, k.audit_log)
        os.chmod(k.audit_log, 0o600)
        k.start()
        k.call("ping")
        ar = audit_resp_summary(k.call("rde_audit_log", limit=20))
        rec_sum = summarize_log(k.audit_log)
        k.stop()
        print("AUDIT_CASE " + json.dumps({
            "tag": "restore_valid_backup_recovers", "audit": ar, "after": rec_sum,
        }, sort_keys=True), flush=True)
    finally:
        if k.alive():
            k.stop()


if __name__ == "__main__":
    main()
