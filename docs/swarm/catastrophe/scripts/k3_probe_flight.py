#!/usr/bin/env python3
"""Pod K3 Probe 1: flight recorder journal tamper / replay integrity."""
import shutil, sqlite3, sys, os, json, pathlib
sys.path.insert(0, os.path.dirname(__file__))
from k3_rpc import Kernel

H64 = "a" * 64
OUT = "b" * 64


def line(tag, resp):
    print(f"[{tag}] {json.dumps(resp, sort_keys=True)}")


def mkws(k, tag, events):
    ws = k.root / f"ws_{tag}"
    ws.mkdir(mode=0o700, exist_ok=True)
    last = None
    for (run, stage, code) in events:
        r = k.call("flight_record_event", {
            "workspace_root": str(ws), "run_id": run, "stage": stage,
            "input_blake3": H64, "output_blake3": OUT, "exit_code": code,
        })
        last = r
    return ws, last


def tamper_db(ws, sql, params=()):
    db = ws / ".wright" / "flight_recorder.db"
    c = sqlite3.connect(str(db))
    c.execute(sql, params)
    c.commit()
    c.close()


def normalize(ws):
    w = ws / ".wright"
    if w.is_dir():
        os.chmod(w, 0o700)
        for p in w.iterdir():
            if p.is_file() and not p.is_symlink():
                os.chmod(p, 0o600)


def replay(k, ws, run="runA", expected=None):
    params = {"workspace_root": str(ws), "run_id": run}
    if expected is not None:
        params["expected_bundle_blake3"] = expected
    return k.call("flight_replay_run", params)


def main():
    k = Kernel("flight").start()
    try:
        base_events = [("runA", "compile", 0), ("runA", "test", 0), ("runA", "package", 0)]
        # --- clean baseline + replay determinism / old digest ---
        ws0, rec = mkws(k, "clean", base_events)
        line("clean.record3", rec)
        snap = replay(k, ws0)
        line("clean.replay", snap)
        old = snap.get("reproduced_bundle_blake3")
        line("clean.list_runs", k.call("flight_list_runs", {"workspace_root": str(ws0)}))
        line("clean.replay_expected_match", replay(k, ws0, expected=old))
        # invalid expected digest shape
        line("clean.replay_bad_expected", replay(k, ws0, expected="not-a-digest"))
        # append 4th event, then replay with genuinely-old digest
        line("append4", k.call("flight_record_event", {
            "workspace_root": str(ws0), "run_id": "runA", "stage": "deploy",
            "input_blake3": H64, "output_blake3": OUT, "exit_code": 0}))
        line("stale_digest_replay", replay(k, ws0, expected=old))
        line("stale_digest_replay_explicit", replay(k, ws0, expected="0" * 64))

        # --- checkpoint / failover baseline ---
        wsk, cp0 = mkws(k, "checkpoint", [("r1", "compile", 0), ("r1", "test", 0)])
        dead = 2147483646
        line("cp.save_dead_owner", k.call("flight_checkpoint_save", {
            "workspace_root": str(wsk), "checkpoint_id": "cp1", "run_id": "r1",
            "active_stage": "test", "pending_tasks": ["publish"], "owner_pid": dead}))
        line("cp.reuse_id", k.call("flight_checkpoint_save", {
            "workspace_root": str(wsk), "checkpoint_id": "cp1", "run_id": "r1",
            "active_stage": "test", "pending_tasks": [], "owner_pid": dead}))
        line("cp.dup_task", k.call("flight_checkpoint_save", {
            "workspace_root": str(wsk), "checkpoint_id": "cp2", "run_id": "r1",
            "active_stage": "test", "pending_tasks": ["x", "x"], "owner_pid": dead}))
        line("cp.failover_wrong_pid", k.call("flight_failover_resume", {
            "workspace_root": str(wsk), "checkpoint_id": "cp1", "new_owner_pid": 1}))
        line("cp.failover_claim", k.call("flight_failover_resume", {
            "workspace_root": str(wsk), "checkpoint_id": "cp1"}))
        line("cp.failover_second_claim", k.call("flight_failover_resume", {
            "workspace_root": str(wsk), "checkpoint_id": "cp1"}))

        # --- tamper cases, each fresh workspace ---
        cases = []

        def run_case(tag, events=None, mutate=None, replay_run="runA", extra_check=None):
            events = events or base_events
            ws, _ = mkws(k, tag, events)
            mutate(ws) if mutate else None
            r = replay(k, ws, run=replay_run)
            line(f"tamper.{tag}.replay", r)
            if extra_check:
                extra_check(ws)
            # integrity failure must not wedge daemon
            p = k.call("ping")
            line(f"tamper.{tag}.ping_after", {"ok": p.get("ok"), "status": p.get("status")})
            return ws

        run_case("update_fields", mutate=lambda ws: (tamper_db(ws, "UPDATE events SET fields=x'00' WHERE seq=1"), normalize(ws)))
        run_case("update_kind", mutate=lambda ws: (tamper_db(ws, "UPDATE events SET kind='other' WHERE seq=2"), normalize(ws)))
        run_case("update_entry_mac", mutate=lambda ws: (tamper_db(ws, "UPDATE events SET entry_mac='" + "0" * 64 + "' WHERE seq=2"), normalize(ws)))
        run_case("delete_middle", mutate=lambda ws: (tamper_db(ws, "DELETE FROM events WHERE seq=2"), normalize(ws)))
        run_case("delete_tail", mutate=lambda ws: (tamper_db(ws, "DELETE FROM events WHERE seq=3"), normalize(ws)))

        def insert_dup(ws):
            tamper_db(ws, "INSERT INTO events(seq,kind,fields,entry_mac) SELECT 4,kind,fields,entry_mac FROM events WHERE seq=3")
            normalize(ws)
        run_case("duplicate_seq", mutate=insert_dup)

        def reorder(ws):
            db = ws / ".wright" / "flight_recorder.db"
            c = sqlite3.connect(str(db))
            rows = c.execute("SELECT seq,kind,fields,entry_mac FROM events ORDER BY seq").fetchall()
            r1, r2 = rows[0], rows[1]
            c.execute("UPDATE events SET kind=?,fields=?,entry_mac=? WHERE seq=1", (r2[1], r2[2], r2[3]))
            c.execute("UPDATE events SET kind=?,fields=?,entry_mac=? WHERE seq=2", (r1[1], r1[2], r1[3]))
            c.commit(); c.close(); normalize(ws)
        run_case("reorder_rows", mutate=reorder)

        def trunc_db(n):
            def f(ws):
                p = ws / ".wright" / "flight_recorder.db"
                with open(p, "r+b") as fh:
                    fh.truncate(n)
            return f
        run_case("truncate_db_0", mutate=trunc_db(0))
        run_case("truncate_db_100", mutate=trunc_db(100))

        def flip_anchor(ws):
            p = ws / ".wright" / "flight_recorder.anchor"
            b = bytearray(p.read_bytes())
            b[0] = ord('0') if b[0] != ord('0') else ord('1')
            p.write_bytes(bytes(b))
        run_case("anchor_flip_hex", mutate=flip_anchor)

        def anchor_set(val):
            def f(ws):
                p = ws / ".wright" / "flight_recorder.anchor"
                p.write_bytes(val)
                os.chmod(p, 0o600)
            return f
        run_case("anchor_192_zeros", mutate=anchor_set(b"0" * 192))
        run_case("anchor_32_hex", mutate=anchor_set(b"a" * 32))
        run_case("anchor_nonhex", mutate=anchor_set(b"z" * 64))
        run_case("anchor_empty", mutate=anchor_set(b""))

        def rename_in_wright(name, newname):
            def f(ws):
                w = ws / ".wright"
                os.rename(w / name, w / newname)
            return f
        run_case("anchor_missing", mutate=rename_in_wright("flight_recorder.anchor", "anchor.bak"))
        run_case("db_missing", mutate=rename_in_wright("flight_recorder.db", "db.bak"))
        run_case("lock_missing", mutate=rename_in_wright("flight_recorder.lock", "lock.bak"))

        def add_schema(ws):
            tamper_db(ws, "CREATE TABLE evil(x INTEGER)")
            normalize(ws)
        run_case("extra_table_schema", mutate=add_schema)

        def chmod_db(ws):
            os.chmod(ws / ".wright" / "flight_recorder.db", 0o644)
        run_case("db_chmod_644", mutate=chmod_db)

        def hardlink_db(ws):
            w = ws / ".wright"
            os.link(w / "flight_recorder.db", w / "hardlink.bin")
        # hardlink makes dir contain extra file + nlink=2
        run_case("db_hardlink", mutate=hardlink_db)

        def symlink_db(ws):
            w = ws / ".wright"
            outside = ws / "outside.db"
            shutil.copy(w / "flight_recorder.db", outside)
            os.chmod(outside, 0o600)
            os.rename(w / "flight_recorder.db", w / "orig.db")
            os.symlink(outside, w / "flight_recorder.db")
        run_case("db_symlink", mutate=symlink_db)

        def symlink_anchor(ws):
            w = ws / ".wright"
            outside = ws / "outside.anchor"
            shutil.copy(w / "flight_recorder.anchor", outside)
            os.chmod(outside, 0o600)
            os.rename(w / "flight_recorder.anchor", w / "orig.anchor")
            os.symlink(outside, w / "flight_recorder.anchor")
        run_case("anchor_symlink", mutate=symlink_anchor)

        def symlink_wright(ws):
            outside = ws / "real_wright"
            shutil.copytree(ws / ".wright", outside)
            shutil.rmtree(ws / ".wright")
            os.symlink(outside, ws / ".wright")
        run_case("wright_dir_symlink", mutate=symlink_wright)

        def oversized_db(ws):
            p = ws / ".wright" / "flight_recorder.db"
            with open(p, "r+b") as fh:
                fh.truncate(32 * 1024 * 1024 + 1)
        run_case("db_oversize_32MiB", mutate=oversized_db)

        def orphan_wal(ws):
            w = ws / ".wright"
            (w / "flight_recorder.db-wal").write_bytes(b"")
            os.chmod(w / "flight_recorder.db-wal", 0o600)
            os.rename(w / "flight_recorder.db", w / "db.bak")
        run_case("orphan_wal_sidecar", mutate=orphan_wal)

        # --- cross-workspace transplant ---
        ws_src, _ = mkws(k, "transplant_src", base_events)
        ws_dst = k.root / "ws_transplant_dst"
        ws_dst.mkdir(mode=0o700)
        (ws_dst / ".wright").mkdir(mode=0o700)
        for n in ["flight_recorder.db", "flight_recorder.anchor", "flight_recorder.lock"]:
            shutil.copy(ws_src / ".wright" / n, ws_dst / ".wright" / n)
            os.chmod(ws_dst / ".wright" / n, 0o600)
        line("transplant.db_anchor_copy_to_other_ws", replay(k, ws_dst, run="runA"))
        line("transplant.list_runs", k.call("flight_list_runs", {"workspace_root": str(ws_dst)}))

        # corrupt ws cannot launder via write RPC
        ws_mut, _ = mkws(k, "tamper_mutate", base_events)
        tamper_db(ws_mut, "UPDATE events SET fields=x'00' WHERE seq=1")
        normalize(ws_mut)
        line("tamper_mutate.record_after_tamper", k.call("flight_record_event", {
            "workspace_root": str(ws_mut), "run_id": "runA", "stage": "evil",
            "input_blake3": H64, "output_blake3": OUT, "exit_code": 0}))
        line("tamper_mutate.checkpoint_after_tamper", k.call("flight_checkpoint_save", {
            "workspace_root": str(ws_mut), "checkpoint_id": "cpX", "run_id": "runA",
            "active_stage": "evil", "pending_tasks": [], "owner_pid": dead}))
        line("tamper_mutate.list_runs_after_tamper", k.call("flight_list_runs", {"workspace_root": str(ws_mut)}))
    finally:
        k.stop()
        print(f"[k3] sandbox={k.root}")


if __name__ == "__main__":
    main()
