#!/usr/bin/env python3
"""Pod K3 Probe 2: OSS kinematics ledger tamper / transplant / legacy token replay."""
import os, sys, json, shutil, sqlite3, hashlib, pathlib, time
sys.path.insert(0, os.path.dirname(__file__))
from k3_rpc import Kernel

REPO = pathlib.Path("/home/kira0/wright-sde")


def line(tag, resp):
    print(f"[{tag}] {json.dumps(resp, sort_keys=True)}")


def stat_sig(path):
    st = os.stat(path)
    return {"size": st.st_size, "mode": oct(st.st_mode & 0o7777), "mtime_ns": st.st_mtime_ns,
            "sha256": hashlib.sha256(path.read_bytes()).hexdigest()}


def normalize(ws):
    w = ws / ".wright"
    if w.is_dir():
        os.chmod(w, 0o700)
        for p in w.iterdir():
            if p.is_file() and not p.is_symlink():
                os.chmod(p, 0o600)


def mkkin(k, tag, n=3):
    ws = k.root / f"ws_{tag}"
    ws.mkdir(mode=0o700, exist_ok=True)
    for i in range(n):
        r = k.call("oss_kinematic_rebalance", {"workspace_root": str(ws), "active_background_jobs": i})
        if not r.get("ok"):
            line(f"mkkin.{tag}.err", r)
    return ws


def listk(k, ws, limit=10):
    return k.call("oss_kinematic_ledger_list", {"workspace_root": str(ws), "limit": limit})


def tamper_db(ws, sql, params=()):
    db = ws / ".wright" / "oss_kinematics.db"
    c = sqlite3.connect(str(db))
    c.execute(sql, params)
    c.commit()
    c.close()


def main():
    k = Kernel("kin").start()
    try:
        # --- clean ledger ---
        ws0 = mkkin(k, "clean", 3)
        clean = listk(k, ws0)
        line("clean.list", clean)
        r0 = clean.get("records", [{}])[0]
        print(f"[clean.fields] total={clean.get('total_executions')} records={len(clean.get('records', []))} "
              f"top_status={r0.get('status')} rollback_token_len={len(r0.get('rollback_token',''))} "
              f"rollback_token_hex64={len(r0.get('rollback_token',''))==64 and all(c in '0123456789abcdef' for c in r0.get('rollback_token',''))} "
              f"entry_mac_len={len(r0.get('entry_mac',''))}")

        # --- tamper cases (fresh workspace each) ---
        def case(tag, mutate, n=3):
            ws = mkkin(k, tag, n)
            mutate(ws)
            r = listk(k, ws)
            line(f"tamper.{tag}", r)
            p = k.call("ping")
            line(f"tamper.{tag}.ping_after", {"ok": p.get("ok"), "status": p.get("status")})
            return ws

        case("update_fields", lambda ws: (tamper_db(ws, "UPDATE events SET fields=x'00' WHERE seq=1"), normalize(ws)))
        case("update_kind", lambda ws: (tamper_db(ws, "UPDATE events SET kind='other' WHERE seq=2"), normalize(ws)))
        case("update_entry_mac", lambda ws: (tamper_db(ws, "UPDATE events SET entry_mac='" + "0"*64 + "' WHERE seq=2"), normalize(ws)))
        case("delete_middle", lambda ws: (tamper_db(ws, "DELETE FROM events WHERE seq=2"), normalize(ws)))
        case("delete_tail", lambda ws: (tamper_db(ws, "DELETE FROM events WHERE seq=3"), normalize(ws)))

        def dup(ws):
            tamper_db(ws, "INSERT INTO events(seq,kind,fields,entry_mac) SELECT 4,kind,fields,entry_mac FROM events WHERE seq=3")
            normalize(ws)
        case("duplicate_seq", dup)

        def reorder(ws):
            db = ws / ".wright" / "oss_kinematics.db"
            c = sqlite3.connect(str(db))
            rows = c.execute("SELECT seq,kind,fields,entry_mac FROM events ORDER BY seq").fetchall()
            a, b = rows[0], rows[1]
            c.execute("UPDATE events SET kind=?,fields=?,entry_mac=? WHERE seq=1", (b[1], b[2], b[3]))
            c.execute("UPDATE events SET kind=?,fields=?,entry_mac=? WHERE seq=2", (a[1], a[2], a[3]))
            c.commit(); c.close(); normalize(ws)
        case("reorder_rows", reorder)

        def trunc(n):
            def f(ws):
                with open(ws / ".wright" / "oss_kinematics.db", "r+b") as fh:
                    fh.truncate(n)
            return f
        case("truncate_db_0", trunc(0))
        case("truncate_db_100", trunc(100))

        def flip_anchor(ws):
            p = ws / ".wright" / "oss_kinematics.anchor"
            b = bytearray(p.read_bytes()); b[0] = ord('0') if b[0] != ord('0') else ord('1'); p.write_bytes(bytes(b))
        case("anchor_flip_hex", flip_anchor)

        def rename_w(name, new):
            def f(ws):
                os.rename(ws / ".wright" / name, ws / ".wright" / new)
            return f
        case("anchor_missing", rename_w("oss_kinematics.anchor", "anchor.bak"))
        case("db_missing", rename_w("oss_kinematics.db", "db.bak"))
        case("db_chmod_644", lambda ws: os.chmod(ws / ".wright" / "oss_kinematics.db", 0o644))
        case("extra_table_schema", lambda ws: (tamper_db(ws, "CREATE TABLE evil(x INTEGER)"), normalize(ws)))

        # cross-workspace transplant
        ws_src = mkkin(k, "src", 3)
        ws_dst = k.root / "ws_dst"
        ws_dst.mkdir(mode=0o700)
        (ws_dst / ".wright").mkdir(mode=0o700)
        for n in ["oss_kinematics.db", "oss_kinematics.anchor", "oss_kinematics.lock"]:
            shutil.copy(ws_src / ".wright" / n, ws_dst / ".wright" / n)
            os.chmod(ws_dst / ".wright" / n, 0o600)
        line("transplant.copy_to_other_ws", listk(k, ws_dst))

        # --- gap: ledger write fails but RPC ok still true? ---
        ws_gap = mkkin(k, "gap", 3)
        tamper_db(ws_gap, "UPDATE events SET fields=x'00' WHERE seq=1")
        normalize(ws_gap)
        line("gap.rebalance_after_tamper", k.call("oss_kinematic_rebalance", {"workspace_root": str(ws_gap), "active_background_jobs": 0}))
        line("gap.ledger_list_after", listk(k, ws_gap))
        # does repeat attempt change anything / wedge?
        line("gap.ping_after", {"ok": k.call("ping").get("ok")})
    finally:
        k.stop()
        print(f"[k3-temp] sandbox={k.root}")

    # --- real repo ledger read-only replay via temp daemon + real key dir ---
    before = {f: stat_sig(REPO / ".wright" / f) for f in ["oss_kinematics.db", "oss_kinematics.anchor", "oss_kinematics.lock"]}
    kr = Kernel("kinreal", key_mode="real").start()
    try:
        real_ledger = kr.call("oss_kinematic_ledger_list", {"workspace_root": str(REPO), "limit": 10})
        line("real_repo.ledger_list", real_ledger)
        recs = real_ledger.get("records", [])
        print(f"[real_repo.summary] ok={real_ledger.get('ok')} total={real_ledger.get('total_executions')} "
              f"records={len(recs)} tokens={[r.get('rollback_token') for r in recs]} "
              f"all_entry_mac_64={all(len(r.get('entry_mac',''))==64 for r in recs)}")

        # copy real repo ledger to temp workspace, same real anchor key dir -> expected root-bound reject
        tcopy = kr.root / "ws_realcopy"
        (tcopy / ".wright").mkdir(mode=0o700, parents=True)
        for n in ["oss_kinematics.db", "oss_kinematics.anchor", "oss_kinematics.lock"]:
            shutil.copy(REPO / ".wright" / n, tcopy / ".wright" / n)
            os.chmod(tcopy / ".wright" / n, 0o600)
        line("real_copy.temp_ws_replay", kr.call("oss_kinematic_ledger_list", {"workspace_root": str(tcopy), "limit": 10}))
        # also verify daemon still healthy after integrity failure
        line("real_copy.ping_after", {"ok": kr.call("ping").get("ok")})
    finally:
        kr.stop()
        print(f"[k3-real] sandbox={kr.root}")
    after = {f: stat_sig(REPO / ".wright" / f) for f in ["oss_kinematics.db", "oss_kinematics.anchor", "oss_kinematics.lock"]}
    print("[real_repo.stat_unchanged]", json.dumps({f: {"size": before[f]["size"] == after[f]["size"],
          "mtime_ns": before[f]["mtime_ns"] == after[f]["mtime_ns"], "sha256": before[f]["sha256"] == after[f]["sha256"]}
          for f in before}, sort_keys=True))
    print("[real_repo.hash_before_after]", json.dumps({f: [before[f]["sha256"][:16], after[f]["sha256"][:16]] for f in before}, sort_keys=True))


if __name__ == "__main__":
    main()
