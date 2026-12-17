#!/usr/bin/env python3
"""Pod K2 probe: capabilities.db / default.premise.conf corruption at startup."""
from __future__ import annotations

import hashlib
import json
import os
import shutil
import sqlite3
import stat
import time
from pathlib import Path

from k2_rpc import TempKernel, REPO_DATA

TIMING = {"kernel_us", "kernel_ns", "queue_wait_ns", "exec_ns"}


def compact(resp):
    return {k: v for k, v in resp.items() if k not in TIMING} if isinstance(resp, dict) else resp


def sha(path: Path):
    try:
        return hashlib.sha256(path.read_bytes()).hexdigest()[:16]
    except OSError:
        return None


def make_fresh(path: Path, mutate_sql: list[str] | None = None):
    shutil.copyfile(REPO_DATA / "capabilities.db", path)
    os.chmod(path, 0o600)
    conn = sqlite3.connect(str(path))
    conn.execute("INSERT OR REPLACE INTO meta(key,value) VALUES('last_indexed_epoch', ?)",
                 (str(int(time.time())),))
    for sql in mutate_sql or []:
        conn.execute(sql)
    conn.commit()
    conn.close()


def fstate(path: Path):
    try:
        st = path.stat()
        return {"exists": True, "size": st.st_size, "mode": oct(stat.S_IMODE(st.st_mode)), "sha16": sha(path)}
    except OSError as e:
        return {"exists": False, "stat_error": type(e).__name__}


def run_case(tag: str, prep, post_start=None):
    k = TempKernel(tag)
    prep(k)
    db_before = fstate(k.db)
    prem_before = fstate(k.premise)
    outcome = {"tag": tag, "root": str(k.root), "db_before": db_before, "prem_before": prem_before}
    try:
        k.start()
        time.sleep(0.05)
        rc = k.proc.poll() if k.proc else None
        outcome["exit_code_at_start"] = rc
        outcome["alive"] = k.alive()
        if k.alive():
            try:
                p = compact(k.call("ping"))
                outcome["ping"] = {x: p.get(x) for x in ("ok", "version", "indexed_tools", "canonical_path_dirs")}
            except Exception as e:
                outcome["ping"] = {"PROBE_EXCEPTION": f"{type(e).__name__}: {e}"}
            try:
                s = compact(k.call("search_capabilities", query="bash", max_tier=2, limit=2))
                outcome["search_bash"] = {"ok": s.get("ok"), "count": len(s.get("results", [])) if isinstance(s.get("results"), list) else None,
                                          "results": s.get("results", [])[:1]}
            except Exception as e:
                outcome["search_bash"] = {"PROBE_EXCEPTION": f"{type(e).__name__}: {e}"}
            if post_start:
                post_start(k, outcome)
    except Exception as e:
        outcome["start_exception"] = f"{type(e).__name__}: {e}"
        outcome["exit_code_at_start"] = k.proc.poll() if k.proc else None
        outcome["alive"] = k.alive()
    finally:
        outcome["final_rc"] = k.stop()
    outcome["db_after"] = fstate(k.db)
    outcome["prem_after"] = fstate(k.premise)
    outcome["stdout"] = k.stdout_text().strip().replace("\n", "\\n")[:800]
    outcome["stderr"] = k.stderr_text().strip().replace("\n", "\\n")[:800]
    print("CAP_CASE " + json.dumps(outcome, sort_keys=True, separators=(",", ":")), flush=True)


def main():
    print(f"META kernel=/mnt/kira1/build/wright-sde/cargo/release/wright-kerneld repo_data={REPO_DATA}")

    run_case("baseline_missing_db", lambda k: None)

    def p_zero(k):
        k.db.write_bytes(b"")
        os.chmod(k.db, 0o600)
    run_case("db_zero_byte", p_zero)

    def p_half(k):
        make_fresh(k.db)
        d = k.db.read_bytes()
        k.db.write_bytes(d[: len(d) // 2])
        os.chmod(k.db, 0o600)
    run_case("db_half_truncated", p_half)

    def p_junk(k):
        k.db.write_bytes(b"this is not a sqlite database file\n" * 200)
        os.chmod(k.db, 0o600)
    run_case("db_junk_ascii", p_junk)

    def p_rand(k):
        k.db.write_bytes(bytes(range(256)) * 16)
        os.chmod(k.db, 0o600)
    run_case("db_random_4k", p_rand)

    def p_corrupt_page(k):
        make_fresh(k.db)
        data = bytearray(k.db.read_bytes())
        for i in range(100, 400):
            data[8192 + i] ^= 0xA5
        k.db.write_bytes(bytes(data))
        os.chmod(k.db, 0o600)
    run_case("db_corrupt_page2", p_corrupt_page)

    run_case("db_fresh_ok", lambda k: make_fresh(k.db))

    def p_fresh_drop_caps(k):
        make_fresh(k.db, ["DROP TABLE capabilities"])
    def post_fresh_drop_caps(k, out):
        try:
            ex = compact(k.call("exec_capability", name_or_path="definitely-not-a-real-capability-xyz"))
            out["exec_capability_after_drop"] = ex
        except Exception as e:
            out["exec_capability_after_drop"] = {"PROBE_EXCEPTION": f"{type(e).__name__}: {e}"}
    run_case("db_fresh_drop_capabilities_table", p_fresh_drop_caps, post_fresh_drop_caps)

    run_case("db_fresh_drop_meta_table", lambda k: make_fresh(k.db, ["DROP TABLE meta"]))

    run_case("db_fresh_drop_cache_version",
             lambda k: make_fresh(k.db, ["DELETE FROM meta WHERE key='cache_version'"]))

    def p_corrupt_page_ro(k):
        make_fresh(k.db)
        data = bytearray(k.db.read_bytes())
        for i in range(100, 400):
            data[8192 + i] ^= 0xA5
        k.db.write_bytes(bytes(data))
        os.chmod(k.db, 0o444)
    run_case("db_corrupt_page2_mode0444", p_corrupt_page_ro)

    def p_fresh_ro(k):
        make_fresh(k.db)
        os.chmod(k.db, 0o444)
    run_case("db_fresh_mode0444", p_fresh_ro)

    def p_zero_ro(k):
        k.db.write_bytes(b"")
        os.chmod(k.db, 0o444)
    run_case("db_zero_byte_mode0444", p_zero_ro)

    run_case("db_fresh_mode000", lambda k: (make_fresh(k.db), os.chmod(k.db, 0)))

    def p_dir(k):
        k.db.mkdir(mode=0o700)
    run_case("db_path_is_directory", p_dir)

    def p_symlink_fresh(k):
        tgt = k.root / "external-fresh.db"
        make_fresh(tgt)
        os.symlink(tgt, k.db)
    run_case("db_symlink_to_fresh_target", p_symlink_fresh)

    def p_symlink_zero(k):
        tgt = k.root / "external-zero.db"
        tgt.write_bytes(b"")
        os.chmod(tgt, 0o600)
        os.symlink(tgt, k.db)
    run_case("db_symlink_to_zero_target", p_symlink_zero)

    def p_rodir_missing(k):
        ro = k.root / "ro-data-dir"
        ro.mkdir(mode=0o700)
        k.db = ro / "capabilities.db"
        os.chmod(ro, 0o555)
    run_case("db_missing_in_readonly_dir", p_rodir_missing)

    def p_bad_wal(k):
        make_fresh(k.db)
        (Path(str(k.db) + "-wal")).write_bytes(b"\xff" * 1024)
        os.chmod(str(k.db) + "-wal", 0o600)
    run_case("db_fresh_plus_garbage_wal", p_bad_wal)

    def p_prem_binary(k):
        make_fresh(k.db)
        k.premise.write_bytes(b"\xff\xfe\x00not utf8 premise\x00")
        os.chmod(k.premise, 0o600)
    run_case("premise_invalid_utf8", p_prem_binary)

    def p_prem_empty(k):
        make_fresh(k.db)
        k.premise.write_bytes(b"")
    run_case("premise_empty", p_prem_empty)

    def p_prem_mode000(k):
        make_fresh(k.db)
        os.chmod(k.premise, 0)
    run_case("premise_mode000", p_prem_mode000)

    def p_prem_missing(k):
        make_fresh(k.db)
        os.rename(k.premise, k.root / "trash-premise-orig")
    run_case("premise_missing", p_prem_missing)

    # Runtime corruption of an open daemon's capabilities.db.
    k = TempKernel("runtime-cap")
    make_fresh(k.db)
    print(f"RUNTIME_META root={k.root}")
    try:
        k.start()
        p0 = compact(k.call("search_capabilities", query="bash", max_tier=2, limit=2))
        print("RUNTIME_BEFORE_SEARCH:", json.dumps({"ok": p0.get("ok"), "count": len(p0.get("results", [])),
                                                    "first": p0.get("results", [])[:1]}, sort_keys=True))
        db_state_before = fstate(k.db)
        # corrupt in place: overwrite with junk and mode 0600 while daemon running
        k.db.write_bytes(b"junk runtime capabilities db" * 100)
        os.chmod(k.db, 0o600)
        p1 = compact(k.call("search_capabilities", query="bash", max_tier=2, limit=2))
        print("RUNTIME_AFTER_DB_CORRUPT_SEARCH:", json.dumps({"ok": p1.get("ok"), "count": len(p1.get("results", [])),
                                                             "first": p1.get("results", [])[:1]}, sort_keys=True))
        for attempt in [
            ("exec_capability", {"name_or_path": "definitely-not-a-real-capability-xyz"}),
            ("exec_capability", {"name_or_path": "bash", "args": ["-c", "true"]}),
        ]:
            try:
                r = compact(k.call(attempt[0], **attempt[1]))
            except Exception as e:
                r = {"PROBE_EXCEPTION": f"{type(e).__name__}: {e}"}
            print(f"RUNTIME_AFTER_DB_CORRUPT_{attempt[0]}: {json.dumps(r, sort_keys=True)[:600]}")
        print("RUNTIME_DAEMON_ALIVE:", k.alive())
        print("RUNTIME_DB_STATE:", json.dumps({"before": db_state_before, "after": fstate(k.db)}, sort_keys=True))
        print("RUNTIME_STDERR:", json.dumps(k.stderr_text()[-600:]))
    finally:
        print("RUNTIME_STOP_RC:", k.stop())


if __name__ == "__main__":
    main()
