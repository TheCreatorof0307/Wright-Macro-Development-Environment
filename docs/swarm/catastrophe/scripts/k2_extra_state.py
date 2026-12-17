#!/usr/bin/env python3
"""Pod K2 follow-up state probes: hardlink, dir auto-repair, WAL/SHM, anchor.key."""
from __future__ import annotations

import hashlib
import json
import os
import shutil
import stat
from pathlib import Path

from k2_rpc import TempKernel, make_workspace, copy_repo_wright

TIMING = {"kernel_us", "kernel_ns", "queue_wait_ns", "exec_ns"}


def compact(resp):
    return {k: v for k, v in resp.items() if k not in TIMING} if isinstance(resp, dict) else resp


def show(label, resp):
    print(f"{label}: {json.dumps(compact(resp), sort_keys=True, separators=(',', ':'))}", flush=True)


def sha(path: Path):
    return hashlib.sha256(path.read_bytes()).hexdigest()[:16]


def mv(path: Path, trash: Path, name: str):
    if path.exists() or path.is_symlink():
        dest = trash / f"{name}-{os.urandom(3).hex()}"
        os.rename(path, dest)
        return dest
    return None


def populate(k: TempKernel, ws: Path, tag: str = ""):
    r = k.call("oss_kinematic_rebalance", workspace_root=str(ws))
    assert r.get("ok") is True, r
    r = k.call("flight_record_event", workspace_root=str(ws), run_id="r1", stage="s1",
               input_blake3="a" * 64, output_blake3="b" * 64, exit_code=0)
    assert r.get("ok") is True, r


def main():
    k = TempKernel("extra")
    print(f"META root={k.root}")
    try:
        k.start()
        ws = make_workspace(k.root, "ws")
        populate(k, ws)
        print("BASELINE kin:", json.dumps(compact(k.call("oss_kinematic_ledger_list", workspace_root=str(ws), limit=5)), sort_keys=True))
        trash = k.root / "trash"
        trash.mkdir(mode=0o700)
        w = ws / ".wright"

        # 1. Real hardlink (nlink=2) kept in place on a dedicated workspace.
        ws_link = make_workspace(k.root, "ws-link")
        populate(k, ws_link)
        db = ws_link / ".wright" / "oss_kinematics.db"
        extra_link = ws_link / ".wright" / "oss_kinematics.db.keep"
        os.link(db, extra_link)
        print("HARDLINK_STAT:", json.dumps({"nlink": db.stat().st_nlink}))
        show("HARDLINK_DB_READ", k.call("oss_kinematic_ledger_list", workspace_root=str(ws_link), limit=5))

        # Fresh clean workspace for directory, sidecar, runtime and schema probes.
        ws = make_workspace(k.root, "ws2")
        populate(k, ws)
        w = ws / ".wright"

        # 2. Wrong .wright directory modes: read auto-repairs 0755; write repairs 0555 then succeeds.
        os.chmod(w, 0o755)
        print("DIR_MODE_BEFORE_READ_0755:", oct(stat.S_IMODE(w.stat().st_mode)))
        show("DIR_0755_READ", k.call("oss_kinematic_ledger_list", workspace_root=str(ws), limit=5))
        print("DIR_MODE_AFTER_READ_0755:", oct(stat.S_IMODE(w.stat().st_mode)))
        os.chmod(w, 0o555)
        print("DIR_MODE_BEFORE_WRITE_0555:", oct(stat.S_IMODE(w.stat().st_mode)))
        show("DIR_0555_WRITE", k.call("oss_kinematic_rebalance", workspace_root=str(ws)))
        print("DIR_MODE_AFTER_WRITE_0555:", oct(stat.S_IMODE(w.stat().st_mode)))
        show("DIR_0555_READ_AFTER", k.call("oss_kinematic_ledger_list", workspace_root=str(ws), limit=5))

        # 3. Delete WAL/SHM while daemon running, then read and write.
        for n in ("oss_kinematics.db-wal", "oss_kinematics.db-shm"):
            if (w / n).exists():
                mv(w / n, trash, f"live-{n}")
        print("SIDECARS_PRESENT_BEFORE_CALL:", json.dumps(sorted(p.name for p in w.iterdir() if p.name.startswith("oss_kinematics"))))
        show("LIVE_DELETE_WAL_SHM_READ", k.call("oss_kinematic_ledger_list", workspace_root=str(ws), limit=5))
        print("SIDECARS_PRESENT_AFTER_READ:", json.dumps(sorted(p.name for p in w.iterdir() if p.name.startswith("oss_kinematics"))))
        show("LIVE_DELETE_WAL_SHM_WRITE", k.call("oss_kinematic_rebalance", workspace_root=str(ws)))

        # 4. Drop/replace DB while daemon running, restore backup and read without daemon restart.
        snapshot = k.root / "live-backup"
        shutil.copytree(w, snapshot, symlinks=False)
        mv(w / "oss_kinematics.db", trash, "live-db-junk-orig")
        (w / "oss_kinematics.db").write_bytes(b"junk")
        show("RUNNING_REPLACE_DB_JUNK", k.call("oss_kinematic_ledger_list", workspace_root=str(ws), limit=5))
        for p in sorted(w.iterdir()):
            if p.name.startswith("oss_kinematics"):
                mv(p, trash, f"live-corrupt-{p.name}")
        for p in snapshot.iterdir():
            if p.name.startswith("oss_kinematics"):
                shutil.copy2(p, w / p.name)
        show("RUNNING_RESTORE_BACKUP_NO_RESTART", k.call("oss_kinematic_ledger_list", workspace_root=str(ws), limit=5))

        # 5. 192-byte bogus transition anchor (old+new+proof all hex).
        anchor = w / "oss_kinematics.anchor"
        orig_anchor = anchor.read_bytes()
        anchor.write_bytes(b"0" * 64 + b"1" * 64 + b"2" * 64)
        show("ANCHOR_192_BOGUS", k.call("oss_kinematic_ledger_list", workspace_root=str(ws), limit=5))
        anchor.write_bytes(orig_anchor)

        # 6. Extra schema object (view) in DB next to valid anchor.
        import sqlite3
        conn = sqlite3.connect(str(w / "oss_kinematics.db"))
        conn.execute("CREATE VIEW rogue_view AS SELECT 1 AS x")
        conn.commit()
        conn.close()
        show("EXTRA_SCHEMA_VIEW", k.call("oss_kinematic_ledger_list", workspace_root=str(ws), limit=5))
        # cleanup is only temp; remove view to not confuse later
        conn = sqlite3.connect(str(w / "oss_kinematics.db"))
        conn.execute("DROP VIEW rogue_view")
        conn.commit()
        conn.close()
        show("AFTER_DROP_VIEW", k.call("oss_kinematic_ledger_list", workspace_root=str(ws), limit=5))

        # 7. Copied real repo .wright under real machine anchor key (expected root-bound reject).
        ws_repo = make_workspace(k.root, "ws-repo-copy")
        copy_repo_wright(ws_repo)
        print("REPO_COPY_FILES:", json.dumps(sorted(p.name for p in (ws_repo / ".wright").iterdir())))
        k.stop()

        # Real-key daemon (read-only of real anchor.key, temp sock/db/workspace only).
        kr = TempKernel("realkey", real_anchor=True)
        try:
            kr.start()
            show("REPO_COPY_WITH_REAL_KEY_KIN_LIST", kr.call("oss_kinematic_ledger_list", workspace_root=str(ws_repo), limit=10))
            # Also on a fresh own workspace with real key: works and writes only temp.
            ws2 = make_workspace(kr.root, "ws2")
            show("REAL_KEY_FRESH_WORKSPACE_WRITE", kr.call("oss_kinematic_rebalance", workspace_root=str(ws2)))
            show("REAL_KEY_FRESH_WORKSPACE_LIST", kr.call("oss_kinematic_ledger_list", workspace_root=str(ws2), limit=5))
        finally:
            kr.stop()

        # 8. anchor.key corruption in an isolated XDG state dir.
        kk = TempKernel("keycorrupt")
        print(f"KEYCORRUPT root={kk.root}")
        try:
            kk.start()
            wsq = make_workspace(kk.root, "ws")
            populate(kk, wsq)
            show("KEY_BASELINE_KIN", kk.call("oss_kinematic_ledger_list", workspace_root=str(wsq), limit=5))
            show("KEY_BASELINE_AUDIT", kk.call("rde_audit_log", limit=1))
            keypath = kk.xdg / "wright-sde" / "anchor.key"
            print("ANCHOR_KEY_META:", json.dumps({"exists": keypath.exists(), "size": keypath.stat().st_size,
                                                   "mode": oct(stat.S_IMODE(keypath.stat().st_mode)),
                                                   "sha16": sha(keypath)}))
            orig_key = keypath.read_bytes()
            orig_audit_size = kk.audit_log.stat().st_size
            kk.stop()

            # 8a: zeroed 32-byte key.
            keypath.write_bytes(b"\x00" * 32)
            kk.start()
            show("KEY_ZERO32_KIN_LIST", kk.call("oss_kinematic_ledger_list", workspace_root=str(wsq), limit=5))
            show("KEY_ZERO32_AUDIT_AFTER_RESTART", kk.call("rde_audit_log", limit=2))
            print("KEY_ZERO32_AUDIT_FILE:", json.dumps({"size_before": orig_audit_size, "size_after": kk.audit_log.stat().st_size}))
            kk.stop()

            # 8b: truncate key to 0 bytes -> loader silently regenerates.
            keypath.write_bytes(b"")
            kk.start()
            show("KEY_TRUNC0_KIN_LIST", kk.call("oss_kinematic_ledger_list", workspace_root=str(wsq), limit=5))
            print("KEY_TRUNC0_AFTER:", json.dumps({"size": keypath.stat().st_size, "changed": keypath.read_bytes() != orig_key,
                                                   "sha16": sha(keypath)}))
            kk.stop()

            # 8c: missing key -> loader regenerates.
            key_trash = kk.root / "trash-anchor-key"
            key_trash.mkdir(exist_ok=True)
            mv(keypath, key_trash, "orig-key-moved")
            kk.start()
            show("KEY_MISSING_KIN_LIST", kk.call("oss_kinematic_ledger_list", workspace_root=str(wsq), limit=5))
            print("KEY_MISSING_AFTER:", json.dumps({"exists": keypath.exists(), "size": keypath.stat().st_size if keypath.exists() else None}))
            kk.stop()

            # 8d: symlink key -> load fails -> Signer unavailable; RBAC falls back ephemeral.
            mv(keypath, key_trash, "orig-key2-moved")
            os.symlink("/tmp/opencode/not-a-real-anchor-key", keypath)
            kk.start()
            show("KEY_SYMLINK_KIN_LIST", kk.call("oss_kinematic_ledger_list", workspace_root=str(wsq), limit=5))
            show("KEY_SYMLINK_DIAG_PING", kk.call("ping"))
            kk.stop()

            # 8e: mode 0644 key is accepted without mode check, restore original key first.
            if keypath.is_symlink():
                os.rename(keypath, kk.root / "trash-anchor-key3")
            keypath.write_bytes(orig_key)
            os.chmod(keypath, 0o644)
            kk.start()
            show("KEY_MODE_0644_KIN_LIST", kk.call("oss_kinematic_ledger_list", workspace_root=str(wsq), limit=5))
            show("KEY_MODE_0644_AUDIT_ATTACH", kk.call("rde_audit_log", limit=1))
            kk.stop()

            # 8f: restore original key+mode, recover both journal and audit tail? Audit had been reset silently.
            os.chmod(keypath, 0o600)
            kk.start()
            show("KEY_RESTORED_KIN_LIST", kk.call("oss_kinematic_ledger_list", workspace_root=str(wsq), limit=5))
            show("KEY_RESTORED_AUDIT", kk.call("rde_audit_log", limit=2))
            kk.stop()
        finally:
            kk.stop()
    finally:
        k.stop()


if __name__ == "__main__":
    main()
