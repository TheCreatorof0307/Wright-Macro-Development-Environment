#!/usr/bin/env python3
"""Pod K2 probe: corruption of .wright authenticated state journals.

Prints one verbatim JSON line per probe (timing fields removed for readability,
all payload/error fields preserved). Uses isolated temp dirs only; temp copies
are moved to a trash/ archive instead of deleted.
"""
from __future__ import annotations

import hashlib
import json
import os
import shutil
import stat
from pathlib import Path

from k2_rpc import TempKernel, make_workspace

TIMING = {"kernel_us", "kernel_ns", "queue_wait_ns", "exec_ns"}


def compact(resp):
    if isinstance(resp, dict):
        return {k: v for k, v in resp.items() if k not in TIMING}
    return resp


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


def reset(ws: Path, backup: Path, trash: Path, tag: str):
    w = ws / ".wright"
    if w.exists() or w.is_symlink():
        if w.is_dir() and not w.is_symlink():
            # ensure we can read/move if perms were zeroed
            try:
                os.chmod(w, 0o700)
            except PermissionError:
                pass
        os.rename(w, trash / f"reset-{tag}-{os.urandom(3).hex()}")
    shutil.copytree(backup, w, symlinks=False)


def files_for(prefix: str):
    return [
        f"{prefix}.db",
        f"{prefix}.db-wal",
        f"{prefix}.db-shm",
        f"{prefix}.anchor",
        f"{prefix}.lock",
    ]


def corrupt(case: str, ws: Path, backup: Path, trash: Path, prefix: str):
    w = ws / ".wright"
    db = w / f"{prefix}.db"
    anchor = w / f"{prefix}.anchor"
    lock = w / f"{prefix}.lock"
    wal = w / f"{prefix}.db-wal"
    shm = w / f"{prefix}.db-shm"
    if case == "truncate_db_zero":
        db.write_bytes(b"")
    elif case == "truncate_db_half":
        data = db.read_bytes()
        db.write_bytes(data[: len(data) // 2])
    elif case == "db_junk":
        db.write_bytes(b"not a sqlite database\x00" * 128)
    elif case == "anchor_zero":
        anchor.write_bytes(b"")
    elif case == "anchor_edit_1hex":
        s = anchor.read_text()
        s = ("1" if s[0] == "0" else "0") + s[1:]
        anchor.write_text(s)
    elif case == "anchor_oversize":
        anchor.write_bytes(anchor.read_bytes() + b"aa" * 128)
    elif case == "anchor_non_hex":
        anchor.write_bytes(b"z" * 64)
    elif case == "db_oversize_sparse":
        os.truncate(db, 32 * 1024 * 1024 + 1)
    elif case == "db_33mb_zeros":
        db.write_bytes(b"")
        os.truncate(db, 33 * 1024 * 1024)
    elif case == "chmod_db_000":
        os.chmod(db, 0)
    elif case == "chmod_db_0644":
        os.chmod(db, 0o644)
    elif case == "chmod_anchor_000":
        os.chmod(anchor, 0)
    elif case == "chmod_anchor_0644":
        os.chmod(anchor, 0o644)
    elif case == "chmod_lock_0644":
        os.chmod(lock, 0o644)
    elif case == "lock_nonempty":
        lock.write_bytes(b"x")
    elif case == "lock_symlink":
        mv(lock, trash, f"{prefix}-lock-orig")
        os.symlink("some-target", lock)
    elif case == "db_symlink":
        target = trash / f"{prefix}-db-real-{os.urandom(2).hex()}"
        os.rename(db, target)
        os.symlink(target, db)
    elif case == "anchor_symlink":
        target = trash / f"{prefix}-anchor-real-{os.urandom(2).hex()}"
        os.rename(anchor, target)
        os.symlink(target, anchor)
    elif case == "db_is_dir":
        mv(db, trash, f"{prefix}-db-orig")
        db.mkdir(mode=0o700)
    elif case == "db_hardlink":
        clone = w / f"{prefix}.clone"
        shutil.copy2(db, clone)
        mv(db, trash, f"{prefix}-db-orig")
        os.link(clone, db)
        clone.unlink()
    elif case == "missing_anchor":
        mv(anchor, trash, f"{prefix}-anchor")
    elif case == "missing_db":
        mv(db, trash, f"{prefix}-db")
    elif case == "missing_db_anchor_keep_sidecars":
        mv(db, trash, f"{prefix}-db")
        mv(anchor, trash, f"{prefix}-anchor")
    elif case == "missing_all_journal_files":
        for f in files_for(prefix):
            mv(w / f, trash, f"{prefix}-{f}")
    elif case == "missing_wal_shm_only":
        mv(wal, trash, f"{prefix}-wal")
        mv(shm, trash, f"{prefix}-shm")
    elif case == "wal_oversize_sparse":
        with open(wal, "wb") as fh:
            fh.truncate(65 * 1024 * 1024)
    elif case == "dir_mode_000":
        os.chmod(w, 0)
    elif case == "dir_mode_0755":
        os.chmod(w, 0o755)
    elif case == "dir_0555_update":
        os.chmod(w, 0o555)
    elif case == "wright_symlink":
        d = ws.parent / f"{ws.name}-symlink-target"
        if d.exists():
            mv(d, trash, "symlink-target-old")
        os.rename(w, trash / f"{prefix}-dir-orig")
        shutil.copytree(backup, d, symlinks=False)
        os.symlink(d, w)
    elif case == "wright_is_file":
        mv(w, trash, f"{prefix}-dir-orig")
        w.write_text("not a directory\n")
    elif case == "orphan_sidecar_only":
        for f in [f"{prefix}.db", f"{prefix}.anchor", f"{prefix}.lock"]:
            mv(w / f, trash, f"{prefix}-{f}")
    else:
        raise ValueError(case)


def call_list(k: TempKernel, ws: Path, method: str):
    if method == "oss_kinematic_ledger_list":
        return k.call(method, workspace_root=str(ws), limit=5)
    return k.call(method, workspace_root=str(ws))


def decorate(method_resp):
    """Reduce bulky records while retaining error/count/anchor truth."""
    d = compact(method_resp)
    if isinstance(d, dict):
        for key in ("records", "targets"):
            if key in d and isinstance(d[key], list):
                d[f"{key}_count"] = len(d[key])
                if key == "records":
                    d.pop(key)
        if "artifacts" in d and isinstance(d["artifacts"], list):
            d["artifacts_count"] = len(d["artifacts"])
            d["artifacts"] = [
                {k: a.get(k) for k in ("artifact_id", "revision", "approval_state", "kind")}
                for a in d["artifacts"]
            ]
    return d


def main():
    k = TempKernel("matrix")
    print(f"META root={k.root} kernel={Path('/mnt/kira1/build/wright-sde/cargo/release/wright-kerneld')}")
    rc = None
    try:
        k.start()
        ws = make_workspace(k.root, "ws")
        # Populate every journal via real RPCs.
        show("POPULATE kin1", k.call("oss_kinematic_rebalance", workspace_root=str(ws)))
        show("POPULATE kin2", k.call("oss_kinematic_rebalance", workspace_root=str(ws), active_background_jobs=2))
        show("POPULATE flight1", k.call("flight_record_event", workspace_root=str(ws), run_id="r1", stage="s1",
                                       input_blake3="a" * 64, output_blake3="b" * 64, exit_code=0))
        show("POPULATE flight2", k.call("flight_record_event", workspace_root=str(ws), run_id="r1", stage="s2",
                                       input_blake3="c" * 64, output_blake3="d" * 64, exit_code=0))
        show("POPULATE artifact", k.call("artifact_upsert", workspace_root=str(ws), artifact_id="art1", kind="plan",
                                        title="T", content_md="state corruption test artifact", request_review=False))
        show("POPULATE fleet", k.call("oss_target_register", workspace_root=str(ws), target_id="tgt1",
                                     kind="QemuX86BareMetal", kernel_elf_path="/bin/true"))
        print("BASELINE_FILES: " + json.dumps({
            n: {"size": (ws / ".wright" / n).stat().st_size, "mode": oct(stat.S_IMODE((ws / ".wright" / n).stat().st_mode))}
            for n in sorted(os.listdir(ws / ".wright"))
        }, sort_keys=True))
        base_kin = decorate(call_list(k, ws, "oss_kinematic_ledger_list"))
        base_flight = decorate(call_list(k, ws, "flight_list_runs"))
        base_art = decorate(call_list(k, ws, "artifact_list"))
        base_fleet = decorate(call_list(k, ws, "oss_target_list"))
        show("BASELINE kin_list", base_kin)
        show("BASELINE flight_list", base_flight)
        show("BASELINE artifact_list", base_art)
        show("BASELINE fleet_list", base_fleet)
        print("BASELINE_ANCHORS: " + json.dumps({
            "kin": base_kin.get("anchor_mac"), "flight": base_flight.get("anchor_mac"),
            "artifact": base_art.get("anchor_mac"), "fleet": base_fleet.get("anchor_mac"),
        }, sort_keys=True))
        # stop cleanly and snapshot valid backup of workspace .wright
        print("STOP1_RC:", k.stop())
        backup = k.root / "backup-wright"
        shutil.copytree(ws / ".wright", backup, symlinks=False)
        print("BACKUP_CREATED: " + str(backup))

        # Restart daemon; note valid audit log exists from first run.
        k.start()
        print("RESTART_PING:", json.dumps(compact(k.call("ping"))))
        trash = k.root / "trash"
        trash.mkdir(mode=0o700)
        mode = k.call("rde_audit_log", limit=2)
        show("RESTART rde_audit_log", mode)

        # Full corruption matrix on the kinematic journal.
        matrix = [
            "truncate_db_zero", "truncate_db_half", "db_junk", "anchor_zero", "anchor_edit_1hex",
            "anchor_oversize", "anchor_non_hex", "db_oversize_sparse", "db_33mb_zeros",
            "chmod_db_000", "chmod_db_0644", "chmod_anchor_000", "chmod_anchor_0644",
            "chmod_lock_0644", "lock_nonempty", "lock_symlink", "db_symlink", "anchor_symlink",
            "db_is_dir", "db_hardlink", "missing_anchor", "missing_db",
            "missing_db_anchor_keep_sidecars", "missing_all_journal_files",
            "missing_wal_shm_only", "wal_oversize_sparse", "dir_mode_000", "dir_mode_0755",
            "wright_symlink", "wright_is_file", "orphan_sidecar_only",
        ]
        for case in matrix:
            reset(ws, backup, trash, f"kin-{case}")
            corrupt(case, ws, backup, trash, "oss_kinematics")
            before = None
            if case == "dir_mode_0755":
                before = oct(stat.S_IMODE((ws / ".wright").stat().st_mode))
            try:
                resp = decorate(call_list(k, ws, "oss_kinematic_ledger_list"))
            except Exception as e:
                resp = {"PROBE_EXCEPTION": f"{type(e).__name__}: {e}"}
            extra = ""
            if case == "dir_mode_0755":
                after = oct(stat.S_IMODE((ws / ".wright").stat().st_mode))
                extra = f" wright_mode_before={before} after={after}"
            alive = k.alive()
            print(f"CASE kin/{case}: {json.dumps(resp, sort_keys=True, separators=(',', ':'))} daemon_alive={alive}{extra}", flush=True)

        # Missing state read + write: does write silently recreate a new empty ledger?
        reset(ws, backup, trash, "kin-recreate")
        corrupt("missing_all_journal_files", ws, backup, trash, "oss_kinematics")
        show("MISSING_ALL_READ_BEFORE_WRITE", decorate(call_list(k, ws, "oss_kinematic_ledger_list")))
        show("MISSING_ALL_WRITE_RECREATES", k.call("oss_kinematic_rebalance", workspace_root=str(ws)))
        show("MISSING_ALL_READ_AFTER_WRITE", decorate(call_list(k, ws, "oss_kinematic_ledger_list")))

        # Write on tampered anchor: fail and preserve bytes.
        reset(ws, backup, trash, "kin-tamper-write")
        corrupt("anchor_edit_1hex", ws, backup, trash, "oss_kinematics")
        ah_before = sha(ws / ".wright/oss_kinematics.anchor")
        db_before = sha(ws / ".wright/oss_kinematics.db")
        show("TAMPERED_WRITE", k.call("oss_kinematic_rebalance", workspace_root=str(ws)))
        print("TAMPERED_WRITE_BYTES_UNCHANGED: " + json.dumps({
            "anchor_same": ah_before == sha(ws / ".wright/oss_kinematics.anchor"),
            "db_same": db_before == sha(ws / ".wright/oss_kinematics.db"),
            "anchor_size": (ws / ".wright/oss_kinematics.anchor").stat().st_size,
        }))
        show("TAMPERED_READ_AFTER_WRITE", decorate(call_list(k, ws, "oss_kinematic_ledger_list")))

        # Read-only .wright dir update: must error and not corrupt.
        reset(ws, backup, trash, "kin-ro-dir")
        corrupt("dir_0555_update", ws, backup, trash, "oss_kinematics")
        try:
            show("RO_DIR_WRITE", k.call("oss_kinematic_rebalance", workspace_root=str(ws)))
            ro_exc = None
        except Exception as e:
            ro_exc = f"{type(e).__name__}: {e}"
            print("RO_DIR_WRITE_EXCEPTION:", ro_exc)
        os.chmod(ws / ".wright", 0o700)
        show("RO_DIR_READ_AFTER_RESTORE_MODE", decorate(call_list(k, ws, "oss_kinematic_ledger_list")))

        # Representative matrix on the other three journals.
        others = [
            ("flight", "flight_recorder", "flight_list_runs"),
            ("artifact", "artifacts", "artifact_list"),
            ("fleet", "oss_fleet", "oss_target_list"),
        ]
        rep_cases = ["truncate_db_zero", "db_junk", "anchor_zero", "anchor_edit_1hex",
                     "chmod_db_000", "db_symlink", "missing_anchor", "missing_all_journal_files"]
        for jname, prefix, method in others:
            for case in rep_cases:
                reset(ws, backup, trash, f"{jname}-{case}")
                corrupt(case, ws, backup, trash, prefix)
                try:
                    resp = decorate(call_list(k, ws, method))
                except Exception as e:
                    resp = {"PROBE_EXCEPTION": f"{type(e).__name__}: {e}"}
                print(f"CASE {jname}/{case}: {json.dumps(resp, sort_keys=True, separators=(',', ':'))} daemon_alive={k.alive()}", flush=True)

        # Backup restore verification: corrupt, then restore backup fully.
        reset(ws, backup, trash, "recovery")
        corrupt("db_junk", ws, backup, trash, "oss_kinematics")
        show("RECOVERY_CORRUPT_PRE", decorate(call_list(k, ws, "oss_kinematic_ledger_list")))
        reset(ws, backup, trash, "recovery-restore")
        rec = decorate(call_list(k, ws, "oss_kinematic_ledger_list"))
        show("RECOVERY_RESTORED", rec)
        print("RECOVERY_ANCHOR_MATCH: " + json.dumps({
            "kin": rec.get("anchor_mac") == base_kin.get("anchor_mac"),
            "flight": call_list(k, ws, "flight_list_runs").get("anchor_mac") == base_flight.get("anchor_mac"),
            "artifact": call_list(k, ws, "artifact_list").get("anchor_mac") == base_art.get("anchor_mac"),
            "fleet": call_list(k, ws, "oss_target_list").get("anchor_mac") == base_fleet.get("anchor_mac"),
        }, sort_keys=True))
        # Audit log continued across restart?
        print("AUDIT_FILE_SIZE_AFTER_RESTART_RPCS:", k.audit_log.stat().st_size if k.audit_log.exists() else None)
        print("DAEMON_ALIVE_FINAL:", k.alive())
        print("KERNELD_STDERR_TAIL: " + json.dumps(k.stderr_text()[-800:]))
    finally:
        rc = k.stop()
        print("FINAL_STOP_RC:", rc)


if __name__ == "__main__":
    main()
