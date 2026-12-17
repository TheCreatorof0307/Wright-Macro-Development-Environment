#!/usr/bin/env python3
"""Pod K3 gap checks: common sealed-file attack matrix + audit tamper checkpoint."""
import os, sys, json, shutil, sqlite3, hashlib
sys.path.insert(0, os.path.dirname(__file__))
from k3_rpc import Kernel

def line(tag, resp):
    keep = {k: v for k, v in resp.items() if k in
            ("ok", "code", "error", "status", "valid", "chain_valid", "audit_seq",
             "alg", "domain", "public_fingerprint", "anchor_mac", "total_executions")}
    print(f"[{tag}] {json.dumps(keep, sort_keys=True)}")

def normalize(ws):
    w = ws / ".wright"
    if w.is_dir():
        os.chmod(w, 0o700)
        for p in w.iterdir():
            if p.is_file() and not p.is_symlink():
                os.chmod(p, 0o600)

def mk_art(k, tag):
    w = k.root / f"ws_{tag}"; w.mkdir(mode=0o700)
    k.call("artifact_upsert", {"workspace_root": str(w), "artifact_id": "a1", "kind": "Plan",
        "title": "T", "content_md": "body", "run_id": "r"})
    return w

def mk_fleet(k, tag):
    w = k.root / f"ws_{tag}"; w.mkdir(mode=0o700)
    f = w / "fake.elf"; f.write_bytes(b"\x7fELF")
    k.call("oss_target_register", {"workspace_root": str(w), "target_id": "t1",
        "kind": "QemuX86BareMetal", "kernel_elf_path": str(f)})
    return w

def mk_op(k, tag):
    w = k.root / f"ws_{tag}"; w.mkdir(mode=0o700)
    k.call("oss_operator_observe", {"workspace_root": str(w), "signal_kind": "file_open",
        "subject": "a", "duration_ms": 1})
    return w

def main():
    k = Kernel("gaps").start()
    try:
        # artifacts file-level attacks
        for tag, mutate in [
            ("art_trunc0", lambda w: open(w / ".wright/artifacts.db", "r+b").truncate(0)),
            ("art_symlink_db", lambda w: (shutil.copy(w / ".wright/artifacts.db", w / "x.db"),
                os.chmod(w / "x.db", 0o600),
                os.rename(w / ".wright/artifacts.db", w / ".wright/orig.db"),
                os.symlink(w / "x.db", w / ".wright/artifacts.db"))),
            ("art_hardlink_db", lambda w: os.link(w / ".wright/artifacts.db", w / ".wright/hard.db")),
            ("art_wright_symlink", lambda w: (shutil.copytree(w / ".wright", w / "realwright"),
                shutil.rmtree(w / ".wright"), os.symlink(w / "realwright", w / ".wright"))),
        ]:
            w = mk_art(k, tag); mutate(w)
            line(tag, k.call("artifact_list", {"workspace_root": str(w)}))
            line(tag + ".ping", {"ok": k.call("ping").get("ok")})

        # fleet file-level attacks
        for tag, mutate in [
            ("fleet_trunc0", lambda w: open(w / ".wright/oss_fleet.db", "r+b").truncate(0)),
            ("fleet_symlink_db", lambda w: (shutil.copy(w / ".wright/oss_fleet.db", w / "x.db"),
                os.chmod(w / "x.db", 0o600),
                os.rename(w / ".wright/oss_fleet.db", w / ".wright/orig.db"),
                os.symlink(w / "x.db", w / ".wright/oss_fleet.db"))),
            ("fleet_wright_symlink", lambda w: (shutil.copytree(w / ".wright", w / "realwright"),
                shutil.rmtree(w / ".wright"), os.symlink(w / "realwright", w / ".wright"))),
        ]:
            w = mk_fleet(k, tag); mutate(w)
            line(tag, k.call("oss_target_list", {"workspace_root": str(w)}))
            line(tag + ".ping", {"ok": k.call("ping").get("ok")})

        # operator model file-level attacks
        for tag, mutate in [
            ("op_trunc0", lambda w: open(w / ".wright/oss_operator_model.db", "r+b").truncate(0)),
            ("op_symlink_db", lambda w: (shutil.copy(w / ".wright/oss_operator_model.db", w / "x.db"),
                os.chmod(w / "x.db", 0o600),
                os.rename(w / ".wright/oss_operator_model.db", w / ".wright/orig.db"),
                os.symlink(w / "x.db", w / ".wright/oss_operator_model.db"))),
            ("op_wright_symlink", lambda w: (shutil.copytree(w / ".wright", w / "realwright"),
                shutil.rmtree(w / ".wright"), os.symlink(w / "realwright", w / ".wright"))),
        ]:
            w = mk_op(k, tag); mutate(w)
            line(tag, k.call("oss_operator_model_snapshot", {"workspace_root": str(w)}))
            line(tag + ".ping", {"ok": k.call("ping").get("ok")})
    finally:
        k.stop()
        print(f"[k3-gaps] sandbox={k.root}")

    # audit log tamper -> restart -> sign checkpoint from reset in-memory chain
    ka = Kernel("gaps_audit").start()
    try:
        for _ in range(3):
            ka.call("rde_audit_log", {"limit": 1})
        before = ka.audit_log.read_bytes()
        run_files = sorted(p.name for p in ka.sock_dir.iterdir())
        print(f"[gaps_audit.files] run_dir_files={run_files} lines_before={len(before.splitlines())}")
        ka.stop()
        lines = before.splitlines()
        obj = json.loads(lines[1])
        obj["entry_hash"] = ("f" if not obj["entry_hash"].startswith("f") else "0") + obj["entry_hash"][1:]
        lines[1] = json.dumps(obj, separators=(",", ":")).encode()
        ka.audit_log.write_bytes(b"\n".join(lines) + b"\n")
        os.chmod(ka.audit_log, 0o600)
        ka.start()
        line("gaps_audit.ping_after_tampered_restart", {"ok": ka.call("ping").get("ok")})
        line("gaps_audit.audit_log", ka.call("rde_audit_log", {"limit": 2}))
        chk = ka.call("pq_sign_audit_checkpoint")
        line("gaps_audit.sign_checkpoint_on_reset_chain", chk)
        print(f"[gaps_audit.file_unchanged] {len(ka.audit_log.read_bytes()) == len(before)}")
    finally:
        ka.stop()
        print(f"[k3-gaps-audit] sandbox={ka.root}")

if __name__ == "__main__":
    main()
