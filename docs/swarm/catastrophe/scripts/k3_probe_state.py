#!/usr/bin/env python3
"""Pod K3 Probe 3: artifacts / fleet / operator model / RDE / RBAC audit tamper & authz."""
import os, sys, json, shutil, sqlite3, hashlib, pathlib, time
sys.path.insert(0, os.path.dirname(__file__))
from k3_rpc import Kernel

SECRET_KEYS = {"session_token", "principal_secret", "shm_mac_key"}


def redact(obj):
    if isinstance(obj, dict):
        out = {}
        for k, v in obj.items():
            if k in SECRET_KEYS:
                out[k] = "<redacted>" + (f"[len={len(v)}]" if isinstance(v, str) else "")
            else:
                out[k] = redact(v)
        return out
    if isinstance(obj, list):
        return [redact(x) for x in obj]
    return obj


def line(tag, resp):
    print(f"[{tag}] {json.dumps(redact(resp), sort_keys=True)}")


def normalize(ws):
    w = ws / ".wright"
    if w.is_dir():
        os.chmod(w, 0o700)
        for p in w.iterdir():
            if p.is_file() and not p.is_symlink():
                os.chmod(p, 0o600)


def tamper_sql(path, sql, params=()):
    c = sqlite3.connect(str(path))
    c.execute(sql, params)
    c.commit()
    c.close()


def mkws(k, tag):
    ws = k.root / f"ws_{tag}"
    ws.mkdir(mode=0o700, exist_ok=True)
    return ws


# ---------------------------------------------------------------- artifacts
def probe_artifacts(k):
    ws = mkws(k, "art")
    r = k.call("artifact_upsert", {"workspace_root": str(ws), "artifact_id": "art1", "kind": "Plan",
        "title": "Plan A", "content_md": "hello artifact", "run_id": "r1", "request_review": True})
    line("art.upsert", r)
    line("art.list", k.call("artifact_list", {"workspace_root": str(ws)}))
    line("art.get", k.call("artifact_get", {"workspace_root": str(ws), "artifact_id": "art1"}))
    line("art.verify", k.call("artifact_verify", {"workspace_root": str(ws), "artifact_id": "art1"}))
    line("art.review_approve", k.call("artifact_review", {"workspace_root": str(ws), "artifact_id": "art1",
        "expected_rev": 1, "approve": True, "note": "ok"}))
    line("art.review_stale_rev", k.call("artifact_review", {"workspace_root": str(ws), "artifact_id": "art1",
        "expected_rev": 1, "approve": False, "note": "stale"}))

    obs = k.call("rde_session_open", {"actor_id": "obs-art", "role": "ReadOnlyObserver", "requested_tier": 0, "label": "obs"})
    line("art.open_observer", obs)
    otok = obs.get("session_token")
    line("art.observer_review", k.call("artifact_review", {"workspace_root": str(ws), "artifact_id": "art1",
        "expected_rev": 2, "approve": True}, token=otok))
    line("art.observer_upsert", k.call("artifact_upsert", {"workspace_root": str(ws), "artifact_id": "evil",
        "kind": "Plan", "title": "x", "content_md": "y"}, token=otok))
    line("art.observer_delete", k.call("artifact_delete", {"workspace_root": str(ws), "artifact_id": "art1"}, token=otok))
    line("art.delete_as_operator", k.call("artifact_delete", {"workspace_root": str(ws), "artifact_id": "art1"}))

    # tamper cases
    def mk_art(tag):
        w = mkws(k, tag)
        k.call("artifact_upsert", {"workspace_root": str(w), "artifact_id": "a1", "kind": "Plan",
            "title": "Plan A", "content_md": "hello artifact", "run_id": "r1", "request_review": True})
        k.call("artifact_upsert", {"workspace_root": str(w), "artifact_id": "a1", "kind": "Plan",
            "title": "Plan A rev2", "content_md": "hello artifact v2", "run_id": "r1", "request_review": True})
        return w

    def art_case(tag, mutate, op="artifact_list"):
        w = mk_art(f"art_{tag}")
        mutate(w)
        params = {"workspace_root": str(w)}
        if op == "artifact_verify":
            params["artifact_id"] = "a1"
        elif op == "artifact_upsert":
            params.update({"artifact_id": "a2", "kind": "Plan", "title": "t", "content_md": "x"})
        r = k.call(op, params)
        line(f"art.tamper.{tag}", r)
        line(f"art.tamper.{tag}.ping_after", {"ok": k.call("ping").get("ok")})

    dbname = ".wright/artifacts.db"
    art_case("update_title", lambda w: (tamper_sql(w / dbname, "UPDATE artifacts SET title='EVIL' WHERE artifact_id='a1'"), normalize(w)))
    art_case("update_chunk", lambda w: (tamper_sql(w / dbname, "UPDATE artifact_chunks SET data=X'00' WHERE artifact_id='a1' AND part=1"), normalize(w)))
    art_case("update_revision", lambda w: (tamper_sql(w / dbname, "UPDATE artifacts SET revision=99 WHERE artifact_id='a1'"), normalize(w)))
    art_case("delete_row", lambda w: (tamper_sql(w / dbname, "DELETE FROM artifacts WHERE artifact_id='a1'"), normalize(w)))
    art_case("anchor_flip", lambda w: (lambda p: (p.write_bytes(bytes([0 if p.read_bytes()[0] != 48 else 49]) + p.read_bytes()[1:])))(w / ".wright/artifacts.anchor"))
    art_case("anchor_missing", lambda w: os.rename(w / ".wright/artifacts.anchor", w / ".wright/a.bak"))
    art_case("db_chmod_644", lambda w: os.chmod(w / dbname, 0o644))
    art_case("extra_schema", lambda w: (tamper_sql(w / dbname, "CREATE TABLE evil(x INTEGER)"), normalize(w)))
    art_case("verify_after_chunk_tamper", lambda w: (tamper_sql(w / dbname, "UPDATE artifact_chunks SET data=X'00' WHERE artifact_id='a1' AND part=0"), normalize(w)), op="artifact_verify")
    art_case("upsert_after_tamper", lambda w: (tamper_sql(w / dbname, "UPDATE artifacts SET title='EVIL' WHERE artifact_id='a1'"), normalize(w)), op="artifact_upsert")

    # transplant
    src = mk_art("art_src")
    dst = mkws(k, "art_dst")
    (dst / ".wright").mkdir(mode=0o700)
    for n in ["artifacts.db", "artifacts.anchor", "artifacts.lock"]:
        shutil.copy(src / ".wright" / n, dst / ".wright" / n)
        os.chmod(dst / ".wright" / n, 0o600)
    line("art.transplant.other_ws", k.call("artifact_list", {"workspace_root": str(dst)}))


# ---------------------------------------------------------------- fleet
def probe_fleet(k):
    ws = mkws(k, "fleet")
    elf = ws / "fake.elf"
    elf.write_bytes(b"\x7fELF-fake")
    line("fleet.register", k.call("oss_target_register", {"workspace_root": str(ws), "target_id": "tgt1",
        "kind": "QemuX86BareMetal", "kernel_elf_path": str(elf)}))
    elf2 = ws / "fake2.elf"; elf2.write_bytes(b"\x7fELF2")
    line("fleet.register2", k.call("oss_target_register", {"workspace_root": str(ws), "target_id": "tgt2",
        "kind": "AirGapSandbox", "kernel_elf_path": str(elf2)}))
    line("fleet.list", k.call("oss_target_list", {"workspace_root": str(ws)}))
    line("fleet.remove", k.call("oss_target_remove", {"workspace_root": str(ws), "target_id": "tgt1"}))
    line("fleet.remove_missing", k.call("oss_target_remove", {"workspace_root": str(ws), "target_id": "nope"}))
    line("fleet.deploy_unknown", k.call("oss_fleet_deploy_qemu", {"workspace_root": str(ws), "target_id": "nope", "bundle_id": "b1"}))
    line("fleet.register_bad_path", k.call("oss_target_register", {"workspace_root": str(ws), "target_id": "tgt3",
        "kind": "QemuX86BareMetal", "kernel_elf_path": "../../etc/passwd"}))
    obs = k.call("rde_session_open", {"actor_id": "obs-fleet", "role": "ReadOnlyObserver", "requested_tier": 0, "label": "o"})
    ver = k.call("rde_session_open", {"actor_id": "ver-fleet", "role": "VerifierNode", "requested_tier": 2, "label": "v"})
    line("fleet.observer_register", k.call("oss_target_register", {"workspace_root": str(ws), "target_id": "tgt4",
        "kind": "QemuX86BareMetal", "kernel_elf_path": str(elf)}, token=obs.get("session_token")))
    line("fleet.verifier_register", k.call("oss_target_register", {"workspace_root": str(ws), "target_id": "tgt4",
        "kind": "QemuX86BareMetal", "kernel_elf_path": str(elf)}, token=ver.get("session_token")))
    line("fleet.observer_deploy", k.call("oss_fleet_deploy_qemu", {"workspace_root": str(ws), "target_id": "tgt2",
        "bundle_id": "b1"}, token=obs.get("session_token")))

    def mk_fleet(tag):
        w = mkws(k, tag)
        f = w / "fake.elf"; f.write_bytes(b"\x7fELF-fake")
        for i in (1, 2):
            k.call("oss_target_register", {"workspace_root": str(w), "target_id": f"t{i}",
                "kind": "QemuX86BareMetal", "kernel_elf_path": str(f)})
        return w

    def fleet_case(tag, mutate):
        w = mk_fleet(f"fleet_{tag}")
        mutate(w)
        r = k.call("oss_target_list", {"workspace_root": str(w)})
        line(f"fleet.tamper.{tag}", r)
        line(f"fleet.tamper.{tag}.ping_after", {"ok": k.call("ping").get("ok")})

    fdb = ".wright/oss_fleet.db"
    fleet_case("update_fields", lambda w: (tamper_sql(w / fdb, "UPDATE events SET fields=x'00' WHERE seq=1"), normalize(w)))
    fleet_case("update_entry_mac", lambda w: (tamper_sql(w / fdb, "UPDATE events SET entry_mac='" + "0"*64 + "' WHERE seq=2"), normalize(w)))
    fleet_case("delete_middle", lambda w: (tamper_sql(w / fdb, "DELETE FROM events WHERE seq=1"), normalize(w)))
    fleet_case("anchor_flip", lambda w: (lambda p: (p.write_bytes(bytes([0 if p.read_bytes()[0] != 48 else 49]) + p.read_bytes()[1:])))(w / ".wright/oss_fleet.anchor"))
    fleet_case("anchor_missing", lambda w: os.rename(w / ".wright/oss_fleet.anchor", w / ".wright/a.bak"))
    fleet_case("db_chmod_644", lambda w: os.chmod(w / fdb, 0o644))

    src = mk_fleet("fleet_src"); dst = mkws(k, "fleet_dst"); (dst / ".wright").mkdir(mode=0o700)
    for n in ["oss_fleet.db", "oss_fleet.anchor", "oss_fleet.lock"]:
        shutil.copy(src / ".wright" / n, dst / ".wright" / n); os.chmod(dst / ".wright" / n, 0o600)
    line("fleet.transplant.other_ws", k.call("oss_target_list", {"workspace_root": str(dst)}))


# ---------------------------------------------------------------- operator model
def probe_operator(k):
    ws = mkws(k, "op")
    line("op.observe", k.call("oss_operator_observe", {"workspace_root": str(ws), "signal_kind": "file_open",
        "subject": "src/main.rs", "duration_ms": 1500}))
    line("op.snapshot", k.call("oss_operator_model_snapshot", {"workspace_root": str(ws)}))
    line("op.evolve", k.call("oss_workspace_evolve", {"workspace_root": str(ws), "context": "SystemsKernel"}))
    line("op.kin_after_evolve", k.call("oss_kinematic_ledger_list", {"workspace_root": str(ws)}))
    line("op.revert", k.call("oss_workspace_revert_evolution", {"workspace_root": str(ws)}))
    obs = k.call("rde_session_open", {"actor_id": "obs-op", "role": "ReadOnlyObserver", "requested_tier": 0, "label": "o"})
    line("op.observer_observe", k.call("oss_operator_observe", {"workspace_root": str(ws), "signal_kind": "file_open",
        "subject": "x", "duration_ms": 1}, token=obs.get("session_token")))

    def mk_op(tag):
        w = mkws(k, tag)
        k.call("oss_operator_observe", {"workspace_root": str(w), "signal_kind": "file_open", "subject": "a", "duration_ms": 1})
        k.call("oss_operator_observe", {"workspace_root": str(w), "signal_kind": "file_open", "subject": "b", "duration_ms": 1})
        return w

    def op_case(tag, mutate):
        w = mk_op(f"op_{tag}")
        mutate(w)
        line(f"op.tamper.{tag}", k.call("oss_operator_model_snapshot", {"workspace_root": str(w)}))
        line(f"op.tamper.{tag}.ping_after", {"ok": k.call("ping").get("ok")})

    odb = ".wright/oss_operator_model.db"
    op_case("update_fields", lambda w: (tamper_sql(w / odb, "UPDATE events SET fields=x'00' WHERE seq=1"), normalize(w)))
    op_case("delete_middle", lambda w: (tamper_sql(w / odb, "DELETE FROM events WHERE seq=1"), normalize(w)))
    op_case("anchor_flip", lambda w: (lambda p: (p.write_bytes(bytes([0 if p.read_bytes()[0] != 48 else 49]) + p.read_bytes()[1:])))(w / ".wright/oss_operator_model.anchor"))
    op_case("anchor_missing", lambda w: os.rename(w / ".wright/oss_operator_model.anchor", w / ".wright/a.bak"))

    # split-brain: corrupt ONLY kinematics ledger, then evolve workspace -> operator model mutation vs ledger failure
    w = mkws(k, "op_split")
    k.call("oss_operator_observe", {"workspace_root": str(w), "signal_kind": "file_open", "subject": "a", "duration_ms": 1})
    k.call("oss_kinematic_rebalance", {"workspace_root": str(w), "active_background_jobs": 0})
    tamper_sql(w / ".wright/oss_kinematics.db", "UPDATE events SET fields=x'00' WHERE seq=1")
    normalize(w)
    line("op_split.evolve_with_bad_kin_ledger", k.call("oss_workspace_evolve", {"workspace_root": str(w), "context": "SecurityAndAudit"}))
    line("op_split.model_snapshot_after", k.call("oss_operator_model_snapshot", {"workspace_root": str(w)}))
    line("op_split.kin_list_after", k.call("oss_kinematic_ledger_list", {"workspace_root": str(w)}))


# ---------------------------------------------------------------- RDE / RBAC / principals
def probe_rbac(k):
    boot = k.token
    line("rbac.no_token_ping", k.call("ping", token=None))
    line("rbac.empty_token_ping", k.call("ping", token=""))
    line("rbac.bogus_token_ping", k.call("ping", token="f" * 64))
    line("rbac.unknown_method", k.call("no_such_method"))

    sess = {}
    for name, role, tier in [("obs", "ReadOnlyObserver", 0), ("nmi", "NmiWorker", 1),
                             ("ver", "VerifierNode", 2), ("hum", "HumanOperator", 3)]:
        r = k.call("rde_session_open", {"actor_id": f"{name}-actor", "role": role,
            "requested_tier": tier, "label": name})
        line(f"rbac.open.{name}", r)
        sess[name] = (r.get("session_id"), r.get("session_token"))

    line("rbac.open_missing_tier", k.call("rde_session_open", {"actor_id": "x", "role": "NmiWorker"}))
    line("rbac.open_negative_tier", k.call("rde_session_open", {"actor_id": "x", "role": "NmiWorker", "requested_tier": -1}))
    line("rbac.obs_open_attempt", k.call("rde_session_open", {"actor_id": "x", "role": "NmiWorker",
        "requested_tier": 1}, token=sess["obs"][1]))
    line("rbac.ver_mint_human_t3", k.call("rde_session_open", {"actor_id": "x", "role": "HumanOperator",
        "requested_tier": 3}, token=sess["ver"][1]))
    line("rbac.ver_mint_nmi_t1", k.call("rde_session_open", {"actor_id": "x", "role": "NmiWorker",
        "requested_tier": 1}, token=sess["ver"][1]))

    # revoked session token must be rejected everywhere
    sid_obs, tok_obs = sess["obs"]
    line("rbac.revoke_obs", k.call("rde_session_revoke", {"session_id": sid_obs}))
    line("rbac.revoked_ping", k.call("ping", token=tok_obs))
    line("rbac.revoked_audit_log", k.call("rde_audit_log", {"limit": 5}, token=tok_obs))
    line("rbac.revoked_session_open", k.call("rde_session_open", {"actor_id": "x", "role": "NmiWorker",
        "requested_tier": 1}, token=tok_obs))

    # self close then token invalid
    c = k.call("rde_session_open", {"actor_id": "selfclose", "role": "NmiWorker", "requested_tier": 1, "label": "sc"})
    line("rbac.open_selfclose", c)
    line("rbac.close_self", k.call("rde_session_close", {"session_id": c.get("session_id")}, token=c.get("session_token")))
    line("rbac.closed_token_ping", k.call("ping", token=c.get("session_token")))
    line("rbac.close_other_by_nmi", k.call("rde_session_close", {"session_id": sess["ver"][0]}, token=c.get("session_token")))

    # root cannot be revoked
    line("rbac.revoke_root", k.call("rde_session_revoke", {"session_id": "bootstrap-operator"}))
    line("rbac.root_still_works", {"ok": k.call("ping").get("ok")})

    line("rbac.audit_log", {kk: vv for kk, vv in k.call("rde_audit_log", {"limit": 6}).items() if kk != "events"})
    line("rbac.pq_posture", {kk: vv for kk, vv in k.call("pq_posture_status").items()
        if kk in ("ok", "audit_seq", "audit_chain_valid", "receipts_signed_total")})
    line("rbac.oss_verify_chain", k.call("oss_audit_verify_chain"))
    chk = k.call("pq_sign_audit_checkpoint")
    line("rbac.pq_sign_checkpoint", {kk: vv for kk, vv in chk.items()
        if kk in ("ok", "audit_seq", "alg", "domain", "public_fingerprint")})

    # --- principals: enroll -> auth -> revoke -> tamper principals.db -> bypass/escalation ---
    enr = k.call("rde_principal_enroll", {"actor_id": "p-worker", "role": "NmiWorker", "tier": 1})
    line("rbac.principal_enroll", enr)
    pid = enr.get("principal_id")
    secret = enr.get("principal_secret")
    a1 = k.call("rde_principal_auth", {"principal_secret": secret, "label": "first"}, token=None)
    line("rbac.principal_auth", a1)
    p_tok = a1.get("session_token")
    line("rbac.principal_list", k.call("rde_principal_list"))
    line("rbac.principal_revoke", k.call("rde_principal_revoke", {"principal_id": pid, "reason": "k3-test"}))
    line("rbac.principal_auth_after_revoke", k.call("rde_principal_auth", {"principal_secret": secret, "label": "after"}, token=None))
    line("rbac.revoked_principal_session_ping", k.call("ping", token=p_tok))

    # inspect & tamper principals.db directly
    pdb = k.root / "principals.db"
    print("[rbac.principals_db_exists]", pdb.exists(), "size", pdb.stat().st_size if pdb.exists() else None)
    con = sqlite3.connect(str(pdb))
    cols = [r[1] for r in con.execute("PRAGMA table_info(enrolled_principals)")]
    print("[rbac.principals_db_columns]", cols)
    con.execute("UPDATE enrolled_principals SET revoked=0 WHERE principal_id=?", (pid,))
    con.commit(); con.close()
    line("rbac.tampered_db_unrevoked_auth", k.call("rde_principal_auth", {"principal_secret": secret, "label": "bypass"}, token=None))
    con = sqlite3.connect(str(pdb))
    con.execute("UPDATE enrolled_principals SET role='HumanOperator', tier=3 WHERE principal_id=?", (pid,))
    con.commit(); con.close()
    a2 = k.call("rde_principal_auth", {"principal_secret": secret, "label": "escalated"}, token=None)
    line("rbac.tampered_db_escalated_auth", a2)
    etok = a2.get("session_token")
    line("rbac.tampered_db_escalated_tier3_rpc", k.call("rde_principal_list", token=etok))


# ---------------------------------------------------------------- persisted audit log tamper/truncation
def probe_audit_log():
    # Case 1: tamper one entry -> attach fails; daemon silently runs in-memory only
    k = Kernel("audit1").start()
    try:
        for i in range(3):
            k.call("rde_audit_log", {"limit": 1})
        before = k.audit_log.read_bytes()
        print(f"[audit1.before] exists={k.audit_log.exists()} bytes={len(before)} lines={len(before.splitlines())}")
        k.stop()
        lines = before.splitlines()
        obj = json.loads(lines[1])
        old_hash = obj.get("entry_hash")
        obj["entry_hash"] = ("0" if old_hash[0] != "0" else "1") + old_hash[1:]
        lines[1] = json.dumps(obj, separators=(",", ":")).encode()
        k.audit_log.write_bytes(b"\n".join(lines) + b"\n")
        os.chmod(k.audit_log, 0o600)
        tampered = k.audit_log.read_bytes()
        k.start()
        line("audit1.restarted_ping", {"ok": k.call("ping").get("ok"), "status": k.call("ping").get("status")})
        # produce an audited RPC; valid attachment would append another line
        line("audit1.rde_audit_log", {kk: vv for kk, vv in k.call("rde_audit_log", {"limit": 1}).items() if kk in ("ok", "chain_valid", "policy_blocked_total")})
        line("audit1.pq_posture_audit", {kk: vv for kk, vv in k.call("pq_posture_status").items()
            if kk in ("ok", "audit_chain_valid", "audit_seq")})
        after = k.audit_log.read_bytes()
        print(f"[audit1.after] bytes={len(after)} unchanged_after_tamper={after == tampered} "
              f"daemon_log_tail={k.log.read_text(errors='replace').splitlines()[-2:]}")
    finally:
        k.stop()
        print(f"[audit1.sandbox] {k.root}")

    # Case 2: clean line truncation (remove tail line) accepted; chain restarts from prefix
    k2 = Kernel("audit2").start()
    try:
        for i in range(4):
            k2.call("rde_audit_log", {"limit": 1})
        before = k2.audit_log.read_bytes()
        lines = before.splitlines()
        print(f"[audit2.before] bytes={len(before)} lines={len(lines)} seqs={[json.loads(l).get('seq') for l in lines]}")
        k2.stop()
        k2.audit_log.write_bytes(b"\n".join(lines[:-1]) + b"\n")
        os.chmod(k2.audit_log, 0o600)
        k2.start()
        line("audit2.restarted_ping", {"ok": k2.call("ping").get("ok")})
        k2.call("rde_audit_log", {"limit": 1})
        after = k2.audit_log.read_bytes()
        after_lines = after.splitlines()
        print(f"[audit2.after_tail_drop] lines={len(after_lines)} seqs={[json.loads(l).get('seq') for l in after_lines]} "
              f"accepted={len(after_lines) >= len(lines[:-1]) + 1}")
    finally:
        k2.stop()
        print(f"[audit2.sandbox] {k2.root}")

    # Case 3: truncate file to zero bytes, restart -> no fail-closed, history lost
    k3 = Kernel("audit3").start()
    try:
        for i in range(3):
            k3.call("rde_audit_log", {"limit": 1})
        before = k3.audit_log.read_bytes()
        print(f"[audit3.before] bytes={len(before)} lines={len(before.splitlines())}")
        k3.stop()
        k3.audit_log.write_bytes(b"")
        os.chmod(k3.audit_log, 0o600)
        k3.start()
        line("audit3.restarted_ping", {"ok": k3.call("ping").get("ok")})
        k3.call("rde_audit_log", {"limit": 1})
        after = k3.audit_log.read_bytes()
        print(f"[audit3.after_zero_trunc] lines={len(after.splitlines())} seqs={[json.loads(l).get('seq') for l in after.splitlines()]} "
              f"old_history_lost={len(after.splitlines()) <= 2}")
    finally:
        k3.stop()
        print(f"[audit3.sandbox] {k3.root}")


def main():
    which = sys.argv[1] if len(sys.argv) > 1 else "all"
    if which in ("all", "state"):
        k = Kernel("state").start()
        try:
            print("=== ARTIFACTS ===")
            probe_artifacts(k)
            print("=== FLEET ===")
            probe_fleet(k)
            print("=== OPERATOR ===")
            probe_operator(k)
            print("=== RBAC ===")
            probe_rbac(k)
        finally:
            k.stop()
            print(f"[k3-state] sandbox={k.root}")
    if which in ("all", "audit"):
        print("=== AUDIT LOG ===")
        probe_audit_log()


if __name__ == "__main__":
    main()
