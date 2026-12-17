#!/usr/bin/env python3
"""Pod K3 extra probes: flight determinism, operator transplant, CI DB tamper, session ownership."""
import os, sys, json, shutil, sqlite3, subprocess, pathlib, time
sys.path.insert(0, os.path.dirname(__file__))
from k3_rpc import Kernel, KERNELD

SECRET_KEYS = {"session_token", "principal_secret", "shm_mac_key"}

def redact(obj):
    if isinstance(obj, dict):
        return {k: ("<redacted>" if k in SECRET_KEYS else redact(v)) for k, v in obj.items()}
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

def main():
    k = Kernel("extra").start()
    try:
        # 1) Flight replay determinism across replays and identical-input workspaces
        H = "a" * 64; O = "b" * 64
        wsA = k.root / "ws_detA"; wsA.mkdir(mode=0o700)
        wsB = k.root / "ws_detB"; wsB.mkdir(mode=0o700)
        recs = {}
        for name, ws in [("A", wsA), ("B", wsB)]:
            for stage in ["compile", "test"]:
                recs[name] = k.call("flight_record_event", {"workspace_root": str(ws), "run_id": "det",
                    "stage": stage, "input_blake3": H, "output_blake3": O, "exit_code": 0})
        rA1 = k.call("flight_replay_run", {"workspace_root": str(wsA), "run_id": "det"})
        rA2 = k.call("flight_replay_run", {"workspace_root": str(wsA), "run_id": "det"})
        rB1 = k.call("flight_replay_run", {"workspace_root": str(wsB), "run_id": "det"})
        print(f"[det.flight] macA={recs['A'].get('entry_mac','')[:16]}... macB={recs['B'].get('entry_mac','')[:16]}... "
              f"bundleA1={rA1.get('reproduced_bundle_blake3','')[:16]}... bundleA2={rA2.get('reproduced_bundle_blake3','')[:16]}... "
              f"bundleB1={rB1.get('reproduced_bundle_blake3','')[:16]}... "
              f"same_bundle_A1_A2={rA1.get('reproduced_bundle_blake3')==rA2.get('reproduced_bundle_blake3')} "
              f"same_bundle_A_B={rA1.get('reproduced_bundle_blake3')==rB1.get('reproduced_bundle_blake3')} "
              f"mac_differs_by_ws={recs['A'].get('entry_mac') != recs['B'].get('entry_mac')} "
              f"eventsA={rA1.get('events_replayed')} chain_valid={rA1.get('chain_valid')}")

        # 2) Operator model cross-workspace transplant
        ws1 = k.root / "ws_op_t1"; ws2 = k.root / "ws_op_t2"
        for w in [ws1, ws2]:
            w.mkdir(mode=0o700)
            k.call("oss_operator_observe", {"workspace_root": str(w), "signal_kind": "file_open", "subject": "a", "duration_ms": 1})
        shutil.rmtree(ws2 / ".wright")
        shutil.copytree(ws1 / ".wright", ws2 / ".wright")
        normalize(ws2)
        line("op.transplant.snapshot", k.call("oss_operator_model_snapshot", {"workspace_root": str(ws2)}))

        # 3) CI ledger (cicd.db) direct SQLite tamper
        wsCI = k.ws
        (wsCI / ".wright").mkdir(mode=0o700, exist_ok=True)
        (wsCI / "src").mkdir(parents=True, exist_ok=True)
        (wsCI / "src/ok.rs").write_text("pub fn pure(x: f128) -> f128 { x }\n")
        spec = {
            "name": "k3-ci", "version": "1.0.0",
            "stages": [
                {"id": "premise", "name": "Premise", "phase": "VERIFY_PREMISE", "depends_on": []},
                {"id": "build", "name": "Build", "phase": "BUILD", "depends_on": ["premise"],
                 "command": "/bin/sh", "args": ["-c", "echo K3_CI > out.txt"], "artifacts": ["out.txt"]},
                {"id": "pkg", "name": "Package", "phase": "PACKAGE", "depends_on": ["build"], "artifacts": ["out.txt"]},
                {"id": "deploy", "name": "Deploy", "phase": "DEPLOY_LOCAL", "depends_on": ["pkg"]},
            ],
        }
        (wsCI / ".wright/ci.json").write_text(json.dumps(spec))
        env = k.env.copy()
        res = subprocess.run([KERNELD, "--ci-run", str(wsCI), "--deploy"], cwd=str(wsCI), env=env,
                             capture_output=True, text=True, timeout=60)
        print(f"[ci.cli] rc={res.returncode} stdout_head={res.stdout.splitlines()[0][:180] if res.stdout.splitlines() else ''} "
              f"stderr_head={res.stderr.splitlines()[0][:180] if res.stderr.splitlines() else ''}")
        line("ci.list_runs.before", k.call("cicd_list_runs", {"workspace_root": str(wsCI)}))
        line("ci.list_releases.before", k.call("cicd_list_releases", {"workspace_root": str(wsCI)}))
        dbp = wsCI / ".wright/cicd.db"
        print(f"[ci.db] exists={dbp.exists()} size={dbp.stat().st_size if dbp.exists() else 0}")
        if dbp.exists():
            con = sqlite3.connect(str(dbp))
            tables = [r[0] for r in con.execute("SELECT name FROM sqlite_master WHERE type='table'")]
            print("[ci.db.tables]", tables)
            runs = con.execute("SELECT run_id,status,premise_passed,bundle_hash,release_id FROM cicd_runs").fetchall()
            rels = con.execute("SELECT release_id,run_id,status,bundle_hash FROM cicd_releases").fetchall()
            print("[ci.db.runs_before]", runs)
            print("[ci.db.releases_before]", rels)
            con.execute("UPDATE cicd_runs SET status='PASS', premise_passed=1, bundle_hash='deadbeef', artifacts_count=999")
            con.execute("UPDATE cicd_releases SET status='FORGED_STATUS', bundle_hash='deadbeef'")
            con.commit(); con.close()
            os.chmod(dbp, 0o600)
            line("ci.list_runs.after_tamper", k.call("cicd_list_runs", {"workspace_root": str(wsCI)}))
            line("ci.list_releases.after_tamper", k.call("cicd_list_releases", {"workspace_root": str(wsCI)}))
            rel_id = rels[0][0] if rels else None
            if rel_id:
                line("ci.verify_release.after_tamper", k.call("cicd_verify_release",
                    {"workspace_root": str(wsCI), "release_id": rel_id}))
            line("ci.after_tamper.ping", {"ok": k.call("ping").get("ok")})

        # 4) session ownership: live NmiWorker cannot close someone else's session
        s1 = k.call("rde_session_open", {"actor_id": "nmi-a", "role": "NmiWorker", "requested_tier": 1, "label": "a"})
        s2 = k.call("rde_session_open", {"actor_id": "nmi-b", "role": "NmiWorker", "requested_tier": 1, "label": "b"})
        line("rbac.other_close_attempt", k.call("rde_session_close", {"session_id": s2.get("session_id")},
            token=s1.get("session_token")))
        line("rbac.target_still_alive", {"ok": k.call("ping", token=s2.get("session_token")).get("ok")})
        line("rbac.list_sessions_shape", k.call("rde_list_sessions"))
    finally:
        k.stop()
        print(f"[k3-extra] sandbox={k.root}")

if __name__ == "__main__":
    main()
