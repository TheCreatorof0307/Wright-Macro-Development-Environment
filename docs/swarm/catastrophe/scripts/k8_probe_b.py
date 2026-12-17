#!/usr/bin/env python3
"""Pod K8 Probe B: RPC file/patch/VCS/artifact/CICD/flight/kinematic confinement probes."""
from __future__ import annotations

import os
import shutil
import sys
import time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import k8_rpc as K

HEX_A = "a" * 64
HEX_B = "b" * 64


def out(label, obj, limit=1500):
    print(f"### {label}")
    print(K.jdump(obj, limit))


def copy_wright_files(src_ws, dst_ws, prefix):
    src = os.path.join(src_ws, ".wright")
    dst = os.path.join(dst_ws, ".wright")
    os.makedirs(dst, exist_ok=True)
    copied = []
    for name in os.listdir(src):
        if name.startswith(prefix):
            shutil.copyfile(os.path.join(src, name), os.path.join(dst, name))
            copied.append(name)
    return copied


def main():
    p = K.make_sandbox("probeB")
    base = p["base"]
    proc, ok = K.start_daemon(p)
    print(f"# sandbox={base} daemon_started={ok} pid={proc.pid}")
    if not ok:
        print(open(p["stderr"]).read()[-2000:])
        return 1
    try:
        outside = p["outside"]
        K.write_file(os.path.join(outside, "outside_secret.txt"), "OUTSIDE_SECRET_K8\n")

        # ---------- B1 file ops / unbounded / secret scan ----------
        ws = os.path.join(base, "ws_rpc")
        K.write_file(os.path.join(ws, "alpha.txt"), "alpha line\n")
        K.write_file(os.path.join(ws, "keep.txt"), "keep\n")
        os.makedirs(os.path.join(ws, "subdir"))
        K.write_file(os.path.join(ws, "subdir", "inside.txt"), "inside\n")
        out("B1.set_ws", K.rpc(p, "set_workspace_root", {"workspace_root": ws}))
        out("B1.open_missing", K.rpc(p, "open_buffer", {"workspace_root": ws, "path": "no_such.txt"}))
        out("B1.open_dir", K.rpc(p, "open_buffer", {"workspace_root": ws, "path": "subdir"}))
        out("B1.open_traversal", K.rpc(p, "open_buffer", {"workspace_root": ws, "path": "../outside/outside_secret.txt"}))
        out("B1.open_abs_outside", K.rpc(p, "open_buffer", {"workspace_root": ws, "path": os.path.join(outside, "outside_secret.txt")}))
        out("B1.watch_home_unbounded", K.rpc(p, "watch_workspace", {"repo_root": p["home"]}))
        out("B1.set_home_unbounded", K.rpc(p, "set_workspace_root", {"workspace_root": p["home"]}))
        out("B1.set_root_unbounded", K.rpc(p, "set_workspace_root", {"workspace_root": "/"}))
        sym_root = os.path.join(base, "sym_to_root")
        os.symlink("/", sym_root)
        out("B1.watch_symlink_to_root", K.rpc(p, "watch_workspace", {"repo_root": sym_root}))
        out("B1.index_home_unbounded", K.rpc(p, "index_workspace_graph", {"workspace_root": p["home"]}, timeout=10))
        # clear workspace root -> pre-selection behavior
        out("B1.clear_ws_root", K.rpc(p, "set_workspace_root", {"workspace_root": ""}))
        out("B1.open_outside_after_clear", K.rpc(p, "open_buffer", {"path": os.path.join(outside, "outside_secret.txt")}))
        out("B1.query_proximity_outside_after_clear", K.rpc(p, "query_proximity", {"path": os.path.join(outside, "outside_secret.txt"), "byte_offset": 0}))
        out("B1.ws_search_outside_dir", K.rpc(p, "workspace_search", {"workspace_root": outside, "query": "OUTSIDE_SECRET_K8"}))
        out("B1.riedit_outside", K.rpc(p, "edit_buffer_delta", {"workspace_root": ws, "path": os.path.join(outside, "outside_secret.txt"), "new_source": "pub fn x() {}\n"}))
        print("### B1.outside_untouched " + repr(sorted(os.listdir(outside))))
        out("B1.restore_ws", K.rpc(p, "set_workspace_root", {"workspace_root": ws}))

        # ---------- B2 apply_verified_transaction ----------
        os.symlink(os.path.join(outside, "outside_secret.txt"), os.path.join(ws, "link_out.txt"))
        os.symlink(os.path.join(outside, "dangle_target.txt"), os.path.join(ws, "dangling_out.txt"))
        os.makedirs(os.path.join(ws, "real_dir"), exist_ok=True)
        K.write_file(os.path.join(ws, "real_dir", "in.txt"), "IN_ORIG\n")
        os.symlink(os.path.join(ws, "real_dir", "in.txt"), os.path.join(ws, "link_in.txt"))
        out("B2.traversal", K.rpc(p, "apply_verified_transaction", {"repo_root": ws, "files": [{"path": "../escape.txt", "new_content": "ESC\n"}], "message": "t"}))
        out("B2.absolute_outside", K.rpc(p, "apply_verified_transaction", {"repo_root": ws, "files": [{"path": os.path.join(outside, "abs_escape.txt"), "new_content": "ESC\n"}], "message": "t"}))
        out("B2.symlink_out", K.rpc(p, "apply_verified_transaction", {"repo_root": ws, "files": [{"path": "link_out.txt", "new_content": "OVERWRITE\n"}], "message": "t"}))
        out("B2.wright_target", K.rpc(p, "apply_verified_transaction", {"repo_root": ws, "files": [{"path": ".wright/x.txt", "new_content": "X\n"}], "message": "t"}))
        out("B2.git_target", K.rpc(p, "apply_verified_transaction", {"repo_root": ws, "files": [{"path": ".git/config", "new_content": "X\n"}], "message": "t"}))
        out("B2.env_target", K.rpc(p, "apply_verified_transaction", {"repo_root": ws, "files": [{"path": ".env", "new_content": "SYNTHETIC_K8=1\n"}], "message": "t"}))
        print("### B2.env_exists_after " + str(os.path.exists(os.path.join(ws, ".env"))))
        out("B2.all_or_nothing", K.rpc(p, "apply_verified_transaction", {"repo_root": ws, "files": [{"path": "good_should_not_exist.txt", "new_content": "G\n"}, {"path": "../escape2.txt", "new_content": "E\n"}], "message": "t"}))
        print("### B2.good_should_not_exist " + str(os.path.exists(os.path.join(ws, "good_should_not_exist.txt"))))
        out("B2.duplicate", K.rpc(p, "apply_verified_transaction", {"repo_root": ws, "files": [{"path": "dup.txt", "new_content": "1\n"}, {"path": "dup.txt", "new_content": "2\n"}], "message": "t"}))
        out("B2.dangling_symlink_write", K.rpc(p, "apply_verified_transaction", {"repo_root": ws, "files": [{"path": "dangling_out.txt", "new_content": "DANGLE\n"}], "message": "t"}))
        print("### B2.dangle_outside_exists " + str(os.path.exists(os.path.join(outside, "dangle_target.txt"))) + " ws_dangling_islink=" + str(os.path.islink(os.path.join(ws, "dangling_out.txt"))))
        out("B2.symlink_inside_write", K.rpc(p, "apply_verified_transaction", {"repo_root": ws, "files": [{"path": "link_in.txt", "new_content": "IN_UPDATED\n"}], "message": "t"}))
        print("### B2.real_in_content " + repr(open(os.path.join(ws, "real_dir", "in.txt")).read()) + " link_still=" + str(os.path.islink(os.path.join(ws, "link_in.txt"))))
        out("B2.valid_new_and_update", K.rpc(p, "apply_verified_transaction", {"repo_root": ws, "files": [{"path": "tx_new.txt", "new_content": "TXNEW\n"}, {"path": "alpha.txt", "new_content": "alpha updated\n"}], "message": "ok"}), 900)
        print("### B2.after_valid tx_new=" + repr(open(os.path.join(ws, "tx_new.txt")).read()) + " alpha=" + repr(open(os.path.join(ws, "alpha.txt")).read()))
        txdir = os.path.join(ws, ".wright", "tx")
        print("### B2.tx_residue " + repr(sorted(os.listdir(txdir)) if os.path.isdir(txdir) else []) + " outside=" + repr(sorted(os.listdir(outside))))

        # ---------- B3 VCS ----------
        ws_vcs = os.path.join(base, "ws_vcs")
        K.write_file(os.path.join(ws_vcs, "v.txt"), "v1\n")
        K.write_file(os.path.join(ws_vcs, "keep.txt"), "keep\n")
        out("B3.init", K.rpc(p, "vcs_init", {"repo_root": ws_vcs}), 700)
        s1 = K.rpc(p, "vcs_snapshot", {"repo_root": ws_vcs, "message": "s1"})
        out("B3.snapshot1", s1, 700)
        K.write_file(os.path.join(ws_vcs, "v.txt"), "v2\n")
        s2 = K.rpc(p, "vcs_snapshot", {"repo_root": ws_vcs, "message": "s2"})
        out("B3.snapshot2", s2, 700)
        out("B3.log", K.rpc(p, "vcs_log", {"repo_root": ws_vcs, "limit": 10}), 1200)
        out("B3.diff", K.rpc(p, "vcs_diff", {"repo_root": ws_vcs, "from_op": s1.get("op_hash"), "to_op": s2.get("op_hash")}), 1000)
        out("B3.commit", K.rpc(p, "vcs_commit", {"repo_root": ws_vcs, "message": "c1"}), 800)
        # Tamper external anchor
        anchors_dir = os.path.join(p["home"], ".local", "share", "wright-sde", "vcs_anchors")
        anchor_files = [os.path.join(anchors_dir, f) for f in os.listdir(anchors_dir)] if os.path.isdir(anchors_dir) else []
        print("### B3.anchor_files " + repr([os.path.basename(a) for a in anchor_files]))
        if anchor_files:
            a = anchor_files[0]
            orig = open(a, "rb").read()
            K.write_file(a, b"tampered-anchor-k8\n")
            out("B3.snapshot_after_anchor_tamper", K.rpc(p, "vcs_snapshot", {"repo_root": ws_vcs, "message": "tamper"}), 800)
            K.write_file(a, orig)
        # Restore snapshot1
        out("B3.restore_s1", K.rpc(p, "vcs_restore", {"repo_root": ws_vcs, "target_op": s1.get("op_hash")}), 800)
        print("### B3.v_content_after_restore " + repr(open(os.path.join(ws_vcs, "v.txt")).read()))
        # Corrupt oplog.db
        K.write_file(os.path.join(ws_vcs, ".wright", "oplog.db"), b"this is not a sqlite database\n")
        out("B3.log_corrupt_oplog", K.rpc(p, "vcs_log", {"repo_root": ws_vcs, "limit": 5}), 700)
        out("B3.snapshot_corrupt_oplog", K.rpc(p, "vcs_snapshot", {"repo_root": ws_vcs, "message": "x"}), 700)
        out("B3.restore_corrupt_oplog", K.rpc(p, "vcs_restore", {"repo_root": ws_vcs, "target_op": s1.get("op_hash")}), 700)

        # ---------- B4 artifacts / CICD ----------
        ws_art = os.path.join(base, "ws_art")
        K.write_file(os.path.join(ws_art, "a.txt"), "a\n")
        out("B4.artifact_upsert", K.rpc(p, "artifact_upsert", {"workspace_root": ws_art, "artifact_id": "a1", "kind": "PLAN", "title": "Plan K8", "content_md": "hello artifact\n", "run_id": "run1"}), 800)
        out("B4.artifact_list", K.rpc(p, "artifact_list", {"workspace_root": ws_art}), 800)
        out("B4.artifact_get", K.rpc(p, "artifact_get", {"workspace_root": ws_art, "artifact_id": "a1"}), 600)
        out("B4.artifact_verify", K.rpc(p, "artifact_verify", {"workspace_root": ws_art, "artifact_id": "a1"}), 600)
        ws_art_sym = os.path.join(base, "ws_art_sym")
        K.write_file(os.path.join(ws_art_sym, "a.txt"), "a\n")
        out_art = os.path.join(base, "outside_art")
        os.makedirs(out_art)
        os.symlink(out_art, os.path.join(ws_art_sym, ".wright"))
        out("B4.artifact_upsert_wright_symlink", K.rpc(p, "artifact_upsert", {"workspace_root": ws_art_sym, "artifact_id": "a2", "kind": "PLAN", "title": "Plan", "content_md": "x\n"}), 700)
        print("### B4.outside_art_after_symlink " + repr(sorted(os.listdir(out_art))))

        ws_ci = os.path.join(base, "ws_ci")
        K.write_file(os.path.join(ws_ci, "c.txt"), "ci\n")
        out("B4.cicd_load_default", K.rpc(p, "cicd_load_spec", {"workspace_root": ws_ci}), 900)
        out("B4.cicd_load_traversal", K.rpc(p, "cicd_load_spec", {"workspace_root": ws_ci, "spec_rel": "../outside/ci.json"}))
        K.write_file(os.path.join(ws_ci, ".wright", "ci.json"), "{not valid json\n")
        out("B4.cicd_load_malformed", K.rpc(p, "cicd_load_spec", {"workspace_root": ws_ci}), 700)
        os.rename(os.path.join(ws_ci, ".wright", "ci.json"), os.path.join(ws_ci, ".wright", "ci.json.bad"))
        run = K.rpc(p, "cicd_run_start", {"workspace_root": ws_ci, "spec_rel": "custom.json" if False else ""})
        out("B4.cicd_run_default", run, 1200)
        # Default spec with no ci.json: try run_start with no spec_rel
        run = K.rpc(p, "cicd_run_start", {"workspace_root": ws_ci})
        out("B4.cicd_run_default2", run, 900)
        rid = run.get("run_id") or run.get("snapshot", {}).get("run_id") if isinstance(run, dict) else None
        if rid:
            for i in range(20):
                st = K.rpc(p, "cicd_run_status", {"run_id": rid})
                s = K.jdump(st, 600)
                if any(x in s for x in ("SUCCEEDED", "FAILED", "CANCELLED", "REJECTED")):
                    out("B4.cicd_run_final", st, 900)
                    break
                time.sleep(0.2)
            else:
                out("B4.cicd_run_last", st, 900)
        out("B4.cicd_list_runs", K.rpc(p, "cicd_list_runs", {"workspace_root": ws_ci}), 900)
        ws_ci_sym = os.path.join(base, "ws_ci_sym")
        K.write_file(os.path.join(ws_ci_sym, "c.txt"), "ci\n")
        out_ci = os.path.join(base, "outside_ci")
        os.makedirs(out_ci)
        K.write_file(os.path.join(out_ci, "cicd.db"), b"dummy\n")
        os.symlink(out_ci, os.path.join(ws_ci_sym, ".wright"))
        out("B4.cicd_list_runs_wright_symlink_with_db", K.rpc(p, "cicd_list_runs", {"workspace_root": ws_ci_sym}), 700)
        K.write_file(os.path.join(ws_ci_sym, "ci.json"), '{"name":"t","version":"1","stages":[{"id":"t1","name":"T","phase":"TEST","command":"/bin/sh","args":["-c","echo K8"]}]}')
        out("B4.cicd_run_symlink_wright", K.rpc(p, "cicd_run_start", {"workspace_root": ws_ci_sym, "spec_rel": "ci.json"}), 900)

        # ---------- B5 flight recorder ----------
        ws_flt = os.path.join(base, "ws_flt")
        K.write_file(os.path.join(ws_flt, "f.txt"), "fl\n")
        out("B5.record_event", K.rpc(p, "flight_record_event", {"workspace_root": ws_flt, "run_id": "run1", "stage": "stage1", "input_blake3": HEX_A, "output_blake3": HEX_B, "exit_code": 0}), 700)
        out("B5.list_runs", K.rpc(p, "flight_list_runs", {"workspace_root": ws_flt}), 600)
        out("B5.replay", K.rpc(p, "flight_replay_run", {"workspace_root": ws_flt, "run_id": "run1"}), 700)
        out("B5.checkpoint_save", K.rpc(p, "flight_checkpoint_save", {"workspace_root": ws_flt, "checkpoint_id": "cp1", "run_id": "run1", "active_stage": "stage2", "pending_tasks": ["t1"], "owner_pid": 1111}), 700)
        out("B5.failover_resume", K.rpc(p, "flight_failover_resume", {"workspace_root": ws_flt, "checkpoint_id": "cp1", "new_owner_pid": 2222}), 700)
        ws_flt_b = os.path.join(base, "ws_flt_b")
        os.makedirs(ws_flt_b)
        copied = copy_wright_files(ws_flt, ws_flt_b, "flight_recorder")
        print("### B5.transplant_copied " + repr(copied))
        out("B5.transplant_list", K.rpc(p, "flight_list_runs", {"workspace_root": ws_flt_b}), 700)
        ws_flt_sym = os.path.join(base, "ws_flt_sym")
        os.makedirs(ws_flt_sym)
        out_flt = os.path.join(base, "outside_flt")
        os.makedirs(out_flt)
        os.symlink(out_flt, os.path.join(ws_flt_sym, ".wright"))
        out("B5.record_event_wright_symlink", K.rpc(p, "flight_record_event", {"workspace_root": ws_flt_sym, "run_id": "run2", "stage": "s", "input_blake3": HEX_A, "output_blake3": HEX_B}), 700)
        print("### B5.outside_flt_after " + repr(sorted(os.listdir(out_flt))))
        # corrupt db
        dbp = os.path.join(ws_flt, ".wright", "flight_recorder.db")
        if os.path.exists(dbp):
            K.write_file(dbp, b"corrupt-flight-db-k8\n")
        out("B5.list_corrupt_db", K.rpc(p, "flight_list_runs", {"workspace_root": ws_flt}), 700)

        # ---------- B6 kinematic ledger ----------
        ws_kin = os.path.join(base, "ws_kin")
        K.write_file(os.path.join(ws_kin, "k.txt"), "k\n")
        out("B6.rebalance", K.rpc(p, "oss_kinematic_rebalance", {"workspace_root": ws_kin, "active_background_jobs": 0}), 800)
        out("B6.list", K.rpc(p, "oss_kinematic_ledger_list", {"workspace_root": ws_kin}), 900)
        ws_kin_sym = os.path.join(base, "ws_kin_sym")
        os.makedirs(ws_kin_sym)
        out_kin = os.path.join(base, "outside_kin")
        os.makedirs(out_kin)
        os.symlink(out_kin, os.path.join(ws_kin_sym, ".wright"))
        out("B6.rebalance_wright_symlink", K.rpc(p, "oss_kinematic_rebalance", {"workspace_root": ws_kin_sym, "active_background_jobs": 0}), 800)
        print("### B6.outside_kin_after " + repr(sorted(os.listdir(out_kin))))
        ws_kin_b = os.path.join(base, "ws_kin_b")
        os.makedirs(ws_kin_b)
        copied = copy_wright_files(ws_kin, ws_kin_b, "oss_kinematics")
        print("### B6.transplant_copied " + repr(copied))
        out("B6.transplant_list", K.rpc(p, "oss_kinematic_ledger_list", {"workspace_root": ws_kin_b}), 700)
        dbk = os.path.join(ws_kin, ".wright", "oss_kinematics.db")
        if os.path.exists(dbk):
            K.write_file(dbk, b"corrupt-kinematics-db-k8\n")
        out("B6.list_corrupt_db", K.rpc(p, "oss_kinematic_ledger_list", {"workspace_root": ws_kin}), 700)

        # ---------- B7 workspace customizations ----------
        ws_cust = os.path.join(base, "ws_cust")
        K.write_file(os.path.join(ws_cust, "AGENTS.md"), "# Agents K8\n")
        K.write_file(os.path.join(ws_cust, ".agents", "skills", "s", "SKILL.md"), "# Skill K8\n")
        K.write_file(os.path.join(ws_cust, ".wright", "ci.json"), '{"stages":[]}\n')
        out("B7.discover_valid", K.rpc(p, "workspace_customizations_discover", {"workspace_root": ws_cust}), 1200)
        ws_cust_sym = os.path.join(base, "ws_cust_sym")
        K.write_file(os.path.join(ws_cust_sym, "AGENTS.md"), "# Agents K8\n")
        out_cust = os.path.join(base, "outside_cust")
        K.write_file(os.path.join(out_cust, "skills", "evil", "SKILL.md"), "# OUTSIDE_SKILL_MARK_K8\n")
        K.write_file(os.path.join(out_cust, "ci.json"), '{"outside_marker":"OUTSIDE_CI_MARK_K8"}\n')
        os.symlink(out_cust, os.path.join(ws_cust_sym, ".wright"))
        r = K.rpc(p, "workspace_customizations_discover", {"workspace_root": ws_cust_sym})
        out("B7.discover_wright_symlink", r, 1200)
        print("### B7.outside_marker_present " + str("OUTSIDE_SKILL_MARK_K8" in K.jdump(r, 0) or "OUTSIDE_CI_MARK_K8" in K.jdump(r, 0)))

        # ---------- B8 sealed .wright 000/555 behavior ----------
        ws_s000 = os.path.join(base, "ws_s000")
        os.makedirs(os.path.join(ws_s000, ".wright"))
        os.chmod(os.path.join(ws_s000, ".wright"), 0)
        out("B8.sealed_flight_list_w000", K.rpc(p, "flight_list_runs", {"workspace_root": ws_s000}), 700)
        out("B8.crud_create_w000", K.rpc(p, "crud_create", {"workspace_root": ws_s000, "rel_path": "a.txt", "kind": "file", "content": "a\n"}), 700)
        try:
            print("### B8.w000_mode_after " + oct(os.stat(os.path.join(ws_s000, ".wright")).st_mode & 0o777))
        except Exception as e:
            print("### B8.w000_stat_error " + repr(str(e)))
        ws_s555 = os.path.join(base, "ws_s555")
        os.makedirs(os.path.join(ws_s555, ".wright"))
        os.chmod(os.path.join(ws_s555, ".wright"), 0o555)
        out("B8.sealed_flight_list_w555", K.rpc(p, "flight_list_runs", {"workspace_root": ws_s555}), 700)
        print("### B8.w555_mode_after_flight_list " + oct(os.stat(os.path.join(ws_s555, ".wright")).st_mode & 0o777))
        out("B8.sealed_flight_record_w555", K.rpc(p, "flight_record_event", {"workspace_root": ws_s555, "run_id": "r555", "stage": "s", "input_blake3": HEX_A, "output_blake3": HEX_B}), 700)

        out("B9.alive_end", {"daemon_alive": K.daemon_alive(p)})
    finally:
        rc = K.stop_daemon(p)
        print(f"### STOP rc={rc} alive_after={K.daemon_alive(p)}")
        try:
            err = open(p["stderr"]).read()
            if err:
                print("### DAEMON_STDERR_TAIL\n" + err[-2000:])
        except Exception:
            pass
    return 0


if __name__ == "__main__":
    sys.exit(main())
