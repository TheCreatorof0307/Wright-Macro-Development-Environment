#!/usr/bin/env python3
"""Pod K8 Probe C: state destruction, renamed/deleted workspaces, deep/many/cancel, UI."""
from __future__ import annotations

import os
import shutil
import subprocess
import sys
import threading
import time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import k8_rpc as K

HEX_A = "a" * 64
HEX_B = "b" * 64


def out(label, obj, limit=1400):
    print(f"### {label}")
    print(K.jdump(obj, limit))


def ensure_daemon(p):
    if not K.daemon_alive(p):
        out("DAEMON_RESTART", {"restarting": True})
        proc, ok = K.start_daemon(p)
        if not ok:
            print("### FATAL restart failed")
            print(open(p["stderr"]).read()[-2000:])
            sys.exit(1)


def run_ui(p, args, env_extra, tag, timeout=25.0):
    env = K.sandbox_env(p, {
        "QT_QPA_PLATFORM": "offscreen",
        "WRIGHT_CAPTURE_READY_PATH": os.path.join(p["shots"], tag + ".png"),
    })
    env.update(env_extra)
    out_path = os.path.join(p["base"], f"ui_{tag}.out")
    err_path = os.path.join(p["base"], f"ui_{tag}.err")
    with open(out_path, "wb") as so, open(err_path, "wb") as se:
        proc = subprocess.Popen(
            [K.UI, *args],
            cwd=p["base"],
            env=env,
            stdin=subprocess.DEVNULL,
            stdout=so,
            stderr=se,
            start_new_session=True,
        )
        try:
            rc = proc.wait(timeout=timeout)
        except subprocess.TimeoutExpired:
            try:
                os.killpg(proc.pid, 9)
            except OSError:
                pass
            proc.wait(timeout=3)
            rc = "TIMEOUT_KILLED"
    shot = os.path.join(p["shots"], tag + ".png")
    print(f"### UI.{tag} rc={rc} shot_exists={os.path.exists(shot)} shot_bytes={os.path.getsize(shot) if os.path.exists(shot) else 0}")
    for path, label in ((out_path, "stdout"), (err_path, "stderr")):
        data = open(path, "rb").read().decode("utf-8", "replace")
        if data.strip():
            print(f"### UI.{tag}.{label}\n" + data[-1600:])


def main():
    p = K.make_sandbox("probeC")
    base = p["base"]
    proc, ok = K.start_daemon(p)
    print(f"# sandbox={base} daemon_started={ok} pid={proc.pid}")
    if not ok:
        print(open(p["stderr"]).read()[-2000:])
        return 1
    try:
        # ---------- C1 delete/move .wright while daemon running ----------
        ws_d = os.path.join(base, "ws_delwright")
        K.write_file(os.path.join(ws_d, "d.txt"), "D_ORIG\n")
        out("C1.set_ws", K.rpc(p, "set_workspace_root", {"workspace_root": ws_d}))
        out("C1.crud_create_before", K.rpc(p, "crud_create", {"workspace_root": ws_d, "rel_path": "d.txt", "kind": "file", "content": "D_UPD1\n", "overwrite": True}))
        out("C1.vcs_init", K.rpc(p, "vcs_init", {"repo_root": ws_d}), 400)
        out("C1.vcs_snapshot", K.rpc(p, "vcs_snapshot", {"repo_root": ws_d, "message": "before-move"}), 400)
        out("C1.flight_record", K.rpc(p, "flight_record_event", {"workspace_root": ws_d, "run_id": "runA", "stage": "s1", "input_blake3": HEX_A, "output_blake3": HEX_B}))
        out("C1.artifact_upsert", K.rpc(p, "artifact_upsert", {"workspace_root": ws_d, "artifact_id": "artA", "kind": "PLAN", "title": "A", "content_md": "art\n"}), 400)
        out("C1.kin_rebalance", K.rpc(p, "oss_kinematic_rebalance", {"workspace_root": ws_d, "active_background_jobs": 0}), 400)
        out("C1.flight_list_before", K.rpc(p, "flight_list_runs", {"workspace_root": ws_d}))
        out("C1.artifact_list_before", K.rpc(p, "artifact_list", {"workspace_root": ws_d}), 400)
        out("C1.kin_list_before", K.rpc(p, "oss_kinematic_ledger_list", {"workspace_root": ws_d}), 400)
        # move .wright away while daemon alive
        bak = os.path.join(ws_d, ".wright.k8bak")
        os.rename(os.path.join(ws_d, ".wright"), bak)
        print("### C1.wright_moved_to " + bak + " exists=" + str(os.path.isdir(bak)))
        out("C1.vcs_log_after_move", K.rpc(p, "vcs_log", {"repo_root": ws_d}), 500)
        out("C1.vcs_snapshot_after_move", K.rpc(p, "vcs_snapshot", {"repo_root": ws_d, "message": "after-move"}), 500)
        out("C1.vcs_init_after_move", K.rpc(p, "vcs_init", {"repo_root": ws_d}), 500)
        out("C1.flight_list_after_move", K.rpc(p, "flight_list_runs", {"workspace_root": ws_d}))
        out("C1.flight_record_after_move", K.rpc(p, "flight_record_event", {"workspace_root": ws_d, "run_id": "runB", "stage": "s1", "input_blake3": HEX_A, "output_blake3": HEX_B}))
        out("C1.flight_list_after_recreate", K.rpc(p, "flight_list_runs", {"workspace_root": ws_d}))
        out("C1.kin_list_after_move", K.rpc(p, "oss_kinematic_ledger_list", {"workspace_root": ws_d}), 400)
        out("C1.artifact_list_after_move", K.rpc(p, "artifact_list", {"workspace_root": ws_d}), 400)
        out("C1.crud_update_after_move", K.rpc(p, "crud_update", {"workspace_root": ws_d, "rel_path": "d.txt", "content": "D_UPD2\n"}))
        print("### C1.wright_recreated_dir " + str(os.path.isdir(os.path.join(ws_d, ".wright"))) + " entries=" + repr(sorted(os.listdir(os.path.join(ws_d, ".wright"))) if os.path.isdir(os.path.join(ws_d, ".wright")) else []))
        # swap back backup to see if recoverable
        rec = os.path.join(ws_d, ".wright.k8recreated")
        if os.path.isdir(os.path.join(ws_d, ".wright")):
            os.rename(os.path.join(ws_d, ".wright"), rec)
        os.rename(bak, os.path.join(ws_d, ".wright"))
        out("C1.flight_list_after_restore_bak", K.rpc(p, "flight_list_runs", {"workspace_root": ws_d}), 400)
        out("C1.artifact_list_after_restore_bak", K.rpc(p, "artifact_list", {"workspace_root": ws_d}), 400)
        out("C1.kin_list_after_restore_bak", K.rpc(p, "oss_kinematic_ledger_list", {"workspace_root": ws_d}), 400)
        out("C1.vcs_log_after_restore_bak", K.rpc(p, "vcs_log", {"repo_root": ws_d}), 400)

        # ---------- C2 delete/rename workspace root while shell active ----------
        ws_shell = os.path.join(base, "ws_shell")
        K.write_file(os.path.join(ws_shell, "s.txt"), "SHELL_WS\n")
        out("C2.set_ws", K.rpc(p, "set_workspace_root", {"workspace_root": ws_shell}))
        out("C2.watch", K.rpc(p, "watch_workspace", {"repo_root": ws_shell}))
        sp = K.rpc(p, "shell_spawn", {"workspace_root": ws_shell, "cwd": ".", "cols": 80, "rows": 24})
        out("C2.shell_spawn", sp)
        jid = sp.get("job_id")
        time.sleep(0.2)
        moved_shell = ws_shell + "_renamed_away"
        os.rename(ws_shell, moved_shell)
        print("### C2.workspace_renamed " + moved_shell)
        time.sleep(0.2)
        out("C2.job_list_after_rename", K.rpc(p, "job_list", {}), 800)
        out("C2.open_old_path", K.rpc(p, "open_buffer", {"path": os.path.join(ws_shell, "s.txt")}))
        out("C2.index_old_path", K.rpc(p, "index_workspace_graph", {"workspace_root": ws_shell}, timeout=10))
        out("C2.crud_read_old_path", K.rpc(p, "crud_read", {"workspace_root": ws_shell, "rel_path": "s.txt"}))
        out("C2.watch_old_path", K.rpc(p, "watch_workspace", {"repo_root": ws_shell}))
        out("C2.crud_read_new_path", K.rpc(p, "crud_read", {"workspace_root": moved_shell, "rel_path": "s.txt"}))
        if jid:
            out("C2.job_cancel", K.rpc(p, "job_cancel", {"job_id": jid}))
        out("C2.alive", {"alive": K.daemon_alive(p)})

        # rename workspace while active root is old, then re-root new
        ws_ren = os.path.join(base, "ws_rename")
        K.write_file(os.path.join(ws_ren, "r.txt"), "R_VAL\n")
        out("C2b.set_ws", K.rpc(p, "set_workspace_root", {"workspace_root": ws_ren}))
        out("C2b.open_before", K.rpc(p, "open_buffer", {"path": "r.txt"}))
        ws_ren_new = os.path.join(base, "ws_rename_new")
        os.rename(ws_ren, ws_ren_new)
        out("C2b.open_after_rename_old_root", K.rpc(p, "open_buffer", {"path": "r.txt"}))
        out("C2b.set_new_root", K.rpc(p, "set_workspace_root", {"workspace_root": ws_ren_new}))
        out("C2b.watch_new_root", K.rpc(p, "watch_workspace", {"repo_root": ws_ren_new}))
        out("C2b.open_after_new_root", K.rpc(p, "open_buffer", {"path": "r.txt"}))
        out("C2b.index_after_new_root", K.rpc(p, "index_workspace_graph", {"workspace_root": ws_ren_new}, timeout=15))

        # ---------- C3 deep tree ----------
        ensure_daemon(p)
        for depth in (1200, 1850):
            ws_deep = os.path.join(base, f"ws_deep_{depth}")
            os.makedirs(ws_deep, exist_ok=True)
            cur = ws_deep
            try:
                for i in range(depth):
                    cur = os.path.join(cur, "d")
                    os.mkdir(cur)
                K.write_file(os.path.join(cur, "leaf.txt"), "DEEP_LEAF\n")
                print(f"### C3.depth_{depth}_path_len={len(os.path.join(cur, 'leaf.txt'))}")
            except OSError as e:
                print(f"### C3.depth_{depth}_create_error={e!r}")
                continue
            t0 = time.time()
            r = K.rpc(p, "index_workspace_graph", {"workspace_root": ws_deep}, timeout=30)
            out(f"C3.depth_{depth}_index", {"elapsed_s": round(time.time() - t0, 3), "resp": r}, 700)
            out(f"C3.depth_{depth}_alive", {"alive": K.daemon_alive(p)})
            if not K.daemon_alive(p):
                rc = p["proc"].returncode if p.get("proc") else None
                print(f"### C3.depth_{depth}_daemon_dead rc={rc}")
                ensure_daemon(p)
                break

        # ---------- C4 3000+ files + reindex cancel + oversized ----------
        ws_many = os.path.join(base, "ws_many")
        os.makedirs(ws_many)
        n_files = 0
        for d in range(32):
            dd = os.path.join(ws_many, f"d{d:02d}")
            os.makedirs(dd)
            for i in range(100):
                if (d * 100 + i) % 8 == 0:
                    K.write_file(os.path.join(dd, f"f{i:03d}.rs"), f"pub fn f{n_files}(x: i32) -> i32 {{ x + {n_files} }}\n")
                else:
                    K.write_file(os.path.join(dd, f"f{i:03d}.txt"), f"file_{n_files}_MARK\n")
                n_files += 1
        t0 = time.time()
        r_many = K.rpc(p, "index_workspace_graph", {"workspace_root": ws_many}, timeout=120)
        out("C4.many_index", {"n_files": n_files, "elapsed_s": round(time.time() - t0, 3), "resp": r_many}, 800)
        # cancel during a second index
        res_holder = {}
        def worker():
            res_holder["r"] = K.rpc(p, "index_workspace_graph", {"workspace_root": ws_many}, timeout=120)
        th = threading.Thread(target=worker)
        th.start()
        time.sleep(0.03)
        rcancel = K.rpc(p, "reindex_cancel", {"workspace_root": ws_many})
        out("C4.reindex_cancel_call", rcancel)
        th.join(timeout=120)
        out("C4.reindex_cancel_index_result", res_holder.get("r", {"error": "thread did not finish"}), 700)
        out("C4.reindex_cancel_idle", K.rpc(p, "reindex_cancel", {"workspace_root": ws_many}))
        # oversized file skip (17 MiB sparse)
        ws_big = os.path.join(base, "ws_bigfile")
        K.write_file(os.path.join(ws_big, "small.txt"), "SMALL\n")
        bigp = os.path.join(ws_big, "huge.bin")
        with open(bigp, "wb") as f:
            f.truncate(17 * 1024 * 1024)
        out("C4.oversized_index", K.rpc(p, "index_workspace_graph", {"workspace_root": ws_big}, timeout=20))
        out("C4.alive_after_many", {"alive": K.daemon_alive(p)})

        # ---------- C5 corrupt git object (valid refs) ----------
        ws_git2 = os.path.join(base, "ws_git_object_corrupt")
        os.makedirs(ws_git2)
        genv = dict(K.sandbox_env(p))
        genv.update({"GIT_CONFIG_GLOBAL": "/dev/null", "GIT_CONFIG_SYSTEM": "/dev/null", "GIT_TERMINAL_PROMPT": "0"})
        def git2(*args):
            return subprocess.run(["git", *args], cwd=ws_git2, env=genv, capture_output=True, text=True, timeout=15)
        git2("init", "-b", "main")
        git2("config", "user.name", "K8 Probe")
        git2("config", "user.email", "k8@local.invalid")
        K.write_file(os.path.join(ws_git2, "t.txt"), "content line\n")
        git2("add", "t.txt")
        git2("commit", "-m", "init")
        # Corrupt all loose objects by replacing contents with garbage (keep filenames)
        objdir = os.path.join(ws_git2, ".git", "objects")
        corrupted = 0
        for root, dirs, files in os.walk(objdir):
            for fn in files:
                if len(os.path.basename(root)) == 2:
                    os.chmod(os.path.join(root, fn), 0o644)
                    with open(os.path.join(root, fn), "wb") as f:
                        f.write(b"garbage-not-zlib-object\n")
                    corrupted += 1
        print(f"### C5.corrupted_loose_objects={corrupted}")
        out("C5.git_status", K.rpc(p, "git_status", {"workspace_root": ws_git2}), 500)
        out("C5.git_diff_hunks", K.rpc(p, "git_diff_hunks", {"workspace_root": ws_git2, "rel_path": "t.txt"}), 500)
        out("C5.git_log_graph", K.rpc(p, "git_log_graph", {"workspace_root": ws_git2}), 500)
        out("C5.git_blame", K.rpc(p, "git_blame", {"workspace_root": ws_git2, "rel_path": "t.txt"}), 500)
        out("C5.git_commit_verified", K.rpc(p, "git_commit_verified", {"workspace_root": ws_git2, "message": "x"}), 500)
        out("C5.alive", {"alive": K.daemon_alive(p)})

        # ---------- C6 transplant with preserved 0600 permissions ----------
        def copy_preserve(src_ws, dst_ws, prefix):
            src = os.path.join(src_ws, ".wright")
            dst = os.path.join(dst_ws, ".wright")
            os.makedirs(dst, exist_ok=True)
            copied = []
            for name in os.listdir(src):
                if name.startswith(prefix):
                    shutil.copy2(os.path.join(src, name), os.path.join(dst, name))
                    copied.append(name)
            return copied
        ws_t1 = os.path.join(base, "ws_trans_flight_a")
        K.write_file(os.path.join(ws_t1, "x.txt"), "x\n")
        out("C6.flight_record", K.rpc(p, "flight_record_event", {"workspace_root": ws_t1, "run_id": "trun", "stage": "s", "input_blake3": HEX_A, "output_blake3": HEX_B}))
        ws_t2 = os.path.join(base, "ws_trans_flight_b")
        os.makedirs(ws_t2)
        cp = copy_preserve(ws_t1, ws_t2, "flight_recorder")
        modes = {n: oct(os.stat(os.path.join(ws_t2, ".wright", n)).st_mode & 0o777) for n in cp}
        print("### C6.flight_copied " + repr(cp) + " modes=" + repr(modes))
        out("C6.flight_transplant_list", K.rpc(p, "flight_list_runs", {"workspace_root": ws_t2}), 600)
        ws_k1 = os.path.join(base, "ws_trans_kin_a")
        K.write_file(os.path.join(ws_k1, "x.txt"), "x\n")
        out("C6.kin_rebalance", K.rpc(p, "oss_kinematic_rebalance", {"workspace_root": ws_k1, "active_background_jobs": 0}), 300)
        ws_k2 = os.path.join(base, "ws_trans_kin_b")
        os.makedirs(ws_k2)
        cp2 = copy_preserve(ws_k1, ws_k2, "oss_kinematics")
        modes2 = {n: oct(os.stat(os.path.join(ws_k2, ".wright", n)).st_mode & 0o777) for n in cp2}
        print("### C6.kin_copied " + repr(cp2) + " modes=" + repr(modes2))
        out("C6.kin_transplant_list", K.rpc(p, "oss_kinematic_ledger_list", {"workspace_root": ws_k2}), 600)

        # ---------- C7 UI: valid workspace, missing workspace, workspace vanished mid-run ----------
        ws_ui = os.path.join(base, "ws_ui")
        K.write_file(os.path.join(ws_ui, "ui.txt"), "UI_WORKSPACE\n")
        run_ui(p, ["--socket", p["sock"], "--workspace", ws_ui], {}, "valid", timeout=20)
        out("C7.after_ui_valid_alive", {"daemon_alive": K.daemon_alive(p)})
        ensure_daemon(p)
        missing_ui = os.path.join(base, "ws_ui_missing")
        run_ui(p, ["--socket", p["sock"], "--workspace", missing_ui], {}, "missing", timeout=20)
        out("C7.after_ui_missing_alive", {"daemon_alive": K.daemon_alive(p)})
        ensure_daemon(p)
        ws_vanish = os.path.join(base, "ws_ui_vanish")
        K.write_file(os.path.join(ws_vanish, "v.txt"), "VANISH\n")
        envr = os.path.join(p["base"], "ui_vanish.err")
        env2 = K.sandbox_env(p, {
            "QT_QPA_PLATFORM": "offscreen",
            "WRIGHT_CAPTURE_READY_PATH": os.path.join(p["shots"], "vanish.png"),
        })
        out_path = os.path.join(p["base"], "ui_vanish.out")
        with open(out_path, "wb") as so, open(envr, "wb") as se:
            uproc = subprocess.Popen(
                [K.UI, "--socket", p["sock"], "--workspace", ws_vanish],
                cwd=p["base"], env=env2, stdin=subprocess.DEVNULL, stdout=so, stderr=se,
                start_new_session=True,
            )
            time.sleep(0.8)
            vanished_to = ws_vanish + "_gone"
            os.rename(ws_vanish, vanished_to)
            try:
                rc = uproc.wait(timeout=20)
            except subprocess.TimeoutExpired:
                try:
                    os.killpg(uproc.pid, 9)
                except OSError:
                    pass
                uproc.wait(timeout=3)
                rc = "TIMEOUT_KILLED"
        shot = os.path.join(p["shots"], "vanish.png")
        print(f"### UI.vanish rc={rc} shot_exists={os.path.exists(shot)} shot_bytes={os.path.getsize(shot) if os.path.exists(shot) else 0}")
        data = open(envr, "rb").read().decode("utf-8", "replace")
        if data.strip():
            print("### UI.vanish.stderr\n" + data[-1600:])
        out("C7.after_ui_vanish_alive", {"daemon_alive": K.daemon_alive(p)})

        out("C8.alive_end", {"daemon_alive": K.daemon_alive(p)})
    finally:
        rc = K.stop_daemon(p)
        print(f"### STOP rc={rc} alive_after={K.daemon_alive(p)}")
        try:
            err = open(p["stderr"]).read()
            if err:
                print("### DAEMON_STDERR_TAIL\n" + err[-2500:])
        except Exception:
            pass
    return 0


if __name__ == "__main__":
    sys.exit(main())
