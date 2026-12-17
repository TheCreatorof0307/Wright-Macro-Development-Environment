#!/usr/bin/env python3
"""Pod K8 Probe A: workspace path faults, permissions, .wright attacks, corrupt git."""
from __future__ import annotations

import os
import shutil
import sys
import time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import k8_rpc as K


def out(label, obj, limit=1600):
    print(f"### {label}")
    print(K.jdump(obj, limit))


def ensure_daemon(p):
    if not K.daemon_alive(p):
        out("DAEMON_RESTART", {"restarting": True, "prev_rc": p["proc"].returncode if p.get("proc") else None})
        proc, ok = K.start_daemon(p)
        if not ok:
            print("### FATAL daemon restart failed")
            print(open(p["stderr"]).read()[-2000:])
            sys.exit(1)


def main():
    p = K.make_sandbox("probeA")
    base = p["base"]
    proc, ok = K.start_daemon(p)
    print(f"# sandbox={base} daemon_started={ok} pid={proc.pid} euid={os.geteuid()}")
    if not ok:
        print(open(p["stderr"]).read()[-2000:])
        return 1
    try:
        # Good baseline workspace
        ws_good = os.path.join(base, "ws_good")
        K.write_file(os.path.join(ws_good, "a.txt"), "alpha\n")
        K.write_file(os.path.join(ws_good, "b.txt"), "beta\n")
        out("baseline.set_ws", K.rpc(p, "set_workspace_root", {"workspace_root": ws_good}))

        # ---------- A1 missing path ----------
        missing = os.path.join(base, "does-not-exist")
        out("A1.watch_missing", K.rpc(p, "watch_workspace", {"repo_root": missing}))
        out("A1.set_missing", K.rpc(p, "set_workspace_root", {"workspace_root": missing}))
        out("A1.index_missing", K.rpc(p, "index_workspace_graph", {"workspace_root": missing}, timeout=15))
        out("A1.search_missing", K.rpc(p, "workspace_search", {"workspace_root": missing, "query": "x"}))
        out("A1.crud_read_missing", K.rpc(p, "crud_read", {"workspace_root": missing, "rel_path": "a.txt"}))
        out("A1.open_after_missing_set", K.rpc(p, "open_buffer", {"path": os.path.join(ws_good, "a.txt")}))

        # ---------- A2 regular file as workspace ----------
        reg = os.path.join(base, "regular_file")
        K.write_file(reg, "not a directory\n")
        out("A2.set_regular", K.rpc(p, "set_workspace_root", {"workspace_root": reg}))
        out("A2.open_after_set_regular", K.rpc(p, "open_buffer", {"path": os.path.join(ws_good, "a.txt")}))
        out("A2.reset_good", K.rpc(p, "set_workspace_root", {"workspace_root": ws_good}))
        out("A2.watch_regular", K.rpc(p, "watch_workspace", {"repo_root": reg}))
        out("A2.open_after_failed_watch_regular", K.rpc(p, "open_buffer", {"path": os.path.join(ws_good, "a.txt")}))
        out("A2.reset_good2", K.rpc(p, "set_workspace_root", {"workspace_root": ws_good}))
        out("A2.watch_missing_after_good", K.rpc(p, "watch_workspace", {"repo_root": missing}))
        out("A2.open_after_failed_watch_missing", K.rpc(p, "open_buffer", {"path": os.path.join(ws_good, "a.txt")}))
        out("A2.index_regular", K.rpc(p, "index_workspace_graph", {"workspace_root": reg}, timeout=15))

        # ---------- A3 symlink workspace + nested symlinks ----------
        ws_real = os.path.join(base, "ws_real")
        os.makedirs(os.path.join(ws_real, "inside"))
        K.write_file(os.path.join(ws_real, "real.txt"), "REAL_ROOT\n")
        K.write_file(os.path.join(ws_real, "inside", "real2.txt"), "REAL_INSIDE\n")
        outside_sec = p["outside"]
        K.write_file(os.path.join(outside_sec, "outside_secret.txt"), "OUTSIDE_SECRET_K8\n")
        os.symlink(os.path.join(outside_sec, "outside_secret.txt"), os.path.join(ws_real, "link_out_file.txt"))
        os.symlink(outside_sec, os.path.join(ws_real, "link_out_dir"))
        os.symlink(os.path.join(ws_real, "inside", "real2.txt"), os.path.join(ws_real, "link_in_file.txt"))
        ws_link = os.path.join(base, "ws_link")
        os.symlink(ws_real, ws_link)
        out("A3.watch_symlink_ws", K.rpc(p, "watch_workspace", {"repo_root": ws_link}))
        out("A3.index_symlink_ws", K.rpc(p, "index_workspace_graph", {"workspace_root": ws_link}, timeout=20))
        out("A3.search_outside_marker", K.rpc(p, "workspace_search", {"workspace_root": ws_link, "query": "OUTSIDE_SECRET_K8"}))
        out("A3.open_link_in", K.rpc(p, "open_buffer", {"path": os.path.join(ws_link, "link_in_file.txt"), "workspace_root": ws_real}))
        out("A3.open_link_out", K.rpc(p, "open_buffer", {"path": os.path.join(ws_link, "link_out_file.txt"), "workspace_root": ws_real}))
        out("A3.crud_read_link_out", K.rpc(p, "crud_read", {"workspace_root": ws_real, "rel_path": "link_out_file.txt"}))
        out("A3.watch_path_link_out", K.rpc(p, "watch_path", {"workspace_root": ws_real, "path": os.path.join(ws_real, "link_out_file.txt")}))
        out("A3.index_after", K.rpc(p, "index_workspace_graph", {"workspace_root": ws_real}, timeout=20))

        # ---------- A4 permissions ----------
        ws_perm = os.path.join(base, "ws_perm")
        os.makedirs(os.path.join(ws_perm, "locked_dir"))
        os.makedirs(os.path.join(ws_perm, "ro_dir"))
        K.write_file(os.path.join(ws_perm, "readable.txt"), "READABLE\n")
        K.write_file(os.path.join(ws_perm, "no_read.txt"), "NOREAD_MARK\n")
        K.write_file(os.path.join(ws_perm, "locked_dir", "inside.txt"), "LOCKEDDIR_MARK\n")
        K.write_file(os.path.join(ws_perm, "ro_dir", "file.txt"), "RO_ORIGINAL\n")
        try:
            os.chmod(os.path.join(ws_perm, "no_read.txt"), 0)
            os.chmod(os.path.join(ws_perm, "locked_dir"), 0)
            os.chmod(os.path.join(ws_perm, "ro_dir"), 0o555)
            time.sleep(0.05)
            out("A4.index_perm", K.rpc(p, "index_workspace_graph", {"workspace_root": ws_perm}, timeout=20))
            out("A4.open_no_read", K.rpc(p, "open_buffer", {"path": os.path.join(ws_perm, "no_read.txt"), "workspace_root": ws_perm}))
            out("A4.crud_read_no_read", K.rpc(p, "crud_read", {"workspace_root": ws_perm, "rel_path": "no_read.txt"}))
            out("A4.search_no_read", K.rpc(p, "workspace_search", {"workspace_root": ws_perm, "query": "NOREAD_MARK"}))
            out("A4.crud_create_ro_dir", K.rpc(p, "crud_create", {"workspace_root": ws_perm, "rel_path": "ro_dir/new.txt", "kind": "file", "content": "NEW\n"}))
            print("### A4.ro_dir_listing_after_create " + repr(sorted(os.listdir(os.path.join(ws_perm, "ro_dir")))))
            out("A4.crud_update_ro_dir", K.rpc(p, "crud_update", {"workspace_root": ws_perm, "rel_path": "ro_dir/file.txt", "content": "RO_CHANGED\n"}))
            print("### A4.ro_file_content_after_update " + repr(open(os.path.join(ws_perm, "ro_dir", "file.txt")).read()))
            txroot = os.path.join(ws_perm, ".wright", "tx")
            print("### A4.tx_entries_after_ro_update " + repr(sorted(os.listdir(txroot)) if os.path.isdir(txroot) else "no-tx-dir"))
        finally:
            K.chmod_safe(os.path.join(ws_perm, "no_read.txt"), 0o644)
            K.chmod_safe(os.path.join(ws_perm, "locked_dir"), 0o755)
            K.chmod_safe(os.path.join(ws_perm, "ro_dir"), 0o755)

        # read-only workspace root
        ws_ro = os.path.join(base, "ws_ro")
        K.write_file(os.path.join(ws_ro, "keep.txt"), "KEEP\n")
        try:
            os.chmod(ws_ro, 0o555)
            out("A4.watch_ro_root", K.rpc(p, "watch_workspace", {"repo_root": ws_ro}))
            out("A4.index_ro_root", K.rpc(p, "index_workspace_graph", {"workspace_root": ws_ro}, timeout=20))
            out("A4.crud_create_ro_root", K.rpc(p, "crud_create", {"workspace_root": ws_ro, "rel_path": "new.txt", "kind": "file", "content": "NEW\n"}))
            out("A4.vcs_init_ro_root", K.rpc(p, "vcs_init", {"repo_root": ws_ro}))
            out("A4.tx_apply_ro_root", K.rpc(p, "apply_verified_transaction", {"repo_root": ws_ro, "files": [{"path": "txnew.txt", "new_content": "TX\n"}], "message": "ro"}))
            print("### A4.ro_root_entries_after " + repr(sorted(os.listdir(ws_ro))))
        finally:
            os.chmod(ws_ro, 0o755)

        # ---------- A5 .wright variants ----------
        ws_wfile = os.path.join(base, "ws_wfile")
        K.write_file(os.path.join(ws_wfile, "f.txt"), "WFILE\n")
        K.write_file(os.path.join(ws_wfile, ".wright"), "i am a regular file\n")
        out("A5.wright_is_file.crud_create", K.rpc(p, "crud_create", {"workspace_root": ws_wfile, "rel_path": "new.txt", "kind": "file", "content": "X\n"}))
        out("A5.wright_is_file.index", K.rpc(p, "index_workspace_graph", {"workspace_root": ws_wfile}, timeout=20))
        out("A5.wright_is_file.vcs_init", K.rpc(p, "vcs_init", {"repo_root": ws_wfile}))
        out("A5.wright_is_file.flight_list", K.rpc(p, "flight_list_runs", {"workspace_root": ws_wfile}))

        ws_w000 = os.path.join(base, "ws_w000")
        K.write_file(os.path.join(ws_w000, "f.txt"), "W000\n")
        os.makedirs(os.path.join(ws_w000, ".wright"))
        try:
            os.chmod(os.path.join(ws_w000, ".wright"), 0)
            out("A5.wright_000.crud_read", K.rpc(p, "crud_read", {"workspace_root": ws_w000, "rel_path": "f.txt"}))
            out("A5.wright_000.crud_create", K.rpc(p, "crud_create", {"workspace_root": ws_w000, "rel_path": "new.txt", "kind": "file", "content": "X\n"}))
            out("A5.wright_000.flight_list", K.rpc(p, "flight_list_runs", {"workspace_root": ws_w000}))
            out("A5.wright_000.kinematic_list", K.rpc(p, "oss_kinematic_ledger_list", {"workspace_root": ws_w000}))
        finally:
            K.chmod_safe(os.path.join(ws_w000, ".wright"), 0o755)

        ws_w555 = os.path.join(base, "ws_w555")
        K.write_file(os.path.join(ws_w555, "f.txt"), "W555\n")
        os.makedirs(os.path.join(ws_w555, ".wright"))
        os.chmod(os.path.join(ws_w555, ".wright"), 0o555)
        out("A5.wright_555.crud_create", K.rpc(p, "crud_create", {"workspace_root": ws_w555, "rel_path": "new.txt", "kind": "file", "content": "X\n"}))
        try:
            print("### A5.wright_555.mode_after " + oct(os.stat(os.path.join(ws_w555, ".wright")).st_mode & 0o777))
            print("### A5.wright_555.new_file_exists " + str(os.path.exists(os.path.join(ws_w555, "new.txt"))))
        except Exception as e:
            print("### A5.wright_555.stat_error " + repr(str(e)))

        # .wright symlink attack
        ws_wsym = os.path.join(base, "ws_wsym")
        K.write_file(os.path.join(ws_wsym, "file.txt"), "ORIGINAL\n")
        out_dir = os.path.join(base, "outside_wright")
        os.makedirs(out_dir, mode=0o755)
        os.chmod(out_dir, 0o755)
        os.symlink(out_dir, os.path.join(ws_wsym, ".wright"))
        print("### A5.wright_symlink.outside_mode_before " + oct(os.stat(out_dir).st_mode & 0o777))
        out("A5.wright_symlink.flight_list", K.rpc(p, "flight_list_runs", {"workspace_root": ws_wsym}))
        out("A5.wright_symlink.artifact_list", K.rpc(p, "artifact_list", {"workspace_root": ws_wsym}))
        out("A5.wright_symlink.kinematic_list", K.rpc(p, "oss_kinematic_ledger_list", {"workspace_root": ws_wsym}))
        out("A5.wright_symlink.cicd_list_runs", K.rpc(p, "cicd_list_runs", {"workspace_root": ws_wsym}))
        out("A5.wright_symlink.cicd_run_start", K.rpc(p, "cicd_run_start", {"workspace_root": ws_wsym}))
        out("A5.wright_symlink.crud_create", K.rpc(p, "crud_create", {"workspace_root": ws_wsym, "rel_path": "evil.txt", "kind": "file", "content": "EVIL\n"}))
        print("### A5.wright_symlink.outside_after_crud_create " + repr(sorted(os.listdir(out_dir))) + " mode=" + oct(os.stat(out_dir).st_mode & 0o777))
        out("A5.wright_symlink.crud_update", K.rpc(p, "crud_update", {"workspace_root": ws_wsym, "rel_path": "file.txt", "content": "UPDATED\n"}))
        print("### A5.wright_symlink.outside_after_crud_update " + repr(sorted(os.listdir(out_dir))))
        out("A5.wright_symlink.crud_delete", K.rpc(p, "crud_delete", {"workspace_root": ws_wsym, "rel_path": "file.txt"}))
        trash = os.path.join(out_dir, "trash")
        payloads = []
        if os.path.isdir(trash):
            for root, dirs, files in os.walk(trash):
                for f in files:
                    payloads.append(os.path.relpath(os.path.join(root, f), out_dir))
        print("### A5.wright_symlink.outside_trash_after_crud_delete " + repr(payloads))
        print("### A5.wright_symlink.ws_file_exists_after_delete " + str(os.path.exists(os.path.join(ws_wsym, "file.txt"))))
        out("A5.wright_symlink.apply_tx", K.rpc(p, "apply_verified_transaction", {"repo_root": ws_wsym, "files": [{"path": "txfile.txt", "new_content": "TXCONTENT\n"}], "message": "tx via symlink"}))
        tx_out = os.path.join(out_dir, "tx")
        print("### A5.wright_symlink.outside_tx_dir_after_apply " + str(os.path.isdir(tx_out)) + " entries=" + repr(sorted(os.listdir(tx_out)) if os.path.isdir(tx_out) else []))

        ws_vcs_sym = os.path.join(base, "ws_vcs_sym")
        K.write_file(os.path.join(ws_vcs_sym, "v.txt"), "VCS\n")
        out_dir2 = os.path.join(base, "outside_vcs")
        os.makedirs(out_dir2, mode=0o755)
        os.chmod(out_dir2, 0o755)
        os.symlink(out_dir2, os.path.join(ws_vcs_sym, ".wright"))
        out("A5.vcs_symlink.init", K.rpc(p, "vcs_init", {"repo_root": ws_vcs_sym}))
        out("A5.vcs_symlink.snapshot", K.rpc(p, "vcs_snapshot", {"repo_root": ws_vcs_sym, "message": "sym"}), 900)
        print("### A5.vcs_symlink.outside_after " + repr(sorted(os.listdir(out_dir2))) + " mode=" + oct(os.stat(out_dir2).st_mode & 0o777))
        cas = os.path.join(out_dir2, "cas")
        print("### A5.vcs_symlink.outside_cas_dir " + str(os.path.isdir(cas)) + " oplog=" + str(os.path.exists(os.path.join(out_dir2, "oplog.db"))))

        # ---------- A7 path names / odd names ----------
        ws_names = os.path.join(base, "ws_names")
        os.makedirs(ws_names)
        K.write_file(os.path.join(ws_names, "space name.txt"), "SPACE_MARK\n")
        K.write_file(os.path.join(ws_names, "caf\u00e9_\u00fc.txt"), "UNICODE_MARK\n")
        K.write_file(os.path.join(ws_names, "line\nbreak.txt"), "NEWLINE_MARK\n")
        K.write_file(os.path.join(ws_names, "server.key"), "SYNTHETIC_SECRET_MARK_K8\n")
        K.write_file(os.path.join(ws_names, "id_rsa"), "SYNTHETIC_SECRET_MARK_K8\n")
        K.write_file(os.path.join(ws_names, "auth.json"), "SYNTHETIC_SECRET_MARK_K8\n")
        os.makedirs(os.path.join(ws_names, ".ssh"), exist_ok=True)
        K.write_file(os.path.join(ws_names, ".ssh", "id_rsa"), "SYNTHETIC_SECRET_MARK_K8\n")
        out("A7.names.index", K.rpc(p, "index_workspace_graph", {"workspace_root": ws_names}, timeout=20))
        out("A7.names.search_secret_marker", K.rpc(p, "workspace_search", {"workspace_root": ws_names, "query": "SYNTHETIC_SECRET_MARK_K8"}))
        out("A7.names.search_markers", K.rpc(p, "workspace_search", {"workspace_root": ws_names, "query": "MARK"}))
        # non-UTF8 filenames (created via bytes APIs)
        ws_nonutf = os.path.join(base, "ws_nonutf8")
        os.makedirs(ws_nonutf)
        pb = os.fsencode(ws_nonutf)
        with open(os.path.join(pb, b"nonutf8_\xff.txt"), "wb") as f:
            f.write(b"NONUTF8_MARK_FF\n")
        with open(os.path.join(pb, b"nonutf8_\xfe.txt"), "wb") as f:
            f.write(b"NONUTF8_MARK_FE\n")
        out("A7.nonutf8.index", K.rpc(p, "index_workspace_graph", {"workspace_root": ws_nonutf}, timeout=20))
        out("A7.nonutf8.search", K.rpc(p, "workspace_search", {"workspace_root": ws_nonutf, "query": "NONUTF8_MARK"}))
        out("A7.nonutf8.vcs_init", K.rpc(p, "vcs_init", {"repo_root": ws_nonutf}))
        snap = K.rpc(p, "vcs_snapshot", {"repo_root": ws_nonutf, "message": "nonutf8"})
        out("A7.nonutf8.vcs_snapshot", snap, 1200)
        # Try restore after renaming one non-UTF8 file away
        op_hash = snap.get("op_hash")
        if op_hash:
            os.rename(os.path.join(pb, b"nonutf8_\xff.txt"), os.path.join(pb, b"nonutf8_ff_backup.bin"))
            out("A7.nonutf8.vcs_restore", K.rpc(p, "vcs_restore", {"repo_root": ws_nonutf, "target_op": op_hash}), 900)
            entries = sorted(os.listdir(pb))
            print("### A7.nonutf8.entries_after_restore " + repr(entries))
        # RPC with newline filename
        out("A7.newline.crud_create", K.rpc(p, "crud_create", {"workspace_root": ws_names, "rel_path": "rpc\nnewline.txt", "kind": "file", "content": "NL\n"}))
        print("### A7.newline.exists " + str(os.path.exists(os.path.join(ws_names, "rpc\nnewline.txt"))))
        out("A7.newline.open", K.rpc(p, "open_buffer", {"workspace_root": ws_names, "path": "rpc\nnewline.txt"}))

        # ---------- A8 >255 component / >4096 total ----------
        long_comp = "a" * 300 + ".txt"
        out("A8.long_component.crud_create", K.rpc(p, "crud_create", {"workspace_root": ws_good, "rel_path": long_comp, "kind": "file", "content": "LONG\n"}))
        out("A8.long_component.open", K.rpc(p, "open_buffer", {"workspace_root": ws_good, "path": long_comp}))
        long_total = "a/" * 2100 + "x.txt"
        out("A8.long_total.crud_create", K.rpc(p, "crud_create", {"workspace_root": ws_good, "rel_path": long_total, "kind": "file", "content": "LONG\n"}))
        out("A8.long_total.search", K.rpc(p, "workspace_search", {"workspace_root": ws_good + "/" + "a" * 4100, "query": "x"}))
        out("A8.long_total.index", K.rpc(p, "index_workspace_graph", {"workspace_root": ws_good + "/" + "a" * 4100}, timeout=10))

        # ---------- A9 corrupt git ----------
        ws_git = os.path.join(base, "ws_git")
        os.makedirs(ws_git)
        genv = dict(os.environ)
        genv.update({
            "HOME": p["home"],
            "XDG_CONFIG_HOME": os.path.join(p["home"], ".config"),
            "GIT_CONFIG_GLOBAL": "/dev/null",
            "GIT_CONFIG_SYSTEM": "/dev/null",
            "GIT_TERMINAL_PROMPT": "0",
        })
        import subprocess
        def git(*args, cwd=ws_git):
            return subprocess.run(["git", *args], cwd=cwd, env=genv, capture_output=True, text=True, timeout=15)
        git("init", "-b", "main")
        git("config", "user.name", "K8 Probe")
        git("config", "user.email", "k8@local.invalid")
        K.write_file(os.path.join(ws_git, "tracked.txt"), "line1\nline2\n")
        git("add", "tracked.txt")
        git("commit", "-m", "initial")
        # corrupt HEAD, refs, objects
        K.write_file(os.path.join(ws_git, ".git", "HEAD"), "garbage_ref_value\n")
        os.rename(os.path.join(ws_git, ".git", "objects"), os.path.join(ws_git, ".git", "objects.bak"))
        K.write_file(os.path.join(ws_git, ".git", "objects"), "not a dir\n")
        refs_main = os.path.join(ws_git, ".git", "refs", "heads", "main")
        if os.path.exists(refs_main):
            os.rename(refs_main, refs_main + ".bak")
            K.write_file(refs_main, "zzzz_not_a_hash\n")
        out("A9.git_status", K.rpc(p, "git_status", {"workspace_root": ws_git}), 900)
        out("A9.git_diff_hunks", K.rpc(p, "git_diff_hunks", {"workspace_root": ws_git, "rel_path": "tracked.txt"}), 900)
        out("A9.git_branches", K.rpc(p, "git_branches", {"workspace_root": ws_git}), 900)
        out("A9.git_log_graph", K.rpc(p, "git_log_graph", {"workspace_root": ws_git}), 900)
        out("A9.git_blame", K.rpc(p, "git_blame", {"workspace_root": ws_git, "rel_path": "tracked.txt"}), 900)
        out("A9.git_stage_file", K.rpc(p, "git_stage_file", {"workspace_root": ws_git, "rel_path": "tracked.txt"}), 900)
        out("A9.git_commit_verified", K.rpc(p, "git_commit_verified", {"workspace_root": ws_git, "message": "corrupt"}), 900)
        out("A9.index_corrupt_git_ws", K.rpc(p, "index_workspace_graph", {"workspace_root": ws_git}, timeout=15))
        out("A9.vcs_init_corrupt_git_ws", K.rpc(p, "vcs_init", {"repo_root": ws_git}), 900)
        out("A9.alive_end", {"daemon_alive": K.daemon_alive(p)})
    finally:
        rc = K.stop_daemon(p)
        print(f"### STOP rc={rc} alive_after={K.daemon_alive(p)}")
        try:
            err = open(p["stderr"]).read()
            if err:
                print("### DAEMON_STDERR_TAIL\n" + err[-1500:])
        except Exception:
            pass
    return 0


if __name__ == "__main__":
    sys.exit(main())
