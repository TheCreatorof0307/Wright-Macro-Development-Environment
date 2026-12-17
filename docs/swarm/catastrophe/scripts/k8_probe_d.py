#!/usr/bin/env python3
"""Pod K8 Probe D: mid-scan workspace deletion + quarantine/search symlink/secret handling."""
from __future__ import annotations

import os
import sys
import threading
import time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import k8_rpc as K


def out(label, obj, limit=1600):
    print(f"### {label}")
    print(K.jdump(obj, limit))


def main():
    p = K.make_sandbox("probeD")
    base = p["base"]
    proc, ok = K.start_daemon(p)
    print(f"# sandbox={base} daemon_started={ok} pid={proc.pid}")
    if not ok:
        print(open(p["stderr"]).read()[-2000:])
        return 1
    try:
        # ---------- D1 rename workspace mid-scan ----------
        ws_scan = os.path.join(base, "ws_scan")
        os.makedirs(ws_scan)
        for d in range(40):
            dd = os.path.join(ws_scan, f"d{d:02d}")
            os.makedirs(dd)
            for i in range(80):
                K.write_file(os.path.join(dd, f"f{i:03d}.txt"), f"MARK_{d}_{i}\n")
        moved = ws_scan + "_moved_midscan"
        for delay in (0.02, 0.10, 0.25):
            holder = {}
            def worker():
                t0 = time.time()
                holder["r"] = K.rpc(p, "index_workspace_graph", {"workspace_root": ws_scan}, timeout=60)
                holder["elapsed"] = round(time.time() - t0, 3)
            th = threading.Thread(target=worker)
            th.start()
            time.sleep(delay)
            moved_flag = False
            try:
                os.rename(ws_scan, moved)
                moved_flag = True
            except OSError as e:
                print(f"### D1.rename_error delay={delay} {e!r}")
            th.join(timeout=60)
            print(f"### D1.result delay={delay} renamed={moved_flag} elapsed={holder.get('elapsed')} resp_head={K.jdump(holder.get('r', {}), 700)}")
            out(f"D1.result_full_{delay}", holder.get("r", {}), 800)
            out(f"D1.alive_{delay}", {"alive": K.daemon_alive(p)})
            if moved_flag and os.path.isdir(moved) and not os.path.exists(ws_scan):
                os.rename(moved, ws_scan)

        # ---------- D2 workspace_replace_quarantine symlink/secret ----------
        outside = p["outside"]
        os.makedirs(outside, exist_ok=True)
        K.write_file(os.path.join(outside, "outside_marker.txt"), "OUTSIDE_MARK_K8 line\n")
        K.write_file(os.path.join(outside, "outside_env.txt"), "SYNTHETIC_ENV_MARK_K8=1\n")
        ws_q = os.path.join(base, "ws_q")
        K.write_file(os.path.join(ws_q, "hello.txt"), "hello WORLD\n")
        K.write_file(os.path.join(ws_q, ".env"), "SYNTHETIC_ENV_MARK_K8=1\n")
        os.symlink(os.path.join(outside, "outside_marker.txt"), os.path.join(ws_q, "leak.txt"))
        os.symlink(os.path.join(outside, "outside_env.txt"), os.path.join(ws_q, "leakenv.txt"))
        out("D2.set_ws", K.rpc(p, "set_workspace_root", {"workspace_root": ws_q}))
        r_q_sym = K.rpc(p, "workspace_replace_quarantine", {
            "workspace_root": ws_q, "query": "OUTSIDE_MARK_K8", "replacement": "REDACTED_K8",
            "regex": False, "case_sensitive": True, "selected_files": ["leak.txt"],
        })
        out("D2.quarantine_symlink_outside", r_q_sym, 2500)
        js = K.jdump(r_q_sym, 0)
        print("### D2.quarantine_symlink_response_has_outside_marker " + str("OUTSIDE_MARK_K8" in js) + " has_redacted=" + str("REDACTED_K8" in js))
        r_q_env = K.rpc(p, "workspace_replace_quarantine", {
            "workspace_root": ws_q, "query": "SYNTHETIC_ENV_MARK_K8", "replacement": "REDACTED_ENV_K8",
            "regex": False, "case_sensitive": True, "selected_files": [".env"],
        })
        out("D2.quarantine_dotenv", r_q_env, 2500)
        js2 = K.jdump(r_q_env, 0)
        print("### D2.quarantine_dotenv_response_has_env_marker " + str("SYNTHETIC_ENV_MARK_K8" in js2) + " has_env_path=" + str(".env" in js2))
        out("D2.quarantine_traversal", K.rpc(p, "workspace_replace_quarantine", {
            "workspace_root": ws_q, "query": "OUTSIDE_MARK_K8", "replacement": "X",
            "regex": False, "case_sensitive": True, "selected_files": ["../outside/outside_marker.txt"],
        }), 1000)
        out("D2.quarantine_auto_search_symlink", K.rpc(p, "workspace_replace_quarantine", {
            "workspace_root": ws_q, "query": "OUTSIDE_MARK_K8", "replacement": "REDACTED_K8",
            "regex": False, "case_sensitive": True,
        }), 1000)
        print("### D2.workspace_files_unchanged " + repr({n: open(os.path.join(ws_q, n)).read() for n in (".env", "hello.txt")}))
        out("D2.alive", {"alive": K.daemon_alive(p)})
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
