#!/usr/bin/env python3
"""K4 Probe 1c/2c: wright-ui launcher under low RLIMIT_NOFILE and exhausted kerneld fds."""
import json
import os
import resource
import signal
import socket
import subprocess
import sys
import time

sys.path.insert(0, os.path.dirname(__file__))
from k4_common import *  # noqa: F401,F403


def prep_ui_home(paths):
    cfg = os.path.join(paths["home"], ".config", "wright-sde")
    os.makedirs(cfg, exist_ok=True)
    with open(os.path.join(cfg, "settings.json"), "w") as f:
        json.dump({"_schemaVersion": 2, "kernel.daemonAutoSpawn": False}, f)
    return cfg


def run_ui(paths, tag, nofile=None, timeout=5.0):
    out_path = os.path.join(paths["base"], f"ui-{tag}.out")
    err_path = os.path.join(paths["base"], f"ui-{tag}.err")
    env = sandbox_env(paths)
    env["QT_QPA_PLATFORM"] = "offscreen"
    env["WRIGHT_KERNELD"] = "/bin/false"
    env.pop("WAYLAND_DISPLAY", None)
    env.pop("DISPLAY", None)

    def preexec():
        resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
        if nofile is not None:
            resource.setrlimit(resource.RLIMIT_NOFILE, (nofile, nofile))

    outf = open(out_path, "wb")
    errf = open(err_path, "wb")
    proc = subprocess.Popen(
        [UI, "--launcher", "--socket", paths["sock"], "--workspace", paths["ws"]],
        cwd=paths["ws"],
        env=env,
        stdin=subprocess.DEVNULL,
        stdout=outf,
        stderr=errf,
        preexec_fn=preexec,
        start_new_session=True,
    )
    time.sleep(timeout)
    alive_before_kill = proc.poll() is None
    if alive_before_kill:
        try:
            os.killpg(proc.pid, signal.SIGTERM)
        except ProcessLookupError:
            pass
        try:
            rc = proc.wait(timeout=2.0)
        except subprocess.TimeoutExpired:
            try:
                os.killpg(proc.pid, signal.SIGKILL)
            except ProcessLookupError:
                pass
            rc = proc.wait(timeout=2.0)
    else:
        rc = proc.poll()
    outf.close()
    errf.close()
    out = tail_file(out_path, 1200)
    err = tail_file(err_path, 1200)
    print(f"[UI {tag}] nofile={nofile} alive_at_{timeout}s={alive_before_kill} rc={rc} stdout={out.strip()[:700]!r} stderr={err.strip()[:900]!r}", flush=True)
    return rc, out, err


def main():
    # 1. Healthy temp kernel + UI healthy/low-nofile.
    paths = make_sandbox("ui-healthy")
    prep_ui_home(paths)
    proc, token = start_kerneld(paths, nofile=256)
    print(f"kerneld healthy ready={bool(token)} stats={proc_stats(proc)}", flush=True)
    run_ui(paths, "healthy", nofile=None, timeout=4.0)
    run_ui(paths, "ui-nofile64", nofile=64, timeout=4.0)
    run_ui(paths, "ui-nofile32", nofile=32, timeout=4.0)
    stop_proc(proc)

    # 2. Kernel with nofile=64 exhausted by 80 connections, then UI launch.
    paths = make_sandbox("ui-fdex")
    prep_ui_home(paths)
    proc, token = start_kerneld(paths, nofile=64)
    print(f"\nkerneld low-fd ready={bool(token)} stats={proc_stats(proc)}", flush=True)
    conns = []
    for i in range(80):
        try:
            conns.append(connect(paths["sock"], timeout=0.5))
        except Exception as e:  # noqa: BLE001
            print(f"connect#{i} failed {type(e).__name__}: {e}", flush=True)
            break
    print(f"exhausted conns={len(conns)} kerneld_stats={proc_stats(proc)}", flush=True)
    # CPU burn check while UI launches
    def cpu():
        s = open(f"/proc/{proc.pid}/stat").read()
        idx = s.rfind(")")
        f = s[idx + 2 :].split()
        return int(f[11]) + int(f[12])

    c0 = cpu()
    t0 = time.time()
    run_ui(paths, "fd-exhausted", nofile=256, timeout=6.0)
    c1 = cpu()
    print(f"cpu_ticks_delta_during_ui_launch={c1 - c0} wall_s={time.time()-t0:.2f}", flush=True)
    # Release connections and verify kernel + UI launch recover.
    for c in conns:
        try:
            c.close()
        except OSError:
            pass
    time.sleep(0.6)
    print(f"after_release stats={proc_stats(proc)}", flush=True)
    run_ui(paths, "after-recovery", nofile=None, timeout=4.0)
    stop_proc(proc)


if __name__ == "__main__":
    sys.exit(main())
