#!/usr/bin/env python3
"""P4-P6: UI/dock/workspace/reconnect harness runner (sandboxed temp env only)."""
from __future__ import annotations

import json
import os
import signal
import subprocess
import sys
import time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from k6_common import KernelSandbox

HARNESS = "/tmp/opencode/k6_ui_harness"


def cleanup_temp_procs(sb: str):
    # Kill only processes whose command line references this unique temp sandbox.
    killed = []
    for name in os.listdir("/proc"):
        if not name.isdigit():
            continue
        pid = int(name)
        if pid == os.getpid():
            continue
        try:
            with open(f"/proc/{pid}/cmdline", "rb") as f:
                cmd = f.read().replace(b"\x00", b" ").decode(errors="replace")
        except OSError:
            continue
        if sb in cmd and "k6_probe4_ui.py" not in cmd:
            try:
                os.kill(pid, signal.SIGKILL)
                killed.append(pid)
            except OSError:
                pass
    return killed


def make_ws_big(path: str, prefix: str, nfiles: int):
    os.makedirs(os.path.join(path, prefix + "_dir"), exist_ok=True)
    os.makedirs(os.path.join(path, "src"), exist_ok=True)
    for i in range(nfiles):
        d = prefix + "_dir" if i % 3 == 0 else "src"
        with open(os.path.join(path, d, f"{prefix}_f{i:04d}.py"), "w") as f:
            f.write(f"def {prefix}_fn_{i}(x):\n    return x + {i}\n")
    with open(os.path.join(path, "README.md"), "w") as f:
        f.write(f"# {prefix}\n")


def run_mode(mode: str, timeout_s: int = 90):
    sb = KernelSandbox("ui-" + mode)
    sock = os.path.join(sb.run, "k6ui.sock")
    wsA = os.path.join(sb.base, "wsA")
    wsB = os.path.join(sb.base, "wsB")
    os.makedirs(wsA, exist_ok=True)
    os.makedirs(wsB, exist_ok=True)
    make_ws_big(wsA, "big", 1800 if mode == "workspace" else 20)
    make_ws_big(wsB, "small", 24)
    env = sb.env({
        "WRIGHT_KERNELD": "/mnt/kira1/build/wright-sde/cargo/release/wright-kerneld",
        "WRIGHT_ENABLE_AGENTS": "1",
        "QT_QPA_PLATFORM": "offscreen",
        "XDG_RUNTIME_DIR": sb.run,
        "XDG_CONFIG_HOME": os.path.join(sb.home, ".config"),
        "XDG_DATA_HOME": os.path.join(sb.home, ".local", "share"),
    })
    if mode == "dock":
        args = [HARNESS, "dock", sock, wsA]
    elif mode == "workspace":
        args = [HARNESS, "workspace", sock, wsA, wsB]
    elif mode == "reconnect":
        args = [HARNESS, "reconnect", sock, wsA]
    else:
        raise SystemExit("unknown mode")
    t0 = time.time()
    proc = subprocess.Popen(args, cwd=sb.base, env=env, stdin=subprocess.DEVNULL,
                            stdout=subprocess.PIPE, stderr=subprocess.PIPE, start_new_session=True)
    timed_out = False
    try:
        out, err = proc.communicate(timeout=timeout_s)
    except subprocess.TimeoutExpired:
        timed_out = True
        try:
            os.killpg(proc.pid, signal.SIGKILL)
        except OSError:
            pass
        out, err = proc.communicate(timeout=5)
    elapsed = time.time() - t0
    cleanup_temp_procs(sb.base)
    outp = os.path.join("/tmp/opencode", f"catsweep-k6-ui-{mode}.out")
    errp = os.path.join("/tmp/opencode", f"catsweep-k6-ui-{mode}.err")
    with open(outp, "wb") as f:
        f.write(out or b"")
    with open(errp, "wb") as f:
        f.write(err or b"")
    summary = {
        "mode": mode,
        "sandbox": sb.base,
        "rc": proc.returncode,
        "timed_out": timed_out,
        "elapsed_s": round(elapsed, 2),
        "stderr_path": errp,
        "stdout_path": outp,
        "stderr": (err or b"").decode(errors="replace")[-12000:],
        "stdout": (out or b"").decode(errors="replace")[-4000:],
    }
    print(json.dumps(summary, indent=2))
    return summary


if __name__ == "__main__":
    mode = sys.argv[1] if len(sys.argv) > 1 else "dock"
    timeout = int(sys.argv[2]) if len(sys.argv) > 2 else 90
    run_mode(mode, timeout)
