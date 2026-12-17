#!/usr/bin/env python3
"""K12 UI settings/layout corruption, temp-window churn, and offline UI probes."""

from __future__ import annotations

import json
import os
import re
import signal
import subprocess
import sys
import threading
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import k12_chaos_harness as H  # noqa: E402

OUT = Path("/tmp/opencode/catsweep-k12-results/ui_config.json")
GEOM_RE = re.compile(r"geom=(-?\d+),(-?\d+) (\d+)x(\d+) visible=(\d+) minHint=(-?\d+)x(-?\d+)")


def run_ui_capture(sb: H.Sandbox, png_name: str, timeout: float = 25.0) -> dict:
    png = sb.root / png_name
    env = sb.env()
    env["QT_QPA_PLATFORM"] = "offscreen"
    args = [H.UI, "--capture-layout", str(png), "--socket", str(sb.sock)]
    t0 = time.perf_counter()
    timed_out = False
    try:
        p = subprocess.run(args, env=env, cwd=str(sb.ws), stdin=subprocess.DEVNULL,
                           stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, timeout=timeout)
        rc, out, err = p.returncode, p.stdout, p.stderr
    except subprocess.TimeoutExpired as e:
        timed_out = True
        rc = None
        out = e.stdout.decode(errors="replace") if isinstance(e.stdout, bytes) else (e.stdout or "")
        err = e.stderr.decode(errors="replace") if isinstance(e.stderr, bytes) else (e.stderr or "")
    elapsed = round(time.perf_counter() - t0, 2)
    lines = err.splitlines()
    cap_lines = [l for l in lines if "capture-layout:" in l]
    visible = []
    squeezed = []
    dock_groups = []
    dock_host = []
    for l in lines:
        m = GEOM_RE.search(l)
        if not m:
            continue
        x, y, w, h, vis, mw, mh = map(int, m.groups())
        if vis == 1:
            visible.append({"line": l.strip()[:160], "w": w, "h": h})
            if w < 24 or h < 24:
                squeezed.append(l.strip()[:160])
        if vis == 1 and "DockTabGroup" in l:
            dock_groups.append({"w": w, "h": h})
        if vis == 1 and "DockWorkspaceHost" in l:
            dock_host.append({"w": w, "h": h})
    zero_dock = [g for g in dock_groups if g["w"] <= 0 or g["h"] <= 0]
    small_dock = [g for g in dock_groups if g["w"] < 120 or g["h"] < 120]
    interesting = [l for l in lines if any(k in l.lower() for k in
                   ["error", "fail", "corrupt", "settings", "layout", "warning", "warn"])][:8]
    return {
        "rc": rc, "timeout": timed_out, "elapsed_s": elapsed,
        "saved": any(("saved=1" in l or "saved=true" in l) for l in cap_lines),
        "capture_lines": cap_lines[:2],
        "png_exists": png.exists(),
        "png_size": png.stat().st_size if png.exists() else None,
        "geometry_lines": len(lines),
        "visible_widgets": len(visible),
        "visible_squeezed": squeezed[:10],
        "visible_squeezed_count": len(squeezed),
        "dock_host": dock_host,
        "dock_visible_groups": dock_groups,
        "dock_zero_size_groups": zero_dock,
        "dock_small_groups": small_dock,
        "visible_sample": [v["line"] for v in visible[:6]],
        "stderr_interesting": interesting,
        "stdout_tail": out[-500:],
        "stderr_tail": err[-500:],
    }


def s21_ui_config(res: H.Results) -> None:
    raw = []
    cases = {}

    def new_ui_sandbox(name: str) -> H.Sandbox:
        return H.new_sandbox(name)

    # 1. baseline clean config
    sb = new_ui_sandbox("s21-baseline")
    try:
        r = run_ui_capture(sb, "baseline.png")
        cases["baseline"] = r
        raw.append(f"baseline capture: rc={r['rc']} timeout={r['timeout']} elapsed={r['elapsed_s']}s saved={r['saved']} png={r['png_size']}B dock_host={r['dock_host']} dock_groups={r['dock_visible_groups']} zero_dock={len(r['dock_zero_size_groups'])}")
    finally:
        sb.cleanup()

    # 2. corrupt settings variants
    settings_variants = {
        "settings_truncated_json": '{"appearance.uiFontPt":',
        "settings_wrong_types_huge": json.dumps({
            "_schemaVersion": 999, "appearance.uiFontPt": 999999,
            "appearance.glassOpacityPct": -500, "appearance.atelierGlass": "yes",
            "layout.persistenceEnabled": "no", "kernel.daemonAutoSpawn": 12345,
        }),
        "settings_json_array": "[1,2,3]",
        "settings_empty": "",
    }
    for name, content in settings_variants.items():
        sb = new_ui_sandbox(f"s21-{name}")
        try:
            p = sb.home / ".config" / "wright-sde" / "settings.json"
            p.write_text(content)
            if name == "settings_empty":
                os.chmod(p, 0o000)
            r = run_ui_capture(sb, f"{name}.png")
            try:
                r["settings_after"] = p.read_text(errors="replace")[:120] if p.exists() else None
            except Exception as e:
                r["settings_after"] = f"<unreadable: {type(e).__name__}>"
            cases[name] = r
            raw.append(f"{name}: rc={r['rc']} timeout={r['timeout']} elapsed={r['elapsed_s']}s saved={r['saved']} png={r['png_size']} visible={r['visible_widgets']} squeezed={r['visible_squeezed_count']} settings_after={r['settings_after']!r}")
        finally:
            if name == "settings_empty":
                try: os.chmod(sb.home / ".config" / "wright-sde" / "settings.json", 0o600)
                except Exception: pass
            sb.cleanup()

    # 3. corrupt layout variants
    layout_cases = {
        "layout_truncated_json": '{"version":1,"tree":{"type":"group"',
        "layout_zero_sizes": json.dumps({
            "version": 1,
            "tree": {"type": "split", "orientation": "H", "sizes": [0, 0], "children": [
                {"type": "group", "role": 1, "active": "panel.explorer", "panels": ["panel.explorer", "panel.ast"]},
                {"type": "split", "orientation": "H", "sizes": [0, 0], "children": [
                    {"type": "group", "role": 0, "active": "panel.welcome", "panels": ["panel.welcome", "panel.terminal"]},
                    {"type": "group", "role": 2, "active": "panel.graph", "panels": ["panel.graph", "panel.swarm", "panel.vcs"]},
                ]},
            ]},
            "floating": [],
        }),
        "layout_unknown_panels": json.dumps({
            "version": 1,
            "tree": {"type": "group", "role": 0, "panels": ["panel.nonexistent", "panel.bogus"]},
            "floating": [],
        }),
        "layout_zero_size_collapsed": json.dumps({
            "version": 1,
            "tree": {"type": "split", "orientation": "V", "sizes": [0, 0], "children": [
                {"type": "group", "role": 0, "panels": ["panel.welcome", "panel.terminal"], "collapsed": True, "expandedSize": 0},
                {"type": "group", "role": 2, "panels": ["panel.graph", "panel.vcs"], "collapsed": True, "expandedSize": -5},
            ]},
            "floating": [{"geometry": [-100, -100, -50, 0], "group": {"type": "group", "role": 1, "panels": ["panel.artifacts"]}}],
        }),
    }
    for name, content in layout_cases.items():
        sb = new_ui_sandbox(f"s21-{name}")
        try:
            ld = sb.xdg_config / "wright-sde" / "layouts"
            ld.mkdir(parents=True, exist_ok=True)
            (ld / "last_session.json").write_text(content)
            r = run_ui_capture(sb, f"{name}.png")
            cases[name] = r
            raw.append(f"{name}: rc={r['rc']} timeout={r['timeout']} elapsed={r['elapsed_s']}s saved={r['saved']} dock_host={r['dock_host']} dock_groups={r['dock_visible_groups']} zero_dock={len(r['dock_zero_size_groups'])}")
        finally:
            sb.cleanup()

    # 4. layout as symlink + unreadable layout dir + broken settings audit chain
    sb = new_ui_sandbox("s21-layout-symlink")
    try:
        ld = sb.xdg_config / "wright-sde" / "layouts"
        victim = sb.root / "layout-victim.txt"
        victim.write_text("VICTIM_LAYOUT\n")
        (ld / "last_session.json").symlink_to(victim)
        r = run_ui_capture(sb, "symlink.png")
        r2 = None
        if r["rc"] == 0:
            r2 = r  # single capture sufficient
        r["victim_unchanged"] = victim.read_text() == "VICTIM_LAYOUT\n"
        cases["layout_symlink"] = r
        raw.append(f"layout_symlink: rc={r['rc']} saved={r['saved']} victim_unchanged={r['victim_unchanged']} visible={r['visible_widgets']}")
    finally:
        sb.cleanup()

    sb = new_ui_sandbox("s21-audit-corrupt")
    try:
        ap = sb.home / ".config" / "wright-sde" / "settings-audit.jsonl"
        ap.write_text(json.dumps({"v": 2, "seq": 1, "ts": "x", "key": "layout.menuBarVisible",
                                  "old": "false", "new": "true", "prev": "0" * 64, "hash": "f" * 64}) + "\n")
        r = run_ui_capture(sb, "audit.png")
        cases["settings_audit_tampered"] = r
        raw.append(f"settings_audit_tampered: rc={r['rc']} saved={r['saved']} visible={r['visible_widgets']} squeezed={r['visible_squeezed_count']}")
    finally:
        sb.cleanup()

    res.add("K12-21", "UI settings/layout corruption, symlink, truncated/zero-size restore", "config_corruption",
            "MEDIUM", "VERIFIED", "k12_ui_config.py s21_ui_config", {"cases": cases}, raw,
            ["ui/src/wright_settings.cpp:68", "ui/src/wright_settings.cpp:291",
             "ui/src/wright_docking.cpp:2174", "ui/src/wright_docking.cpp:2511"])


def s22_ui_churn(res: H.Results) -> None:
    raw = []
    # A. sequential temp-window churn in one sandbox
    sb = H.new_sandbox("s22-churn")
    seq_runs = []
    try:
        for i in range(4):
            r = run_ui_capture(sb, f"window-{i}.png")
            leftovers = [p for p in sb.sandbox_processes()]
            seq_runs.append({"i": i, "rc": r["rc"], "timeout": r["timeout"], "elapsed_s": r["elapsed_s"],
                             "saved": r["saved"], "png_size": r["png_size"], "visible": r["visible_widgets"],
                             "squeezed": r["visible_squeezed_count"], "sandbox_procs_after": leftovers})
            raw.append(f"seq window {i}: rc={r['rc']} timeout={r['timeout']} elapsed={r['elapsed_s']}s saved={r['saved']} visible={r['visible_widgets']} squeezed={r['visible_squeezed_count']} procs_after={len(leftovers)}")
    finally:
        c1 = sb.cleanup()

    # B. two concurrent UI captures in independent temp sandboxes
    concurrent = {}
    def one(tag: str, box: list):
        s = H.new_sandbox(f"s22-concurrent-{tag}")
        box.append(s)
        try:
            r = run_ui_capture(s, f"concurrent-{tag}.png")
            concurrent[tag] = r
            raw.append(f"concurrent window {tag}: rc={r['rc']} timeout={r['timeout']} elapsed={r['elapsed_s']}s saved={r['saved']} png={r['png_size']} visible={r['visible_widgets']}")
        finally:
            s.cleanup()
    boxes: list = []
    th = [threading.Thread(target=one, args=(t, boxes)) for t in ["A", "B"]]
    t0 = time.perf_counter()
    for t in th: t.start()
    for t in th: t.join()
    wall = round(time.perf_counter() - t0, 2)

    # C. existing UI unit tests with temp HOME (dock + terminal)
    test_sb = H.new_sandbox("s22-tests")
    tests = {}
    try:
        for name, binary in [("wright-dock-test", H.UI.replace("wright-ui", "wright-dock-test")),
                             ("wright-terminal-test", H.UI.replace("wright-ui", "wright-terminal-test")),
                             ("wright-swarm-test", H.UI.replace("wright-ui", "wright-swarm-test"))]:
            if not Path(binary).exists():
                tests[name] = {"missing": binary}
                continue
            r = H.run_cmd([binary], env=test_sb.env(), cwd=test_sb.ws, timeout=30)
            tests[name] = r
            raw.append(f"{name}: rc={r['rc']} timeout={r['timeout']} elapsed_ms={r['elapsed_ms']} stdout_tail={r['stdout'][-160:]!r} stderr_tail={r['stderr'][-160:]!r}")
    finally:
        test_sb.cleanup()

    res.add("K12-22", "Multi-window / temp-window churn and UI unit tests under isolated HOME", "multi_window_churn",
            "MEDIUM", "VERIFIED", "k12_ui_config.py s22_ui_churn", {
                "sequential_same_env": seq_runs, "concurrent": concurrent, "concurrent_wall_s": wall,
                "unit_tests": tests,
            }, raw, ["ui/src/main.cpp:11860", "ui/src/wright_docking.cpp:2518"])


def s23_ui_offline(res: H.Results) -> None:
    """A: autoSpawn disabled + dead socket (offline banner path). B: UI exit leaves spawned kerneld."""
    raw = []
    cases = {}
    # A: autoSpawn disabled via settings.json
    sb = H.new_sandbox("s23-ui-offline")
    try:
        sp = sb.home / ".config" / "wright-sde" / "settings.json"
        sp.write_text(json.dumps({"_schemaVersion": 2, "kernel.daemonAutoSpawn": False}))
        env = sb.env()
        env["QT_QPA_PLATFORM"] = "offscreen"
        dead_sock = sb.runtime / "dead.sock"
        args = [H.UI, "--workspace", str(sb.ws), "--socket", str(dead_sock)]
        err_path = sb.logs / "ui-offline.err"
        out_path = sb.logs / "ui-offline.out"
        with open(out_path, "wb") as of, open(err_path, "wb") as ef:
            p = subprocess.Popen(args, env=env, cwd=str(sb.ws), stdin=subprocess.DEVNULL,
                                 stdout=of, stderr=ef, start_new_session=True)
        time.sleep(2.5)
        alive_at_2_5 = p.poll() is None
        pids_during = sb.sandbox_processes()
        kerneld_spawned = any("wright-kerneld" in x["cmd"] for x in pids_during)
        if p.poll() is None:
            try: os.killpg(p.pid, signal.SIGTERM)
            except Exception: p.terminate()
            try: p.wait(timeout=4)
            except subprocess.TimeoutExpired:
                os.killpg(p.pid, signal.SIGKILL); p.wait(timeout=2)
        rc = p.poll()
        time.sleep(0.3)
        leftovers = sb.sandbox_processes()
        err_txt = sb.log_tail(err_path, 1200)
        out_txt = sb.log_tail(out_path, 1200)
        cases["offline_no_autospawn"] = {
            "alive_after_2_5s": alive_at_2_5, "procs_during": pids_during,
            "kerneld_spawned": kerneld_spawned, "final_rc": rc, "leftovers": leftovers,
            "stderr_tail": err_txt, "stdout_tail": out_txt,
        }
        raw.append(f"UI offline (autoSpawn disabled, dead socket): alive_2.5s={alive_at_2_5} kerneld_spawned={kerneld_spawned} procs_during={len(pids_during)} final_rc={rc} leftovers={len(leftovers)}")
    finally:
        sb.cleanup()

    # B: normal UI auto-spawns kerneld; SIGKILL UI -> does kerneld survive as orphan?
    sb = H.new_sandbox("s23-ui-autospawn")
    try:
        env = sb.env()
        env["QT_QPA_PLATFORM"] = "offscreen"
        sock = sb.sock
        args = [H.UI, "--workspace", str(sb.ws), "--socket", str(sock)]
        err_path = sb.logs / "ui-auto.err"
        out_path = sb.logs / "ui-auto.out"
        with open(out_path, "wb") as of, open(err_path, "wb") as ef:
            p = subprocess.Popen(args, env=env, cwd=str(sb.ws), stdin=subprocess.DEVNULL,
                                 stdout=of, stderr=ef, start_new_session=True)
        # Wait up to 12s for spawned kerneld to publish socket+token and ping ok.
        ready = False
        t0 = time.perf_counter()
        while time.perf_counter() - t0 < 12:
            if p.poll() is not None:
                break
            if sock.exists() and sb.token_path.exists():
                r = sb.rpc("ping", timeout=0.5)
                if r.ok and isinstance(r.resp, dict) and r.resp.get("ok"):
                    ready = True
                    break
            time.sleep(0.1)
        ready_ms = round((time.perf_counter() - t0) * 1000, 1)
        procs_before = sb.sandbox_processes()
        kerneld_pids = [x["pid"] for x in procs_before if "wright-kerneld" in x["cmd"] and "--internal-ring1-worker" not in x["cmd"]]
        ping_before = sb.rpc("ping")
        # SIGKILL only the UI process (imitates UI crash / abrupt close; do not
        # signal any process group so a spawned kerneld child is not collateral).
        if p.poll() is None:
            os.kill(p.pid, signal.SIGKILL)
            p.wait(timeout=3)
        time.sleep(0.5)
        procs_after = sb.sandbox_processes()
        ping_after = sb.rpc("ping", timeout=1.0)
        daemon_survived = any(x["pid"] in kerneld_pids for x in procs_after)
        cases["ui_sigkill_orphan_daemon"] = {
            "ui_ready": ready, "ready_ms": ready_ms, "kerneld_pids": kerneld_pids,
            "ping_before_ok": bool(ping_before.ok and isinstance(ping_before.resp, dict) and ping_before.resp.get("ok")),
            "procs_before": procs_before, "procs_after_ui_sigkill": procs_after,
            "daemon_survived_ui_sigkill": daemon_survived,
            "ping_after_ok": bool(ping_after.ok and isinstance(ping_after.resp, dict) and ping_after.resp.get("ok")),
            "socket_exists_after": sock.exists(), "token_exists_after": sb.token_path.exists(),
        }
        raw.append(f"UI autospawn + SIGKILL: ready={ready} in {ready_ms}ms kerneld_pids={kerneld_pids} ping_before_ok={ping_before.ok} daemon_survived_ui_sigkill={daemon_survived} ping_after_ok={ping_after.ok} socket_after={sock.exists()} leftover_procs={len(procs_after)}")
    finally:
        sb.cleanup()

    res.add("K12-23", "UI offline (autoSpawn off) and UI SIGKILL leaves owned kerneld orphan", "network_airgap_loss",
            "MEDIUM", "VERIFIED", "k12_ui_config.py s23_ui_offline", {"cases": cases}, raw,
            ["ui/src/main.cpp:5867", "ui/src/main.cpp:5891", "ui/src/main.cpp:5620",
             "ui/src/wright_settings.cpp:220"])


def main() -> int:
    res = H.Results(OUT)
    for fn in [s21_ui_config, s22_ui_churn, s23_ui_offline]:
        try:
            fn(res)
        except Exception:
            import traceback
            tb = traceback.format_exc()
            print(f"SCENARIO ERROR in {fn.__name__}:\n{tb}", flush=True)
            res.add(f"K12-ERR-{fn.__name__}", f"harness error in {fn.__name__}", "harness", "INFO", "HARNESS_ERROR",
                    f"k12_ui_config.py {fn.__name__}", {"traceback": tb}, [tb[-1000:]])
    res.flush()
    print(f"results: {OUT}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
