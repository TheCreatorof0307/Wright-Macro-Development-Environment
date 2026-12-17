#!/usr/bin/env python3
"""Pod K9 UI/visual catastrophe sweep (temp sandboxes only, no source edits).

Runs the prebuilt wright-ui offscreen in isolated temp HOME/XDG dirs with
corrupt/malicious settings.json and dock layouts, captures PNGs and geometry,
and writes a JSON summary plus per-case stderr receipts.
"""
import hashlib
import json
import os
import re
import shutil
import subprocess
import sys
import time
from pathlib import Path

BIN = "/mnt/kira1/build/wright-sde/cmake/wright-ui"
RUN_ID = time.strftime("%Y%m%d-%H%M%S")
BASE = Path(f"/tmp/opencode/catsweep-k9-sweep-{RUN_ID}")
BASE.mkdir(parents=True, exist_ok=True)

GEOM_RE = re.compile(
    r"^(?P<indent> *)(?P<cls>\S+) name='(?P<name>[^']*)' "
    r"geom=(?P<x>-?\d+),(?P<y>-?\d+) (?P<w>\d+)x(?P<h>\d+) "
    r"visible=(?P<vis>[01]) minHint=(?P<mw>-?\d+)x(?P<mh>-?\d+)$"
)
NOTABLE = re.compile(
    r"QPainter|QLayout|QFont|qt\.qpa|QStandardPaths|Could not|Cannot|Error|error|"
    r"WARN|Warning|failed|Failed|Segmentation|Aborted|terminate called|ASSERT|"
    r"stack|overflow|QJson|No such file|Read-only|Permission|bad_alloc|std::bad",
    re.IGNORECASE,
)


INTERACTIVE_CLASSES = (
    "QPushButton", "QComboBox", "QLineEdit", "QCheckBox", "QSpinBox",
    "QToolButton", "DockTabButton",
)


def parse_geometry(stderr_text, win_w=1366, win_h=704):
    # The dump prints only matching nodes (Dock*, named, narrow), so indentation
    # gaps mean we cannot safely reconstruct nested coordinates. Use raw
    # geometry (relative to each widget's own parent) for size/class checks and
    # block/header order for tab-strip checks.
    nodes = []
    for raw in stderr_text.splitlines():
        m = GEOM_RE.match(raw)
        if not m:
            continue
        nodes.append({
            "depth": len(m.group("indent")) // 2,
            "cls": m.group("cls"),
            "name": m.group("name"),
            "x": int(m.group("x")), "y": int(m.group("y")),
            "w": int(m.group("w")), "h": int(m.group("h")),
            "visible": m.group("vis") == "1",
            "mw": int(m.group("mw")), "mh": int(m.group("mh")),
        })
    visible = [n for n in nodes if n["visible"]]
    squeezed = [n for n in visible if n["w"] < 24 or n["h"] < 24]
    interactive_squeezed = [
        n for n in squeezed
        if any(n["cls"].endswith(c) or c in n["cls"] for c in INTERACTIVE_CLASSES)
    ]
    # Top-level chrome/root children are printed at depth 2 (win=0, rootHost=1
    # is unnamed and not squeezed so absent). Detect overflow against window.
    offscreen = []
    for n in visible:
        if n["depth"] <= 2:
            if (n["x"] < 0 or n["y"] < 0 or n["x"] + n["w"] > win_w + 1 or
                    n["y"] + n["h"] > win_h + 1):
                offscreen.append(n)
    groups = [n for n in visible if "DockTabGroup" in n["cls"]]
    dock_host = [n for n in visible if "DockWorkspaceHost" in n["cls"]]

    # Tab strip checks grouped by each visible DockHeaderBar block.
    blocks = []
    cur = None
    for n in nodes:
        if n["cls"] == "DockHeaderBar":
            cur = {"visible": n["visible"], "viewport_w": None, "tabs": []}
            blocks.append(cur)
        elif cur is not None and n["name"] == "qt_scrollarea_viewport":
            cur["viewport_w"] = n["w"]
        elif cur is not None and n["visible"] and "DockTabButton" in n["cls"]:
            cur["tabs"].append(n)
    tab_buttons = [t for b in blocks if b["visible"] for t in b["tabs"]]
    tab_overlaps = 0
    tab_clipped = 0
    for b in blocks:
        if not b["visible"]:
            continue
        tabs = sorted(b["tabs"], key=lambda t: t["x"])
        for i, t in enumerate(tabs):
            if i > 0 and t["x"] < tabs[i - 1]["x"] + tabs[i - 1]["w"] - 1:
                tab_overlaps += 1
            if b["viewport_w"] is not None and (
                    t["x"] < -2 or t["x"] + t["w"] > b["viewport_w"] + 2):
                tab_clipped += 1
    squeezed_hard = [n for n in squeezed if n["w"] < 24 and n["h"] < 24]
    return {
        "nodes": len(nodes),
        "visible": len(visible),
        "squeezed_count": len(squeezed),
        "squeezed_hard_count": len(squeezed_hard),
        "squeezed_interactive_count": len(interactive_squeezed),
        "squeezed_interactive": [
            f"{n['cls']}:{n['name']} {n['w']}x{n['h']}" for n in interactive_squeezed[:20]
        ],
        "squeezed_classes": sorted({f"{n['cls']}:{n['name']}" for n in squeezed})[:20],
        "offscreen_count": len(offscreen),
        "offscreen_samples": [
            f"{n['cls']}:{n['name']} g={n['x']},{n['y']} {n['w']}x{n['h']}"
            for n in offscreen[:8]
        ],
        "dock_host": [
            f"{n['w']}x{n['h']} minHint={n['mw']}x{n['mh']}" for n in dock_host
        ],
        "dock_groups": [f"{n['x']},{n['y']} {n['w']}x{n['h']}" for n in groups],
        "tab_button_count": len(tab_buttons),
        "tab_button_overlap_pairs": tab_overlaps,
        "tab_buttons_under24": sum(1 for n in tab_buttons if n["w"] < 24 or n["h"] < 24),
        "tab_buttons_clipped": tab_clipped,
        "window_header_minHint": next(
            (f"{n['mw']}x{n['mh']}" for n in nodes if n["name"] == "CommandHeader"), None
        ),
    }


def image_stats(path: Path):
    if not path.exists():
        return {"exists": False}
    data = path.read_bytes()
    out = {
        "exists": True,
        "bytes": len(data),
        "sha256": hashlib.sha256(data).hexdigest()[:16],
    }
    try:
        from PIL import Image
        with Image.open(path) as im:
            rgb = im.convert("RGB")
            colors = rgb.getcolors(maxcolors=200000)
            out["size"] = list(im.size)
            out["distinct_colors"] = len(colors) if colors is not None else ">=200000"
            # percentage of pixels differing from most common color
            if colors:
                colors_sorted = sorted(colors, reverse=True)
                total = im.size[0] * im.size[1]
                out["dominant_frac"] = round(colors_sorted[0][0] / total, 4)
                out["top3"] = colors_sorted[:3]
    except Exception as exc:  # pragma: no cover - diagnostic only
        out["pil_error"] = str(exc)
    return out


def run_case(name, mode, settings=None, layout=None, layout_raw=None,
             settings_raw=None, extra_env=None, setup=None, timeout=25,
             ulimit_v_kb=None, workspace=None):
    root = BASE / name
    home = root / "home"
    cfg = home / ".config"
    data = home / ".local" / "share"
    runtime = root / "runtime"
    outdir = root / "out"
    for d in (cfg / "wright-sde", data, runtime, outdir):
        d.mkdir(parents=True, exist_ok=True)
    os.chmod(runtime, 0o700)
    layout_dir = cfg / "wright-sde" / "layouts"
    layout_dir.mkdir(parents=True, exist_ok=True)
    settings_path = cfg / "wright-sde" / "settings.json"
    layout_path = layout_dir / "last_session.json"

    if settings_raw is not None:
        settings_path.write_bytes(settings_raw)
    elif settings is not None:
        settings_path.write_bytes(json.dumps(settings).encode())
    if layout_raw is not None:
        layout_path.write_bytes(layout_raw)
    elif layout is not None:
        layout_path.write_bytes(json.dumps(layout).encode())
    if setup is not None:
        setup(root, home, cfg, settings_path, layout_path)

    png = outdir / f"{mode}.png"
    env = {
        "PATH": "/usr/bin:/bin",
        "HOME": str(home),
        "XDG_CONFIG_HOME": str(cfg),
        "XDG_DATA_HOME": str(data),
        "XDG_RUNTIME_DIR": str(runtime),
        "QT_QPA_PLATFORM": "offscreen",
        "LANG": "C.UTF-8",
    }
    if extra_env:
        env.update(extra_env)
    cmd = [BIN, "--socket", str(root / "no-such.sock"), f"--capture-{mode}", str(png)]
    if workspace is not None:
        cmd += ["--workspace", workspace]
    if ulimit_v_kb:
        shell_cmd = (
            f"ulimit -v {ulimit_v_kb}; exec timeout {timeout} "
            + " ".join(subprocess.list2cmdline([a]) for a in cmd)
        )
        full_cmd = ["/bin/bash", "-c", shell_cmd]
    else:
        full_cmd = ["timeout", str(timeout)] + cmd
    t0 = time.monotonic()
    proc = subprocess.run(full_cmd, env=env, cwd=str(home), capture_output=True, timeout=timeout + 15)
    elapsed = time.monotonic() - t0
    stdout = proc.stdout.decode("utf-8", "replace")
    stderr = proc.stderr.decode("utf-8", "replace")
    (outdir / "stdout.txt").write_text(stdout)
    (outdir / "stderr.txt").write_text(stderr)
    notable = []
    for line in stderr.splitlines():
        if GEOM_RE.match(line):
            continue
        if NOTABLE.search(line) and "capture-" not in line:
            notable.append(line[:300])
    img = image_stats(png)
    win_w, win_h = img.get("size", [1366, 704])
    geom = parse_geometry(stderr, win_w, win_h)
    try:
        settings_after = (
            settings_path.read_text(errors="replace")[:1000]
            if settings_path.is_file() and not settings_path.is_symlink()
            else None
        )
    except Exception as exc:
        settings_after = f"<unreadable: {exc}>"
    result = {
        "name": name,
        "mode": mode,
        "root": str(root),
        "cmd": " ".join(full_cmd),
        "exit_code": proc.returncode,
        "elapsed_s": round(elapsed, 2),
        "stderr_lines": len(stderr.splitlines()),
        "capture_line": next((l for l in stderr.splitlines() if l.startswith("capture-")), None),
        "notable": notable[:12],
        "notable_count": len(notable),
        "geometry": geom,
        "image": img,
        "stdout": stdout[:300],
        "settings_after": settings_after,
        "layout_after_bytes": layout_path.stat().st_size if layout_path.is_file() else None,
    }
    return result


def base_layout(panels=None, sizes=None):
    panels = panels or ["panel.welcome", "panel.explorer", "panel.terminal"]
    left = {
        "type": "split", "orientation": "H", "sizes": sizes or [276, 1090],
        "children": [
            {"type": "group", "role": 1, "active": panels[1], "panels": [panels[1]]},
            {"type": "split", "orientation": "V", "sizes": [488, 149],
             "children": [
                 {"type": "group", "role": 0, "active": panels[0], "panels": [panels[0]]},
                 {"type": "group", "role": 3, "active": panels[2], "panels": [panels[2]]},
             ]},
        ],
    }
    return {"version": 1, "tree": left, "floating": []}


def big_children(depth, leaf):
    node = leaf
    for _ in range(depth):
        node = {"type": "split", "orientation": "H", "sizes": [1, 1], "children": [node, leaf]}
    return node


def main():
    results = []

    def add(**kwargs):
        name = kwargs["name"]
        print(f"[run] {name} ...", flush=True)
        res = run_case(**kwargs)
        results.append(res)
        g = res["geometry"]
        print(
            f"  rc={res['exit_code']} t={res['elapsed_s']}s png={res['image'].get('bytes', 0)}B "
            f"geom(nodes={g['nodes']} squeezed={g['squeezed_count']} off={g['offscreen_count']} "
            f"groups={len(g['dock_groups'])}) notable={res['notable_count']}",
            flush=True,
        )
        return res

    # 01 baseline / missing config
    add(name="01_missing_config_layout", mode="layout")
    add(name="01_missing_config_settings", mode="settings")

    # Probe 1: settings catastrophes
    add(name="02_settings_empty", mode="layout", settings_raw=b"")
    add(name="03_settings_truncated", mode="layout",
        settings_raw=b'{"appearance.uiFontPt": 14, "layout.persistence')
    add(name="04_settings_garbage_utf8", mode="layout",
        settings_raw=bytes(range(256)) * 8)
    add(name="05_settings_wrong_types", mode="layout", settings={
        "_schemaVersion": 2,
        "appearance.uiFontPt": "14",
        "appearance.atelierGlass": "yes",
        "appearance.glassOpacityPct": "abc",
        "editor.fontPt": [14],
        "editor.atelierCommentFont": {"enabled": True},
        "editor.tabWidthSpaces": None,
        "tools.defaultMaxTier": "99999999999999999999",
        "kernel.auditLogEnabled": 12345,
        "kernel.sanityCheckOnStartup": "0",
        "layout.persistenceEnabled": "false",
    })
    add(name="05b_settings_wrong_types_schema1", mode="layout", settings={
        "_schemaVersion": 1,
        "appearance.uiFontPt": "abc",
        "appearance.atelierGlass": "no",
        "appearance.glassOpacityPct": "abc",
        "editor.fontPt": "99999999999999999999",
        "editor.tabWidthSpaces": "3",
        "tools.defaultMaxTier": "99999999999999999999",
        "layout.menuBarVisible": True,
        "shortcuts.reservedChords": [],
    })
    add(name="06_settings_huge_numbers", mode="layout", settings={
        "_schemaVersion": 2,
        "appearance.uiFontPt": 999999999,
        "appearance.glassOpacityPct": -999999999,
        "editor.fontPt": 2147483648,
        "editor.tabWidthSpaces": -2147483649,
        "tools.defaultMaxTier": 1e300,
    })
    add(name="06b_settings_huge_numbers_schema1", mode="layout", settings={
        "_schemaVersion": 1,
        "appearance.uiFontPt": 2147483648,
        "appearance.glassOpacityPct": -2147483649,
        "editor.fontPt": 1e300,
        "editor.tabWidthSpaces": 1e300,
        "tools.defaultMaxTier": 2147483648,
    })
    add(name="07_settings_out_of_range", mode="layout", settings={
        "_schemaVersion": 2,
        "appearance.uiFontPt": 7,
        "appearance.glassOpacityPct": 1000,
        "editor.fontPt": 0,
        "editor.tabWidthSpaces": 1,
    })
    add(name="08_settings_reserved_chords_huge", mode="layout", settings={
        "_schemaVersion": 2,
        "shortcuts.reservedChords": ";".join(["Ctrl+K"] * 20000),
    })
    add(name="08b_settings_reserved_chords_invalid", mode="layout", settings={
        "_schemaVersion": 2,
        "shortcuts.reservedChords": "Ctrl+K;NotAChord;;Ctrl+Alt+;Ctrl+123456789",
    })
    add(name="09_settings_symlink_devnull", mode="layout",
        setup=lambda root, home, cfg, sp, lp: (sp.unlink(missing_ok=True), sp.symlink_to("/dev/null")))
    add(name="10_settings_symlink_huge64m", mode="layout",
        setup=lambda root, home, cfg, sp, lp: (
            sp.unlink(missing_ok=True),
            (root / "huge.bin").write_bytes(b"A" * (64 * 1024 * 1024)),
            sp.symlink_to(root / "huge.bin"),
        ))
    add(name="11_settings_is_directory", mode="layout",
        setup=lambda root, home, cfg, sp, lp: (sp.unlink(missing_ok=True), sp.mkdir()))
    add(name="12_settings_unreadable_000", mode="layout",
        settings={"_schemaVersion": 2, "appearance.uiFontPt": 16},
        setup=lambda root, home, cfg, sp, lp: os.chmod(sp, 0o000))
    add(name="13_settings_readonly_dir", mode="settings",
        settings={"_schemaVersion": 2, "appearance.uiFontPt": 14},
        setup=lambda root, home, cfg, sp, lp: (os.chmod(sp, 0o444), os.chmod(sp.parent, 0o555)))
    add(name="14_settings_unknown_keys", mode="settings", settings={
        "_schemaVersion": 2,
        "appearance.fontFamily": "NoSuchFont-Bold; color: red; } QWidget { background: red;",
        "appearance.uiFontPt": 10,
        "evil": {"__proto__": [1, 2, 3]},
        "layout.last_session": "../../../../etc/passwd",
    })
    add(name="15_settings_invalid_utf8_in_string", mode="layout",
        settings_raw=b'{"_schemaVersion":2,"appearance.uiFontPt":14,"shortcuts.reservedChords":"Ctrl+K;\xff\xfe"}')
    add(name="15b_settings_symlink_devzero_capped", mode="layout", timeout=10,
        ulimit_v_kb=1500000,
        setup=lambda root, home, cfg, sp, lp: (sp.unlink(missing_ok=True), sp.symlink_to("/dev/zero")))
    add(name="15c_settings_symlink_huge64m_settingsmode", mode="settings",
        setup=lambda root, home, cfg, sp, lp: (
            sp.unlink(missing_ok=True),
            (root / "huge2.bin").write_bytes(b"{" + b"A" * (64 * 1024 * 1024)),
            sp.symlink_to(root / "huge2.bin"),
        ))

    # Probe 2: font sizes + extreme geometry via capture
    for pt in (8, 10, 14, 22, 24):
        add(name=f"16_uiFontPt_{pt}", mode="layout", settings={
            "_schemaVersion": 2, "appearance.uiFontPt": pt})
    for pt in (8, 14, 24):
        add(name=f"16b_uiFontPt_{pt}_settings", mode="settings", settings={
            "_schemaVersion": 2, "appearance.uiFontPt": pt})
    add(name="16c_editorFontPt_7", mode="layout", settings={
        "_schemaVersion": 2, "editor.fontPt": 7, "editor.tabWidthSpaces": 8})
    add(name="16d_editorFontPt_22", mode="layout", settings={
        "_schemaVersion": 2, "editor.fontPt": 22, "editor.tabWidthSpaces": 2})
    add(name="16e_glassOpacity_0", mode="layout", settings={
        "_schemaVersion": 2, "appearance.glassOpacityPct": 0})
    add(name="16f_glassOpacity_100", mode="layout", settings={
        "_schemaVersion": 2, "appearance.glassOpacityPct": 100})
    add(name="16g_atelier_off", mode="layout", settings={
        "_schemaVersion": 2, "appearance.atelierGlass": False})
    add(name="16h_scale_factor_2", mode="layout", extra_env={"QT_SCALE_FACTOR": "2"})
    add(name="16i_all_chrome_hidden", mode="layout", settings={
        "_schemaVersion": 2,
        "layout.menuBarVisible": True,
        "layout.activityRailVisible": False,
        "layout.statusBarVisible": False,
        "layout.commandHeaderVisible": False,
    })

    # Probe 3: fonts/assets catastrophes
    def empty_fontconfig(root, home, cfg, sp, lp):
        fc = cfg / "fontconfig"
        fc.mkdir(parents=True, exist_ok=True)
        (fc / "fonts.conf").write_text(
            '<?xml version="1.0"?>\n<!DOCTYPE fontconfig SYSTEM "fonts.dtd">\n'
            '<fontconfig><dir>/tmp/opencode/catsweep-k9-no-such-font-dir</dir>'
            '<cachedir>/tmp/opencode/catsweep-k9-fontcache</cachedir></fontconfig>\n'
        )
    add(name="17_fontconfig_empty", mode="layout", setup=empty_fontconfig)
    add(name="17b_fontconfig_empty_settings", mode="settings", setup=empty_fontconfig)
    add(name="17c_data_dir_missing", mode="layout",
        extra_env={"WRIGHT_SDE_DATA_DIR": "/tmp/opencode/catsweep-k9-no-data"})
    add(name="17d_data_dir_file", mode="layout",
        setup=lambda root, home, cfg, sp, lp: (root / "notadir").write_text("x"),
        extra_env={"WRIGHT_SDE_DATA_DIR": str(BASE / "17d_data_dir_file" / "notadir")})
    add(name="17e_missing_workspace", mode="layout",
        extra_env={"WRIGHT_HOME": "/nonexistent"},
        setup=lambda root, home, cfg, sp, lp: None)
    # workspace arg pointing to nonexistent dir
    res = run_case(name="17f_workspace_nonexistent", mode="layout",
                   workspace="/tmp/opencode/catsweep-k9-no-such-workspace")
    results.append(res)
    print(f"  rc={res['exit_code']} png={res['image'].get('bytes', 0)}B", flush=True)

    # Probe 1: layout catastrophes
    add(name="20_layout_empty_file", mode="layout", layout_raw=b"")
    add(name="21_layout_truncated", mode="layout", layout_raw=b'{"version":1,"tree":{"type":"group"')
    add(name="22_layout_garbage_utf8", mode="layout", layout_raw=bytes(range(256)) * 8)
    add(name="23_layout_root_array", mode="layout", layout_raw=b'[1,2,3]')
    add(name="24_layout_duplicate_ids", mode="layout", layout={
        "version": 1,
        "tree": {"type": "split", "orientation": "H", "sizes": [100, 100, 100, 100],
                 "children": [
                     {"type": "group", "role": 0, "active": "panel.welcome",
                      "panels": ["panel.welcome", "panel.welcome", "panel.explorer"]},
                     {"type": "group", "role": 1, "active": "panel.welcome",
                      "panels": ["panel.welcome", "panel.explorer", "panel.explorer"]},
                     {"type": "group", "role": 2, "active": "panel.terminal",
                      "panels": ["panel.terminal", "panel.graph", "panel.swarm"]},
                     {"type": "group", "role": 3, "active": "nope",
                      "panels": ["panel.vcs", "panel.vcs", "panel.mde"]},
                 ]},
        "floating": []})
    add(name="25_layout_nonexistent_panel_ids", mode="layout", layout={
        "version": 1,
        "tree": {"type": "group", "role": 0, "active": "ghost",
                 "panels": ["panel.does_not_exist", "", "panel.ghost"]},
        "floating": []})
    add(name="26_layout_mixed_known_unknown", mode="layout", layout={
        "version": 1,
        "tree": {"type": "split", "orientation": "V", "sizes": [300, 300],
                 "children": [
                     {"type": "group", "role": 0, "active": "panel.welcome",
                      "panels": ["panel.ghost", "panel.welcome", "panel.nope"]},
                     {"type": "group", "role": 1, "active": "ghost2",
                      "panels": ["panel.unknown1", "panel.unknown2"]},
                 ]},
        "floating": []})
    add(name="27_layout_zero_negative_sizes", mode="layout", layout={
        "version": 1,
        "tree": {"type": "split", "orientation": "H", "sizes": [0, -50, 0, -1],
                 "children": [
                     {"type": "group", "role": 0, "panels": ["panel.welcome"]},
                     {"type": "group", "role": 1, "panels": ["panel.explorer"]},
                     {"type": "group", "role": 2, "panels": ["panel.graph"]},
                     {"type": "group", "role": 3, "panels": ["panel.terminal"]},
                 ]},
        "floating": []})
    add(name="28_layout_collapsed_zero", mode="layout", layout={
        "version": 1,
        "tree": {"type": "split", "orientation": "V", "sizes": [0, 0],
                 "children": [
                     {"type": "group", "role": 0, "panels": ["panel.welcome"],
                      "collapsed": True, "expandedSize": -5},
                     {"type": "group", "role": 3, "panels": ["panel.terminal"],
                      "collapsed": True, "expandedSize": 0},
                 ]},
        "floating": []})
    add(name="29_layout_extreme_sizes", mode="layout", layout={
        "version": 1,
        "tree": {"type": "split", "orientation": "H",
                 "sizes": [2147483647, 2147483647],
                 "children": [
                     {"type": "group", "role": 0, "panels": ["panel.welcome"]},
                     {"type": "group", "role": 1, "panels": ["panel.explorer"],
                      "collapsed": True, "expandedSize": 2147483647},
                 ]},
        "floating": []})
    add(name="30_layout_huge_arrays", mode="layout", layout={
        "version": 1,
        "tree": {"type": "split", "orientation": "H",
                 "sizes": [1] * 5000,
                 "children": [
                     {"type": "group", "role": i % 4,
                      "active": "panel.welcome" if i == 0 else "panel.missing",
                      "panels": ["panel.welcome" if i == 0 else "panel.missing"] * 1}
                     for i in range(5000)
                 ]},
        "floating": [{"geometry": [0, 0, 100000, 100000],
                      "group": {"type": "group", "role": 2,
                                "panels": ["panel.welcome"]}}] * 200})
    add(name="31_layout_huge_panel_list", mode="layout", layout={
        "version": 1,
        "tree": {"type": "group", "role": 0, "active": "panel.welcome",
                 "panels": ["panel.welcome"] + ["panel.missing"] * 50000},
        "floating": []})
    add(name="32_layout_deep_nesting_5000", mode="layout", layout={
        "version": 1,
        "tree": big_children(5000, {"type": "group", "role": 0, "panels": ["panel.welcome"]}),
        "floating": []})
    add(name="33_layout_wrong_types", mode="layout", layout={
        "version": "x",
        "tree": {"type": "split", "orientation": 7, "sizes": "huge",
                 "children": [
                     {"type": "group", "role": 999, "active": 123,
                      "panels": [{"id": "panel.welcome"}, 42, None, True]},
                     {"type": "group", "role": -5, "panels": "panel.explorer",
                      "collapsed": "yes", "expandedSize": "999999"},
                 ]},
        "floating": [
            {"geometry": ["a", "b", "c", "d"],
             "group": {"type": "group", "role": 1, "panels": ["panel.terminal"]}},
            42, None,
            {"geometry": [2147483647, -2147483647, -999, 0],
             "group": {"type": "group", "role": 2,
                       "panels": ["panel.graph"]}},
        ]})
    add(name="34_layout_empty_split_and_unknown_nodes", mode="layout", layout={
        "version": 1,
        "tree": {"type": "split", "orientation": "H", "sizes": [1],
                 "children": [
                     {"type": "split", "orientation": "V", "sizes": [],
                      "children": []},
                     {"type": "mystery", "panels": ["panel.welcome"]},
                     "not-an-object",
                     {"type": "group", "role": 0, "panels": []},
                     {"type": "group", "role": 0, "panels": ["panel.explorer"]},
                 ]},
        "floating": []})
    add(name="35_layout_symlink_devnull", mode="layout",
        setup=lambda root, home, cfg, sp, lp: (lp.unlink(missing_ok=True), lp.symlink_to("/dev/null")))
    add(name="36_layout_symlink_huge64m", mode="layout",
        setup=lambda root, home, cfg, sp, lp: (
            lp.unlink(missing_ok=True),
            (root / "huge-layout.bin").write_bytes(b'A' * (64 * 1024 * 1024)),
            lp.symlink_to(root / "huge-layout.bin"),
        ))
    add(name="37_layout_symlink_devzero_capped", mode="layout", timeout=10,
        ulimit_v_kb=1500000,
        setup=lambda root, home, cfg, sp, lp: (lp.unlink(missing_ok=True), lp.symlink_to("/dev/zero")))
    add(name="38_layout_readonly_dir", mode="layout",
        layout=base_layout(),
        setup=lambda root, home, cfg, sp, lp: (os.chmod(lp, 0o444), os.chmod(lp.parent, 0o555)))

    summary_path = BASE / "summary.json"
    summary_path.write_text(json.dumps(results, indent=2))
    print(f"\nSUMMARY_JSON={summary_path}")


if __name__ == "__main__":
    main()
