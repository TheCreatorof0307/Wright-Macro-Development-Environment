#!/usr/bin/env python3
"""Two-build reproducibility check for Wright SDE release tarballs.

Default mode packages two independent builds of the same tree/binaries with
``scripts/build_release.py`` and compares tarball hashes + file manifests.
``--rebuild`` compiles the workspace twice into two separate target dirs first
(capped to ``-j 2``), then packages and compares each build. On mismatch the
summary names differing manifest entries so the hash difference is explained.

Exit codes: 0 reproducible, 1 mismatch/failure, 2 usage error.
Run from a clean git worktree; build_release.py enforces the clean-tree rule.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import subprocess
import sys
import time
from pathlib import Path

EXIT_OK = 0
EXIT_ERROR = 1


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def run_build(
    root: Path,
    out_dir: Path,
    kernel_bin: Path,
    pq_key_dir: str | None,
    no_binaries: bool,
    unsigned: bool,
    env: dict[str, str],
) -> dict:
    out_dir.mkdir(parents=True, exist_ok=True)
    cmd = [
        sys.executable,
        str(root / "scripts" / "build_release.py"),
        "--root",
        str(root),
        "--out",
        str(out_dir),
        "--kernel-bin",
        str(kernel_bin),
    ]
    if pq_key_dir:
        cmd += ["--pq-key-dir", pq_key_dir]
    if no_binaries:
        cmd.append("--no-binaries")
    if unsigned:
        cmd.append("--unsigned")
    proc = subprocess.run(cmd, env=env, capture_output=True, text=True, timeout=1800, check=False)
    if proc.returncode != 0:
        raise RuntimeError(
            f"build_release.py failed in {out_dir} (exit {proc.returncode}): "
            f"{(proc.stderr or proc.stdout).strip()[:800]}"
        )
    provenance = json.loads((out_dir / "provenance.json").read_text(encoding="utf-8"))
    tarball = out_dir / provenance["artifacts"][0]["name"]
    provenance["_tar_sha256"] = sha256_bytes(tarball.read_bytes())
    provenance["_sums_sha256"] = sha256_bytes((out_dir / "SHA256SUMS").read_bytes())
    return provenance


def rebuild_target(root: Path, target_dir: Path) -> Path:
    env = dict(os.environ)
    env["CARGO_TARGET_DIR"] = str(target_dir)
    env.setdefault("CARGO_BUILD_JOBS", "2")
    cmd = ["cargo", "build", "--release", "--workspace", "-j", env["CARGO_BUILD_JOBS"]]
    proc = subprocess.run(cmd, cwd=str(root), env=env, capture_output=True, text=True, timeout=1800, check=False)
    if proc.returncode != 0:
        raise RuntimeError(
            f"cargo build failed for {target_dir} (exit {proc.returncode}): "
            f"{(proc.stderr or proc.stdout).strip()[-1200:]}"
        )
    kernel = target_dir / "release" / "wright-kerneld"
    if not kernel.is_file():
        raise RuntimeError(f"cargo build produced no kernel binary at {kernel}")
    return kernel


def compare(label: str, a: dict, b: dict) -> bool:
    ok = True
    for key in ("_tar_sha256", "_sums_sha256"):
        same = a.get(key) == b.get(key)
        print(f"{'PASS' if same else 'FAIL'} {label} {key}: A={a.get(key)} B={b.get(key)}")
        ok = ok and same
    files_a = {entry["path"]: entry for entry in a.get("files", [])}
    files_b = {entry["path"]: entry for entry in b.get("files", [])}
    missing = sorted(set(files_a) - set(files_b))
    extra = sorted(set(files_b) - set(files_a))
    differing = sorted(
        p
        for p in set(files_a) & set(files_b)
        if files_a[p].get("sha256") != files_b[p].get("sha256")
        or files_a[p].get("mode") != files_b[p].get("mode")
        or files_a[p].get("link_target") != files_b[p].get("link_target")
    )
    if missing or extra or differing:
        ok = False
        print(f"FAIL {label} manifest mismatch: missing={missing[:8]} extra={extra[:8]} differing={differing[:12]}")
    else:
        print(f"PASS {label} file manifests identical ({len(files_a)} entries)")
    return ok


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Two-build Wright SDE reproducibility check")
    parser.add_argument("--root", type=Path, default=Path(__file__).resolve().parent.parent)
    parser.add_argument("--out-dir", type=Path, default=None, help="directory for A/B outputs (kept for receipts)")
    parser.add_argument("--kernel-bin", default=None, help="kernel binary for signing (non-rebuild mode)")
    parser.add_argument("--pq-key-dir", default=None)
    parser.add_argument("--no-binaries", action="store_true")
    parser.add_argument("--unsigned", action="store_true")
    parser.add_argument("--rebuild", action="store_true", help="cargo build twice into separate target dirs")
    args = parser.parse_args(argv)
    root = args.root.resolve()
    stamp = f"{int(time.time())}-{os.getpid()}"
    base = (args.out_dir.resolve() if args.out_dir else Path("/tmp") / f"wright-repro-{stamp}")
    out_a = base / "build-a"
    out_b = base / "build-b"
    env = dict(os.environ)
    env.setdefault("CARGO_BUILD_JOBS", "2")
    try:
        if args.rebuild:
            target_a = base / "target-a"
            target_b = base / "target-b"
            print(f"REBUILD_A target={target_a}")
            kernel_a = rebuild_target(root, target_a)
            print(f"REBUILD_B target={target_b}")
            kernel_b = rebuild_target(root, target_b)
            env_a = dict(env, CARGO_TARGET_DIR=str(target_a))
            env_b = dict(env, CARGO_TARGET_DIR=str(target_b))
            a = run_build(root, out_a, kernel_a, args.pq_key_dir, args.no_binaries, args.unsigned, env_a)
            b = run_build(root, out_b, kernel_b, args.pq_key_dir, args.no_binaries, args.unsigned, env_b)
        else:
            if args.kernel_bin:
                kernel = Path(args.kernel_bin).resolve()
            else:
                candidates = [
                    root / "target" / "release" / "wright-kerneld",
                    root / "target" / "debug" / "wright-kerneld",
                ]
                if env.get("CARGO_TARGET_DIR"):
                    candidates.insert(0, Path(env["CARGO_TARGET_DIR"]) / "release" / "wright-kerneld")
                kernel = next((c for c in candidates if c.is_file() and os.access(c, os.X_OK)), None)
            if kernel is None or not Path(kernel).is_file():
                raise RuntimeError("no wright-kerneld binary found for signing; pass --kernel-bin or --rebuild")
            a = run_build(root, out_a, Path(kernel), args.pq_key_dir, args.no_binaries, args.unsigned, env)
            b = run_build(root, out_b, Path(kernel), args.pq_key_dir, args.no_binaries, args.unsigned, env)
        ok = compare("reproducibility", a, b)
    except (RuntimeError, OSError, json.JSONDecodeError, KeyError) as exc:
        print(f"REPRODUCIBILITY_CHECK_FAILED: {exc}", file=sys.stderr)
        return EXIT_ERROR
    print(f"  outputs: {out_a} | {out_b}")
    print(f"  tarballs: {a['artifacts'][0]['name']} vs {b['artifacts'][0]['name']}")
    if ok:
        print("REPRODUCIBLE_BUILD_OK")
        return EXIT_OK
    print("REPRODUCIBLE_BUILD_MISMATCH (see differing manifest entries above)")
    return EXIT_ERROR


if __name__ == "__main__":
    raise SystemExit(main())
