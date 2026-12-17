#!/usr/bin/env python3
"""Resolve and validate the four Wright SDE version sources.

Sources (all must resolve and agree):
  1. VERSION file
  2. Cargo.toml [workspace.package] version
  3. crates/wright-kerneld/Cargo.toml version (literal or version.workspace = true)
  4. CMakeLists.txt project(wright_sde VERSION x.y.z ...)

Commands:
  version_stage.py check [--root DIR]
  version_stage.py selftest
"""
from __future__ import annotations

import argparse
import re
import shutil
import sys
import tempfile
from pathlib import Path

EXIT_OK = 0
EXIT_ERROR = 1

VERSION_RE = re.compile(r"^\d+\.\d+\.\d+([.-][0-9A-Za-z.-]+)?$")


def _first_match(pattern: re.Pattern[str], text: str) -> str:
    m = pattern.search(text)
    return m.group(1) if m else ""


def resolve_sources(root: Path) -> dict[str, str]:
    version_file = root / "VERSION"
    version = version_file.read_text(encoding="utf-8").strip() if version_file.is_file() else ""

    ws = ""
    cargo_toml = root / "Cargo.toml"
    if cargo_toml.is_file():
        ws = _first_match(re.compile(r'^version\s*=\s*"([^"]+)"', re.MULTILINE), cargo_toml.read_text(encoding="utf-8"))

    crate = ""
    crate_toml = root / "crates" / "wright-kerneld" / "Cargo.toml"
    if crate_toml.is_file():
        crate_text = crate_toml.read_text(encoding="utf-8")
        crate = _first_match(re.compile(r'^version\s*=\s*"([^"]+)"', re.MULTILINE), crate_text)
        if not crate and re.search(r"^version\.workspace\s*=\s*true\b", crate_text, re.MULTILINE):
            crate = ws

    cmake = ""
    cmake_file = root / "CMakeLists.txt"
    if cmake_file.is_file():
        cmake = _first_match(
            re.compile(r"^project\(wright_sde VERSION ([0-9][0-9.]*)", re.MULTILINE),
            cmake_file.read_text(encoding="utf-8"),
        )
    return {
        "VERSION": version,
        "workspace": ws,
        "crate": crate,
        "cmake": cmake,
    }


def validate_sources(values: dict[str, str]) -> tuple[bool, str]:
    version = values.get("VERSION", "")
    if not version:
        return (False, "VERSION file missing or empty")
    if not VERSION_RE.match(version):
        return (False, f"VERSION is not a valid version: {version!r}")
    missing = [k for k in ("workspace", "crate", "cmake") if not values.get(k)]
    if missing:
        return (
            False,
            "could not resolve all version sources: "
            + " ".join(f"{k}={values.get(k, '')}" for k in ("VERSION", "workspace", "crate", "cmake")),
        )
    mismatched = {k: v for k, v in values.items() if v != version}
    if mismatched:
        return (
            False,
            "version mismatch: "
            + " ".join(f"{k}={values.get(k, '')}" for k in ("VERSION", "workspace", "crate", "cmake")),
        )
    return (True, "")


def write_fixture(root: Path, version: str, ws: str, crate_line: str, cmake: str) -> None:
    (root / "crates" / "wright-kerneld").mkdir(parents=True, exist_ok=True)
    if version is not None:
        (root / "VERSION").write_text(version + "\n", encoding="utf-8")
    (root / "Cargo.toml").write_text(
        f'[workspace]\nmembers = ["crates/wright-kerneld"]\n\n[workspace.package]\nversion = "{ws}"\n',
        encoding="utf-8",
    )
    (root / "crates" / "wright-kerneld" / "Cargo.toml").write_text(
        f'[package]\nname = "wright-kerneld"\n{crate_line}\n',
        encoding="utf-8",
    )
    (root / "CMakeLists.txt").write_text(
        f"cmake_minimum_required(VERSION 3.24)\nproject(wright_sde VERSION {cmake} LANGUAGES C CXX)\n",
        encoding="utf-8",
    )


def selftest() -> int:
    base = Path(tempfile.mkdtemp(prefix="wright-version-stage-selftest-"))
    cases: list[tuple[str, dict, bool]] = [
        (
            "valid-inherited-crate-version",
            dict(version="4.1.0", ws="4.1.0", crate_line="version.workspace = true", cmake="4.1.0"),
            True,
        ),
        (
            "valid-explicit-crate-version",
            dict(version="4.1.0", ws="4.1.0", crate_line='version = "4.1.0"', cmake="4.1.0"),
            True,
        ),
        (
            "detect-cmake-mismatch",
            dict(version="4.1.0", ws="4.1.0", crate_line="version.workspace = true", cmake="4.0.0"),
            False,
        ),
        (
            "detect-workspace-mismatch",
            dict(version="4.1.0", ws="4.0.0", crate_line="version.workspace = true", cmake="4.1.0"),
            False,
        ),
        (
            "detect-crate-explicit-mismatch",
            dict(version="4.1.0", ws="4.1.0", crate_line='version = "4.0.0"', cmake="4.1.0"),
            False,
        ),
        (
            "detect-invalid-version",
            dict(version="v4.1", ws="v4.1", crate_line="version.workspace = true", cmake="v4.1"),
            False,
        ),
        (
            "detect-missing-version-inherited",
            dict(version="", ws="4.1.0", crate_line="version.workspace = true", cmake="4.1.0"),
            False,
        ),
    ]
    ok = True
    for idx, (name, params, expect_ok) in enumerate(cases):
        root = base / f"case-{idx}"
        write_fixture(root, **params)
        values = resolve_sources(root)
        passed, detail = validate_sources(values)
        match = passed == expect_ok
        print(f"{'PASS' if match else 'FAIL'} version-self-test {name}: resolved={values} expected_ok={expect_ok}")
        if not match:
            print(f"  detail: {detail}")
            ok = False
    # The real repository must resolve with the crate inheriting workspace version.
    repo = Path(__file__).resolve().parent.parent
    if (repo / "VERSION").is_file():
        values = resolve_sources(repo)
        crate_toml = repo / "crates" / "wright-kerneld" / "Cargo.toml"
        inherits = crate_toml.is_file() and re.search(
            r"^version\.workspace\s*=\s*true\b", crate_toml.read_text(encoding="utf-8"), re.MULTILINE
        )
        passed, detail = validate_sources(values)
        repo_ok = bool(inherits) and passed
        print(f"{'PASS' if repo_ok else 'FAIL'} version-self-test repo-sources {values} crate_inherits={bool(inherits)}")
        if not repo_ok:
            print(f"  detail: {detail or 'crate manifest must use version.workspace = true'}")
            ok = False
    # Keep the tiny fixture dirs for audit receipts (no recursive deletion command).
    print(f"VERSION_SELFTEST_{'PASS' if ok else 'FAIL'} fixtures={base}")
    return EXIT_OK if ok else EXIT_ERROR


def check(root: Path) -> int:
    values = resolve_sources(root)
    print(
        f"  VERSION={values['VERSION']} workspace={values['workspace']} "
        f"crate={values['crate']} cmake={values['cmake']}"
    )
    ok, detail = validate_sources(values)
    if ok:
        print(f"PASS version {values['VERSION']}")
        return EXIT_OK
    print(f"FAIL version: {detail}")
    return EXIT_ERROR


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest="cmd", required=True)
    p_check = sub.add_parser("check")
    p_check.add_argument("--root", type=Path, default=Path(__file__).resolve().parent.parent)
    sub.add_parser("selftest")
    args = parser.parse_args(argv)
    if args.cmd == "selftest":
        return selftest()
    return check(args.root.resolve())


if __name__ == "__main__":
    raise SystemExit(main())
